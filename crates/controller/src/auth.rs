//! Đăng nhập/phân quyền cho console lab.
//!
//! - Mật khẩu băm Argon2id bằng thư viện `argon2` (không tự chế), lưu dạng
//!   chuỗi PHC trong file `<store>.auth.tsv` quyền 0600, ghi nguyên tử
//!   (tmp + fsync + rename + sync thư mục) dưới khoá file.
//! - Admin đầu tiên tạo bằng mã thiết lập một lần in ra console máy chủ khi
//!   chưa có tài khoản nào; không có mật khẩu mặc định. Mã chỉ lưu dạng băm
//!   trong bộ nhớ, hết hạn sau 60 phút, dùng một lần rồi huỷ.
//! - Phiên: token ngẫu nhiên 32 byte từ /dev/urandom, phía máy chủ chỉ lưu
//!   băm SHA-256 của token và của CSRF token; cookie HttpOnly +
//!   SameSite=Strict (thêm Secure mặc định khi TLS, xem main.rs).
//! - Chống dò mật khẩu: khoá tạm theo tên đăng nhập + địa chỉ nguồn sau
//!   một số lần sai; lỗi đăng nhập dùng chung một câu, không lộ tài khoản
//!   có tồn tại hay không (tài khoản không tồn tại vẫn kiểm tra với một
//!   băm giả để thời gian phản hồi tương đương).
//! - Audit log `<store>.audit.log` (0600): đăng nhập thành/bại, tạo tài
//!   khoản, đổi quyền/mật khẩu, xoá tài khoản, đăng xuất. Không bao giờ ghi
//!   mật khẩu hay token vào audit log. Trần 4 MiB cho file hiện tại và một
//!   thế hệ xoay `<store>.audit.log.1`: sự kiện đăng nhập bại do kẻ ngoài
//!   gây ra không làm đầy đĩa vô hạn (tổng trần khoảng 8 MiB).
//! - Việc băm/kiểm mật khẩu Argon2id ở console bị giới hạn đồng thời
//!   (`PasswordWorkLimit`): mỗi lần kiểm dùng khoảng 19 MiB, nên trần kết
//!   nối console không biến thành trần bộ nhớ nhân 32.

use std::collections::HashMap;
use std::io::{Read, Write};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;

pub const SESSION_COOKIE: &str = "sdwan_session";
pub const SETUP_TTL_SECS: u64 = 3600;
pub const DEFAULT_SESSION_TTL_SECS: u64 = 8 * 3600;
pub const DEFAULT_LOCK_THRESHOLD: u32 = 5;
pub const DEFAULT_LOCK_SECS: u64 = 300;
/// Trần một thế hệ audit log; file hiện tại cộng thế hệ xoay `.1` là
/// toàn bộ audit giữ trên đĩa (khoảng 8 MiB), cũ hơn bị thay khi xoay.
pub const AUDIT_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Số việc Argon2id (băm/kiểm mật khẩu) tối đa chạy đồng thời ở console.
/// 4 x khoảng 19 MiB bộ nhớ tạm, thay vì 32 kết nối x 19 MiB.
pub const PASSWORD_WORK_MAX_CONCURRENT: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Admin,
    Viewer,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }

    pub fn parse(text: &str) -> Option<Role> {
        match text {
            "admin" => Some(Role::Admin),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Account {
    pub username: String,
    pub role: Role,
    /// Chuỗi PHC Argon2id; không bao giờ xuất ra API/log.
    pub phc: String,
    pub created_unix: u64,
}

pub fn accounts_path(store: &str) -> String {
    format!("{store}.auth.tsv")
}

pub fn audit_path(store: &str) -> String {
    format!("{store}.audit.log")
}

/// Thế hệ audit đã xoay (cũ hơn file hiện tại, tối đa một thế hệ).
pub fn audit_prev_path(store: &str) -> String {
    format!("{}.1", audit_path(store))
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn sha256_hex(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// So sánh hằng-thời-gian cho băm token/mã thiết lập/CSRF.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("read /dev/urandom");
    buf
}

fn random_hex<const N: usize>() -> String {
    random_bytes::<N>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Tên đăng nhập: 3-32 ký tự chữ/số và `.` `_` `-`, không khoảng trắng.
pub fn valid_username(name: &str) -> bool {
    (3..=32).contains(&name.chars().count())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Mật khẩu: 10-128 ký tự, không ký tự điều khiển. Không ép quy tắc phức
/// tạp khó nhớ; độ dài là yếu tố chính, kèm Argon2id + khoá dò mật khẩu.
pub fn valid_password(pw: &str) -> bool {
    let count = pw.chars().count();
    (10..=128).contains(&count) && !pw.chars().any(|c| c.is_control())
}

pub fn hash_password(pw: &str) -> Result<String, String> {
    let salt = SaltString::encode_b64(&random_bytes::<16>())
        .map_err(|e| format!("không tạo được muối băm mật khẩu: {e}"))?;
    // Argon2::default() = Argon2id, m=19456 KiB, t=2, p=1.
    Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("không băm được mật khẩu: {e}"))
}

pub fn verify_password(pw: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default()
            .verify_password(pw.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Kiểm tra tham số Argon2id trong chuỗi PHC nằm trong trần an toàn:
/// file tài khoản bị sửa với m/t/p khổng lồ không được biến lần đăng nhập
/// thành cạn bộ nhớ/CPU. Định dạng chuẩn của thư viện:
/// `$argon2id$v=19$m=<KiB>,t=<vòng>,p=<luồng>$<muối>$<băm>`.
fn valid_phc_params(phc: &str) -> bool {
    let parts: Vec<&str> = phc.split('$').collect();
    if parts.len() != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
        return false;
    }
    let mut m = None;
    let mut t = None;
    let mut p = None;
    for item in parts[3].split(',') {
        let Some((k, v)) = item.split_once('=') else {
            return false;
        };
        let Ok(value) = v.parse::<u64>() else {
            return false;
        };
        match k {
            "m" => m = Some(value),
            "t" => t = Some(value),
            "p" => p = Some(value),
            _ => return false,
        }
    }
    matches!(m, Some(v) if (8 * 1024..=256 * 1024).contains(&v))
        && matches!(t, Some(v) if (1..=10).contains(&v))
        && matches!(p, Some(v) if (1..=4).contains(&v))
        && (16..=64).contains(&parts[4].len())
        && (32..=128).contains(&parts[5].len())
        && PasswordHash::new(phc).is_ok()
}

/// Phân tích nội dung file tài khoản (fail-closed, dùng cho cả nạp đĩa
/// lẫn property test đầu vào).
pub fn parse_accounts(text: &str) -> Result<Vec<Account>, String> {
    if text.len() > 1024 * 1024 {
        return Err("file tài khoản quá lớn".to_string());
    }
    let mut accounts = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        if accounts.len() >= 4096 {
            return Err("quá nhiều tài khoản".to_string());
        }
        let lineno = idx + 1;
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 4 {
            return Err(format!("file tài khoản hỏng dòng {lineno}: cần 4 trường"));
        }
        if !valid_username(f[0]) {
            return Err(format!(
                "file tài khoản hỏng dòng {lineno}: tên không hợp lệ"
            ));
        }
        let role = Role::parse(f[1])
            .ok_or_else(|| format!("file tài khoản hỏng dòng {lineno}: quyền không hợp lệ"))?;
        if !valid_phc_params(f[2]) {
            return Err(format!(
                "file tài khoản hỏng dòng {lineno}: băm/tham số không hợp lệ"
            ));
        }
        let created_unix = f[3]
            .parse::<u64>()
            .map_err(|_| format!("file tài khoản hỏng dòng {lineno}: thời gian không phải số"))?;
        if accounts
            .iter()
            .any(|a: &Account| a.username.eq_ignore_ascii_case(f[0]))
        {
            return Err(format!(
                "file tài khoản hỏng dòng {lineno}: trùng tên đăng nhập"
            ));
        }
        accounts.push(Account {
            username: f[0].to_string(),
            role,
            phc: f[2].to_string(),
            created_unix,
        });
    }
    Ok(accounts)
}

/// Nạp tài khoản từ đĩa (trần 1 MiB). Chưa có file = chưa có tài khoản.
/// Dòng hỏng = lỗi rõ ràng (fail-closed), không bỏ qua lặng lẽ.
pub fn load_accounts(store: &str) -> Result<Vec<Account>, String> {
    let path = accounts_path(store);
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("không đọc được file tài khoản: {e}")),
    };
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("không đọc được file tài khoản: {e}"))?;
    if bytes.len() > 1024 * 1024 {
        return Err("file tài khoản quá lớn".to_string());
    }
    let text =
        String::from_utf8(bytes).map_err(|_| "file tài khoản không phải UTF-8".to_string())?;
    parse_accounts(&text)
}

/// Ghi tài khoản nguyên tử: tmp cùng thư mục (0600 ngay từ đầu) + fsync +
/// rename + sync thư mục, giống sổ đăng ký.
pub fn save_accounts(store: &str, accounts: &[Account]) -> std::io::Result<()> {
    let path = accounts_path(store);
    let mut text = String::new();
    for a in accounts {
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            a.username,
            a.role.as_str(),
            a.phc,
            a.created_unix
        ));
    }
    // Tmp duy nhất (pid + nano + đếm): tmp sót từ crash không chặn lần ghi
    // sau; lỗi ở bất kỳ bước nào cũng dọn tmp.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = format!("{path}.tmp{}-{nanos}-{n}", std::process::id());
    let result = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let parent = std::path::Path::new(&path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Khoá file cho mọi thay đổi tài khoản: hai tiến trình console không ghi
/// đè lẫn nhau.
pub fn accounts_lock(store: &str) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(format!("{}.lock", accounts_path(store)))?;
    file.lock()?;
    Ok(file)
}

fn sanitize_audit_field(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':') {
                c
            } else {
                '?'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "-".to_string()
    } else {
        cleaned
    }
}

fn open_audit_append(store: &str) -> std::io::Result<std::fs::File> {
    let path = audit_path(store);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "audit log không phải file thường",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Khoá file cho mọi ghi/xoay audit: controller, console và lệnh file máy
/// chủ ghi cùng một log, xoay log phải nguyên tử với lần ghi kế tiếp để
/// không mất dòng hay hai tiến trình cùng xoay. Người gọi sao lưu/khôi
/// phục cũng giữ khoá này khi đọc/ghi cặp audit + audit-prev.
pub fn audit_lock(store: &str) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(format!("{}.lock", audit_path(store)))?;
    file.lock()?;
    Ok(file)
}

fn sync_parent_dir(path: &str) -> std::io::Result<()> {
    let parent = std::path::Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::File::open(parent)?.sync_all()
}

/// Xoay audit hiện tại thành thế hệ `.1` (thay thế hệ cũ). Chỉ gọi khi
/// đang giữ `audit_lock`. Xoay lỗi (ví dụ `.1` là thư mục) là lỗi thật:
/// file hiện tại còn nguyên, người gọi fail-closed thay vì ghi tiếp vô
/// trần hoặc xoá mất dấu vết lặng lẽ.
fn rotate_audit_locked(store: &str) -> std::io::Result<()> {
    let path = audit_path(store);
    let prev = audit_prev_path(store);
    std::fs::rename(&path, &prev)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&prev, std::fs::Permissions::from_mode(0o600))?;
    }
    sync_parent_dir(&path)
}

/// Kiểm tra trước khi thao tác nhạy cảm: audit log phải mở ghi nối được,
/// và nếu đã chạm trần thì xoay được ngay tại bước kiểm tra này. Thao tác
/// fail-closed (xoay/thu hồi khoá ký, khôi phục admin) gọi hàm này TRƯỚC
/// khi thay đổi trạng thái, nên audit không ghi/xoay được thì thao tác bị
/// từ chối thay vì làm xong rồi mới phát hiện mất dấu vết.
pub fn audit_writable(store: &str) -> std::io::Result<()> {
    audit_writable_with_limit(store, AUDIT_MAX_BYTES)
}

fn audit_writable_with_limit(store: &str, max_bytes: u64) -> std::io::Result<()> {
    let _lock = audit_lock(store)?;
    let file = open_audit_append(store)?;
    if file.metadata()?.len() >= max_bytes {
        drop(file);
        rotate_audit_locked(store)?;
        open_audit_append(store)?;
    }
    Ok(())
}

/// Ghi một dòng audit và báo lỗi thật cho người gọi (fail-closed):
/// `unix \t sự_kiện \t người_thực_hiện \t đối_tượng \t kết_quả`.
/// Chỉ nhận tên đăng nhập/sự kiện/kết quả — không có tham số nào cho mật
/// khẩu hay token, nên không thể ghi nhầm secret vào đây. Dòng ghi làm
/// file vượt trần thì xoay trước khi ghi (dưới khoá audit), nên file
/// hiện tại không bao giờ vượt trần quá một dòng và tổng hai thế hệ bị
/// chặn khoảng hai lần trần.
pub fn append_audit_checked(
    store: &str,
    event: &str,
    actor: &str,
    target: &str,
    result: &str,
) -> std::io::Result<()> {
    append_audit_with_limit(store, event, actor, target, result, AUDIT_MAX_BYTES)
}

fn append_audit_with_limit(
    store: &str,
    event: &str,
    actor: &str,
    target: &str,
    result: &str,
    max_bytes: u64,
) -> std::io::Result<()> {
    let line = format!(
        "{}\t{}\t{}\t{}\t{}\n",
        now_unix(),
        sanitize_audit_field(event),
        sanitize_audit_field(actor),
        sanitize_audit_field(target),
        sanitize_audit_field(result)
    );
    let _lock = audit_lock(store)?;
    let mut file = open_audit_append(store)?;
    let len = file.metadata()?.len();
    if len > 0 && len + line.len() as u64 > max_bytes {
        drop(file);
        rotate_audit_locked(store)?;
        file = open_audit_append(store)?;
    }
    file.write_all(line.as_bytes())?;
    file.sync_all()
}

/// Bản best-effort cho sự kiện thường (đăng nhập/đăng xuất): lỗi ghi audit
/// được in ra nhưng không chặn luồng. Thao tác nhạy cảm phải dùng
/// `audit_writable` + `append_audit_checked`.
pub fn append_audit(store: &str, event: &str, actor: &str, target: &str, result: &str) {
    if let Err(e) = append_audit_checked(store, event, actor, target, result) {
        eprintln!("không ghi được audit log: {e}");
    }
}

/// Trần việc mật khẩu Argon2id đồng thời ở console. Không xếp hàng chờ:
/// đầy trần thì từ chối ngay (429 ở lớp HTTP) để 32 kết nối console
/// không giữ 32 lần kiểm mật khẩu cùng lúc (mỗi lần khoảng 19 MiB tạm
/// và CPU tương ứng). Chỗ giữ được nhả khi guard drop, kể cả panic.
pub struct PasswordWorkLimit {
    active: std::sync::atomic::AtomicUsize,
    max: usize,
}

pub struct PasswordWorkGuard<'a> {
    limit: &'a PasswordWorkLimit,
}

impl PasswordWorkLimit {
    pub fn new(max: usize) -> Self {
        PasswordWorkLimit {
            active: std::sync::atomic::AtomicUsize::new(0),
            max: max.max(1),
        }
    }

    /// Đặt chỗ một việc mật khẩu; None khi đã đầy trần.
    pub fn try_acquire(&self) -> Option<PasswordWorkGuard<'_>> {
        let mut current = self.active.load(std::sync::atomic::Ordering::SeqCst);
        loop {
            if current >= self.max {
                return None;
            }
            match self.active.compare_exchange(
                current,
                current + 1,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => return Some(PasswordWorkGuard { limit: self }),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for PasswordWorkGuard<'_> {
    fn drop(&mut self) {
        self.limit
            .active
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

struct Session {
    username: String,
    csrf_hash: String,
    expires_unix: u64,
}

#[derive(Default)]
struct Failures {
    count: u32,
    locked_until: u64,
    last_unix: u64,
}

/// Trạng thái đăng nhập trong bộ nhớ của một tiến trình console: phiên,
/// bộ đếm dò mật khẩu, mã thiết lập đang chờ. Tài khoản nằm trên đĩa.
pub struct AuthState {
    sessions: HashMap<String, Session>,
    failures: HashMap<String, Failures>,
    setup_hash: Option<String>,
    setup_expires_unix: u64,
    /// Băm giả để kiểm tra mật khẩu của tài khoản không tồn tại, giữ thời
    /// gian phản hồi tương đương tài khoản thật.
    pub dummy_phc: String,
    pub session_ttl_secs: u64,
    pub lock_threshold: u32,
    pub lock_secs: u64,
}

impl AuthState {
    /// Tạo trạng thái; nếu chưa có tài khoản nào thì sinh mã thiết lập một
    /// lần và trả mã rõ để in ra console máy chủ (nơi duy nhất mã xuất hiện).
    pub fn new(
        has_accounts: bool,
        session_ttl_secs: u64,
        lock_threshold: u32,
        lock_secs: u64,
    ) -> (Self, Option<String>) {
        let dummy_phc = hash_password(&random_hex::<16>())
            .expect("hash dummy password for timing equalisation");
        let mut state = AuthState {
            sessions: HashMap::new(),
            failures: HashMap::new(),
            setup_hash: None,
            setup_expires_unix: 0,
            dummy_phc,
            session_ttl_secs: session_ttl_secs.max(1),
            lock_threshold: lock_threshold.max(1),
            lock_secs: lock_secs.max(1),
        };
        let setup_code = if has_accounts {
            None
        } else {
            let hex = random_hex::<16>();
            let code = format!(
                "{}-{}-{}-{}",
                &hex[0..8],
                &hex[8..16],
                &hex[16..24],
                &hex[24..32]
            );
            state.setup_hash = Some(sha256_hex(code.as_bytes()));
            state.setup_expires_unix = now_unix() + SETUP_TTL_SECS;
            Some(code)
        };
        (state, setup_code)
    }

    /// Kiểm tra mã thiết lập mà chưa tiêu huỷ (tiêu huỷ sau khi ghi tài
    /// khoản đầu tiên thành công, tránh đốt mã khi lưu thất bại).
    pub fn check_setup_code(&self, code: &str) -> bool {
        match &self.setup_hash {
            Some(hash) => {
                self.setup_expires_unix >= now_unix()
                    && constant_time_eq(hash, &sha256_hex(code.trim().as_bytes()))
            }
            None => false,
        }
    }

    pub fn clear_setup_code(&mut self) {
        self.setup_hash = None;
        self.setup_expires_unix = 0;
    }

    /// Kiểm tra và tiêu huỷ mã thiết lập. Sai/hết hạn/đã dùng đều false.
    #[cfg(test)]
    pub fn consume_setup_code(&mut self, code: &str) -> bool {
        let ok = self.check_setup_code(code);
        if ok {
            self.clear_setup_code();
        }
        ok
    }

    #[cfg(test)]
    pub fn setup_pending(&self) -> bool {
        self.setup_hash.is_some() && self.setup_expires_unix >= now_unix()
    }

    fn failure_key(username: &str, source_ip: &str) -> String {
        format!("{}|{}", username.to_ascii_lowercase(), source_ip)
    }

    /// Đang bị khoá tạm vì dò mật khẩu?
    pub fn is_locked(&self, username: &str, source_ip: &str) -> bool {
        self.failures
            .get(&Self::failure_key(username, source_ip))
            .map(|f| f.locked_until > now_unix())
            .unwrap_or(false)
    }

    /// Ghi một lần đăng nhập sai; trả true nếu lần này kích hoạt khoá tạm.
    pub fn record_failure(&mut self, username: &str, source_ip: &str) -> bool {
        // Trần bộ nhớ: tên đăng nhập bịa hàng loạt không làm phình bảng đếm
        // vô hạn; mục cũ hơn một giờ và không còn khoá bị dọn trước.
        if self.failures.len() > 4096 {
            let cutoff = now_unix().saturating_sub(3600);
            self.failures
                .retain(|_, f| f.locked_until > now_unix() || f.last_unix > cutoff);
            // Trần cứng: vẫn đầy thì bỏ mục không khoá cũ nhất, bảng đếm
            // không bao giờ phình vô hạn theo tên đăng nhập bịa.
            while self.failures.len() >= 8192 {
                let oldest = self
                    .failures
                    .iter()
                    .filter(|(_, f)| f.locked_until <= now_unix())
                    .min_by_key(|(_, f)| f.last_unix)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(key) => {
                        self.failures.remove(&key);
                    }
                    None => break,
                }
            }
        }
        let entry = self
            .failures
            .entry(Self::failure_key(username, source_ip))
            .or_default();
        entry.last_unix = now_unix();
        if entry.locked_until > now_unix() {
            return true;
        }
        entry.count += 1;
        if entry.count >= self.lock_threshold {
            entry.locked_until = now_unix() + self.lock_secs;
            entry.count = 0;
            true
        } else {
            false
        }
    }

    pub fn clear_failures(&mut self, username: &str, source_ip: &str) {
        self.failures
            .remove(&Self::failure_key(username, source_ip));
    }

    /// Tạo phiên mới; trả (token phiên, CSRF token) dạng rõ để gửi cho
    /// trình duyệt một lần — máy chủ chỉ giữ băm của cả hai.
    pub fn create_session(&mut self, username: &str) -> (String, String) {
        let now = now_unix();
        self.sessions.retain(|_, s| s.expires_unix > now);
        // Trần phiên đồng thời: đầy thì huỷ phiên hết hạn sớm nhất.
        while self.sessions.len() >= 4096 {
            let oldest = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.expires_unix)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(key) => {
                    self.sessions.remove(&key);
                }
                None => break,
            }
        }
        let tok = random_hex::<32>();
        let csrf = random_hex::<32>();
        self.sessions.insert(
            sha256_hex(tok.as_bytes()),
            Session {
                username: username.to_string(),
                csrf_hash: sha256_hex(csrf.as_bytes()),
                expires_unix: now + self.session_ttl_secs,
            },
        );
        (tok, csrf)
    }

    /// Tên đăng nhập của phiên còn hạn, nếu có. Phiên hết hạn bị xoá luôn.
    pub fn session_username(&mut self, tok: &str) -> Option<String> {
        let key = sha256_hex(tok.as_bytes());
        match self.sessions.get(&key) {
            Some(s) if s.expires_unix > now_unix() => Some(s.username.clone()),
            Some(_) => {
                self.sessions.remove(&key);
                None
            }
            None => None,
        }
    }

    pub fn check_csrf(&self, tok: &str, csrf: &str) -> bool {
        match self.sessions.get(&sha256_hex(tok.as_bytes())) {
            Some(s) if s.expires_unix > now_unix() => {
                constant_time_eq(&s.csrf_hash, &sha256_hex(csrf.as_bytes()))
            }
            _ => false,
        }
    }

    /// Sinh CSRF token mới cho phiên còn hạn và trả dạng rõ một lần. Dùng
    /// khi trình duyệt tải lại trang: máy chủ chỉ giữ băm nên không thể trả
    /// lại token cũ; token cũ hết hiệu lực ngay.
    pub fn rotate_csrf(&mut self, tok: &str) -> Option<String> {
        let key = sha256_hex(tok.as_bytes());
        match self.sessions.get_mut(&key) {
            Some(s) if s.expires_unix > now_unix() => {
                let csrf = random_hex::<32>();
                s.csrf_hash = sha256_hex(csrf.as_bytes());
                Some(csrf)
            }
            _ => None,
        }
    }

    pub fn destroy_session(&mut self, tok: &str) {
        self.sessions.remove(&sha256_hex(tok.as_bytes()));
    }

    /// Huỷ mọi phiên của một tài khoản (đổi/đặt lại mật khẩu, xoá tài khoản).
    pub fn destroy_user_sessions(&mut self, username: &str) {
        self.sessions
            .retain(|_, s| !s.username.eq_ignore_ascii_case(username));
    }
}

/// Lấy giá trị cookie theo tên từ header Cookie.
pub fn cookie_value(header: Option<&str>, name: &str) -> Option<String> {
    let header = header?;
    for part in header.split(';') {
        let part = part.trim();
        if let Some((key, value)) = part.split_once('=') {
            if key.trim() == name {
                let value = value.trim().trim_matches('"');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// Phân tích JSON object phẳng chỉ gồm giá trị chuỗi (đủ cho các API đăng
/// nhập/quản trị). Từ chối: không phải object, giá trị không phải chuỗi,
/// trùng khoá, ký tự thừa sau object, escape hỏng. Hỗ trợ đầy đủ escape
/// JSON kể cả \uXXXX và cặp surrogate.
pub fn parse_flat_json_object(text: &str) -> Option<HashMap<String, String>> {
    if text.len() > 16 * 1024 {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0usize;
    fn skip_ws(chars: &[char], pos: &mut usize) {
        while *pos < chars.len() && chars[*pos].is_whitespace() {
            *pos += 1;
        }
    }
    fn parse_string(chars: &[char], pos: &mut usize) -> Option<String> {
        if chars.get(*pos) != Some(&'"') {
            return None;
        }
        *pos += 1;
        let mut out = String::new();
        loop {
            let c = *chars.get(*pos)?;
            *pos += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let esc = *chars.get(*pos)?;
                    *pos += 1;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hex = |chars: &[char], pos: &mut usize| -> Option<u32> {
                                let mut value = 0u32;
                                for _ in 0..4 {
                                    let d = chars.get(*pos)?.to_digit(16)?;
                                    value = value * 16 + d;
                                    *pos += 1;
                                }
                                Some(value)
                            };
                            let first = hex(chars, pos)?;
                            if (0xD800..0xDC00).contains(&first) {
                                // Cặp surrogate: phải có \uXXXX thấp đi kèm.
                                if chars.get(*pos) != Some(&'\\')
                                    || chars.get(*pos + 1) != Some(&'u')
                                {
                                    return None;
                                }
                                *pos += 2;
                                let second = hex(chars, pos)?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return None;
                                }
                                let cp = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                                out.push(char::from_u32(cp)?);
                            } else if (0xDC00..0xE000).contains(&first) {
                                return None;
                            } else {
                                out.push(char::from_u32(first)?);
                            }
                        }
                        _ => return None,
                    }
                }
                c if (c as u32) < 0x20 => return None,
                c => out.push(c),
            }
        }
    }
    skip_ws(&chars, &mut pos);
    if chars.get(pos) != Some(&'{') {
        return None;
    }
    pos += 1;
    let mut map = HashMap::new();
    skip_ws(&chars, &mut pos);
    if chars.get(pos) == Some(&'}') {
        pos += 1;
        skip_ws(&chars, &mut pos);
        return if pos == chars.len() { Some(map) } else { None };
    }
    loop {
        skip_ws(&chars, &mut pos);
        let key = parse_string(&chars, &mut pos)?;
        if key.len() > 64 || map.len() >= 32 {
            return None;
        }
        skip_ws(&chars, &mut pos);
        if chars.get(pos) != Some(&':') {
            return None;
        }
        pos += 1;
        skip_ws(&chars, &mut pos);
        let value = parse_string(&chars, &mut pos)?;
        if value.len() > 4096 {
            return None;
        }
        if map.insert(key, value).is_some() {
            return None;
        }
        skip_ws(&chars, &mut pos);
        match chars.get(pos) {
            Some(',') => pos += 1,
            Some('}') => {
                pos += 1;
                break;
            }
            _ => return None,
        }
    }
    skip_ws(&chars, &mut pos);
    if pos == chars.len() {
        Some(map)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(tag: &str) -> String {
        let dir =
            std::env::temp_dir().join(format!("sdwan-auth-test-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("reg.tsv").to_string_lossy().to_string()
    }

    #[test]
    fn argon2id_hash_verify_roundtrip() {
        let pw = "mat-khau-du-dai-123";
        let phc = hash_password(pw).unwrap();
        assert!(phc.starts_with("$argon2id$"), "{phc}");
        assert!(!phc.contains(pw));
        assert!(verify_password(pw, &phc));
        assert!(!verify_password("mat-khau-sai-hoan-toan", &phc));
        assert!(!verify_password(pw, "khong-phai-phc"));
        // Cùng mật khẩu, muối khác nhau -> băm khác nhau.
        assert_ne!(phc, hash_password(pw).unwrap());
    }

    #[test]
    fn username_and_password_rules() {
        assert!(valid_username("admin"));
        assert!(valid_username("nguoi.xem-1_2"));
        assert!(!valid_username("ab"));
        assert!(!valid_username("co khoang trang"));
        assert!(!valid_username("tab\ttrong-ten"));
        assert!(!valid_username(&"a".repeat(33)));
        assert!(valid_password("du-dai-10-ky-tu"));
        assert!(!valid_password("ngan"));
        assert!(!valid_password("co\nxuong-dong-trong-mat-khau"));
    }

    #[test]
    fn accounts_roundtrip_atomic_0600_and_malformed_loud() {
        let store = temp_store("roundtrip");
        assert!(load_accounts(&store).unwrap().is_empty());
        let accounts = vec![Account {
            username: "admin".to_string(),
            role: Role::Admin,
            phc: hash_password("mat-khau-du-dai-123").unwrap(),
            created_unix: 123,
        }];
        save_accounts(&store, &accounts).unwrap();
        let loaded = load_accounts(&store).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].username, "admin");
        assert_eq!(loaded[0].role, Role::Admin);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(accounts_path(&store))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::write(accounts_path(&store), "hong\n").unwrap();
        assert!(load_accounts(&store).is_err());
    }

    #[test]
    fn setup_code_one_time_only_when_no_accounts() {
        let (mut state, code) = AuthState::new(false, 3600, 5, 300);
        let code = code.expect("chưa có tài khoản phải có mã thiết lập");
        assert!(state.setup_pending());
        assert!(!state.consume_setup_code("sai-ma-hoan-toan-0000"));
        assert!(state.consume_setup_code(&code));
        assert!(!state.consume_setup_code(&code), "mã dùng lại được");
        let (state2, code2) = AuthState::new(true, 3600, 5, 300);
        assert!(code2.is_none(), "đã có tài khoản không sinh mã thiết lập");
        assert!(!state2.setup_pending());
    }

    #[test]
    fn session_lifecycle_csrf_and_expiry() {
        let (mut state, _) = AuthState::new(true, 3600, 5, 300);
        let (tok, csrf) = state.create_session("admin");
        assert_eq!(tok.len(), 64);
        assert_eq!(state.session_username(&tok).as_deref(), Some("admin"));
        assert!(state.check_csrf(&tok, &csrf));
        assert!(!state.check_csrf(&tok, "csrf-sai"));
        assert!(!state.check_csrf("token-sai", &csrf));
        // Máy chủ chỉ giữ băm: token rõ không nằm trong khoá phiên.
        assert!(!state.sessions.contains_key(&tok));
        state.destroy_session(&tok);
        assert!(state.session_username(&tok).is_none());
        // Đổi mật khẩu huỷ mọi phiên của tài khoản, phiên người khác còn.
        let (tok_a, _) = state.create_session("admin");
        let (tok_b, _) = state.create_session("nguoi-xem");
        state.destroy_user_sessions("ADMIN");
        assert!(state.session_username(&tok_a).is_none());
        assert_eq!(state.session_username(&tok_b).as_deref(), Some("nguoi-xem"));
        // Hết hạn: TTL 0 bị kẹp tối thiểu 1 giây nên sửa trực tiếp hạn.
        let key = sha256_hex(tok_b.as_bytes());
        state.sessions.get_mut(&key).unwrap().expires_unix = now_unix() - 1;
        assert!(state.session_username(&tok_b).is_none());
    }

    #[test]
    fn lockout_after_threshold_and_clear_on_success() {
        let (mut state, _) = AuthState::new(true, 3600, 3, 300);
        assert!(!state.record_failure("admin", "127.0.0.1"));
        assert!(!state.record_failure("admin", "127.0.0.1"));
        assert!(!state.is_locked("admin", "127.0.0.1"));
        assert!(state.record_failure("admin", "127.0.0.1"));
        assert!(state.is_locked("admin", "127.0.0.1"));
        assert!(
            state.is_locked("ADMIN", "127.0.0.1"),
            "không phân biệt hoa thường"
        );
        assert!(!state.is_locked("admin", "10.0.0.9"), "khoá theo nguồn");
        state.clear_failures("admin", "127.0.0.1");
        assert!(!state.is_locked("admin", "127.0.0.1"));
    }

    #[test]
    fn flat_json_parser_strict() {
        let map =
            parse_flat_json_object(r#"{"username":"admin","note":"a\"b\\c\ndAé😀"}"#).unwrap();
        assert_eq!(map["username"], "admin");
        assert_eq!(map["note"], "a\"b\\c\ndAé😀");
        assert!(parse_flat_json_object("{}").unwrap().is_empty());
        for bad in [
            "",
            "[]",
            "{\"a\":1}",
            "{\"a\":\"b\",\"a\":\"c\"}",
            "{\"a\":\"b\"} thua",
            "{\"a\":\"b\"",
            "{\"a\":\"\\uD800\"}",
            "{\"a\":\"\\x\"}",
        ] {
            assert!(parse_flat_json_object(bad).is_none(), "phải từ chối: {bad}");
        }
    }

    #[test]
    fn phc_params_outside_safe_range_rejected() {
        let phc = hash_password("mat-khau-du-dai-123").unwrap();
        assert!(valid_phc_params(&phc));
        // m khổng lồ trong file bị sửa phải bị từ chối trước khi verify.
        let evil = phc.replacen("m=19456", "m=999999999", 1);
        assert_ne!(evil, phc);
        assert!(!valid_phc_params(&evil));
        let evil_t = phc.replacen("t=2", "t=999", 1);
        assert!(!valid_phc_params(&evil_t));
        let line = format!("admin\tadmin\t{evil}\t123\n");
        assert!(parse_accounts(&line).is_err());
    }

    /// Property/fuzz mức lab cho parser JSON + file tài khoản: đột biến xác
    /// định, bất biến không panic và kết quả parse được luôn qua validate.
    #[test]
    fn parser_fuzz_mutations_never_panic() {
        let phc = hash_password("mat-khau-du-dai-123").unwrap();
        let seed_json = "{\"username\":\"admin\",\"password\":\"x\"}".to_string();
        let seed_accounts = format!("admin\tadmin\t{phc}\t123\n");
        let mut state: u64 = 0xA17C_2026_1226;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..3000 {
            for seed in [&seed_json, &seed_accounts] {
                let mut bytes = seed.clone().into_bytes();
                for _ in 0..(next() % 5) {
                    if bytes.is_empty() {
                        break;
                    }
                    let i = (next() as usize) % bytes.len();
                    match next() % 3 {
                        0 => bytes[i] = b'!' + (next() % 90) as u8,
                        1 => {
                            bytes.remove(i);
                        }
                        _ => bytes.insert(i, b'"'),
                    }
                }
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if let Some(map) = parse_flat_json_object(&text) {
                    assert!(map.len() <= 32);
                    assert!(map.values().all(|v| v.len() <= 4096));
                }
                if let Ok(accounts) = parse_accounts(&text) {
                    assert!(accounts.iter().all(|a| valid_phc_params(&a.phc)));
                }
            }
        }
    }

    #[test]
    fn cookie_parsing() {
        assert_eq!(
            cookie_value(Some("a=1; sdwan_session=abc123; b=2"), SESSION_COOKIE).as_deref(),
            Some("abc123")
        );
        assert_eq!(cookie_value(Some("a=1"), SESSION_COOKIE), None);
        assert_eq!(cookie_value(None, SESSION_COOKIE), None);
        assert_eq!(cookie_value(Some("sdwan_session="), SESSION_COOKIE), None);
    }

    #[test]
    fn audit_log_has_events_without_secrets() {
        let store = temp_store("audit");
        append_audit(&store, "login_fail", "admin", "-", "rejected");
        append_audit(&store, "user_create", "admin", "nguoi-xem", "ok");
        let text = std::fs::read_to_string(audit_path(&store)).unwrap();
        assert!(text.contains("login_fail\tadmin"));
        assert!(text.contains("user_create\tadmin\tnguoi-xem\tok"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(audit_path(&store))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn audit_checked_fails_closed_when_log_unwritable() {
        let store = temp_store("audit-checked");
        // Audit path là thư mục: preflight và ghi đều phải báo lỗi thật,
        // không nuốt lỗi như bản best-effort.
        std::fs::create_dir_all(audit_path(&store)).unwrap();
        assert!(audit_writable(&store).is_err());
        assert!(
            append_audit_checked(&store, "signing_key_revoke", "server-file", "-", "ok").is_err()
        );
        std::fs::remove_dir_all(audit_path(&store)).unwrap();
        assert!(audit_writable(&store).is_ok());
        assert!(
            append_audit_checked(&store, "signing_key_revoke", "server-file", "-", "ok").is_ok()
        );
    }

    #[test]
    fn audit_rotation_caps_total_and_keeps_newest() {
        let store = temp_store("audit-rotate");
        // Trần nhỏ để kiểm xoay: ghi nhiều dòng, tổng hai thế hệ bị chặn
        // khoảng hai lần trần và dòng mới nhất luôn ở file hiện tại.
        for i in 0..40 {
            append_audit_with_limit(
                &store,
                "login_fail",
                &format!("user-{i}"),
                "-",
                "rejected",
                512,
            )
            .unwrap();
        }
        let current = std::fs::metadata(audit_path(&store)).unwrap().len();
        let prev = std::fs::metadata(audit_prev_path(&store)).unwrap().len();
        assert!(current <= 512, "file hiện tại {current} vượt trần 512");
        assert!(prev <= 512, "thế hệ xoay {prev} vượt trần 512");
        let text = std::fs::read_to_string(audit_path(&store)).unwrap();
        assert!(text.contains("user-39"), "dòng mới nhất phải còn: {text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [audit_path(&store), audit_prev_path(&store)] {
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{path}");
            }
        }
        // Xoay không được khi `.1` là thư mục: lỗi thật, file hiện tại
        // còn nguyên (fail-closed, không ghi tiếp vô trần).
        std::fs::remove_file(audit_prev_path(&store)).unwrap();
        std::fs::create_dir_all(audit_prev_path(&store)).unwrap();
        let before = std::fs::read(audit_path(&store)).unwrap();
        std::fs::write(audit_path(&store), vec![b'x'; 512]).unwrap();
        assert!(audit_writable_with_limit(&store, 512).is_err());
        assert!(
            append_audit_with_limit(&store, "login_fail", "user-x", "-", "rejected", 512).is_err()
        );
        assert_eq!(
            std::fs::metadata(audit_path(&store)).unwrap().len(),
            512,
            "xoay lỗi không được cắt file hiện tại"
        );
        let _ = before;
        std::fs::remove_dir_all(audit_prev_path(&store)).unwrap();
        assert!(audit_writable_with_limit(&store, 512).is_ok());
        assert_eq!(
            std::fs::metadata(audit_prev_path(&store)).unwrap().len(),
            512
        );
    }

    #[test]
    fn audit_concurrent_appends_lose_no_lines_under_rotation() {
        let store = temp_store("audit-concurrent");
        let mut handles = Vec::new();
        for t in 0..8 {
            let store = store.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..25 {
                    append_audit_with_limit(
                        &store,
                        "login_fail",
                        &format!("t{t}-u{i}"),
                        "-",
                        "rejected",
                        4096,
                    )
                    .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        // Mọi dòng còn lại (hai thế hệ) đều nguyên vẹn 5 trường; xoay chỉ
        // bỏ thế hệ cũ nhất khi vượt trần, không xé dòng đang ghi.
        let mut lines = 0;
        for path in [audit_prev_path(&store), audit_path(&store)] {
            let text = std::fs::read_to_string(&path).unwrap();
            for line in text.lines() {
                assert_eq!(line.split('\t').count(), 5, "dòng audit xé: {line}");
                lines += 1;
            }
        }
        assert!(lines > 0 && lines <= 200, "số dòng còn lại: {lines}");
    }

    #[test]
    fn password_work_limit_caps_and_releases() {
        let limit = PasswordWorkLimit::new(2);
        let first = limit.try_acquire().expect("chỗ 1");
        let second = limit.try_acquire().expect("chỗ 2");
        assert!(limit.try_acquire().is_none(), "vượt trần phải từ chối");
        drop(first);
        let third = limit.try_acquire().expect("nhả chỗ rồi lấy lại được");
        drop(second);
        drop(third);
        assert!(limit.try_acquire().is_some());
    }

    #[test]
    fn cookie_value_fuzz_never_panic_and_stays_bounded() {
        let seed = "a=1; sdwan_session=abc123; b=2";
        let mut state: u64 = 0xc001_2026_1227;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..4000 {
            let mut bytes = seed.as_bytes().to_vec();
            for _ in 0..(next() % 5) {
                if bytes.is_empty() {
                    break;
                }
                let i = (next() as usize) % bytes.len();
                match next() % 3 {
                    0 => bytes[i] = b'!' + (next() % 90) as u8,
                    1 => {
                        bytes.remove(i);
                    }
                    _ => bytes.insert(i, b';'),
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            if let Some(value) = cookie_value(Some(&text), SESSION_COOKIE) {
                assert!(!value.is_empty());
                assert!(!value.contains(';'), "giá trị cookie chứa ;: {value}");
                assert!(value.len() <= text.len());
            }
            let _ = valid_username(&text);
            let _ = valid_password(&text);
        }
    }
}
