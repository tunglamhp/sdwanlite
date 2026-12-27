//! Controller tối thiểu (giai đoạn 2).
//!
//! Giao thức dòng qua TLS (rustls). Controller tự sinh chứng chỉ nếu chưa có;
//! edge ghim vân tay SHA-256 của chứng chỉ (pinning) — vân tay in ra khi
//! controller khởi động để quản trị viên chuyển cho edge qua kênh tin cậy.
//! - `ENROLL <site> <edge> <public_key> <code> [endpoint]` -> `OK <overlay_ip>`
//!   Mã đăng ký một lần do `issue-code` phát, gắn site/edge, hết hạn 24h,
//!   lưu dạng băm SHA-256 và bị tiêu huỷ ngay sau lần dùng đúng đầu tiên.
//! - `PEERS <site> <edge>` (edge đã đăng ký) -> các dòng PEER, kết thúc `END`
//! - `POLICY` -> chính sách 3 lớp lưu lượng, kết thúc `END`
//! - `REPORT <site> <edge> <rtt_ms> <loss_x10> [jitter_x10|-] [path]`
//!   (mTLS như PEERS) -> `OK reported`: edge báo số đo đường (độ trễ
//!   mili-giây, mất gói/jitter phần trăm/mili-giây nhân 10, tên đường);
//!   số ngoài trần bị từ chối. Lần liên lạc gần nhất ghi ở
//!   `<store>.seen.tsv`, lịch sử đo ở `<store>.history.tsv` (cả hai 0600;
//!   lịch sử giữ tối đa 30 ngày và 50.000 mẫu mới nhất, console báo SLA
//!   7 ngày kèm mẫu số). Dạng REPORT cũ 2 số vẫn được nhận (jitter chưa
//!   rõ, đường `-`).
//! - `MEASURE <site> <edge>` (mTLS như PEERS): controller tự đo kênh
//!   điều khiển tới edge bằng 10 thử thách ECHO nonce ngẫu nhiên, tự bấm
//!   giờ RTT/jitter/mất gói (không tin số edge tự báo), ghi lịch sử nhãn
//!   nguồn controller-measured, đường `control`; giới hạn 1 lần/10 giây
//!   mỗi edge. Đây là số đo kênh điều khiển, không phải đường dữ liệu.
//! - `backup <store> <file>`, `verify-backup <file>`,
//!   `restore <store> <file>`: sao lưu mã hoá một file 0600 (Argon2id +
//!   AES-256-GCM, mật khẩu qua SDWAN_BACKUP_PASSWORD hoặc stdin khi đặt
//!   SDWAN_BACKUP_PASSWORD_STDIN=1, không qua argv) gồm sổ/tài khoản/
//!   audit/seen/lịch sử/khoá ký/chứng chỉ kèm manifest SHA-256 từng
//!   file và checksum toàn gói trong phần rõ; gói cũ chưa mã hoá vẫn
//!   đọc được kèm cảnh báo. Khôi phục kiểm chứng trước/sau, ghi nguyên
//!   tử từng file, lỗi thì quay về trạng thái trước khôi phục. Controller
//!   và console giữ khoá chia sẻ `<store>.<vai>.running.lock` suốt đời
//!   tiến trình; khôi phục khi còn tiến trình cùng sổ đang chạy bị từ
//!   chối fail-closed (audit `controller_restore_blocked`, chưa chạm
//!   thành phần nào) kèm hướng dẫn dừng rồi chạy lại — xem
//!   `try_acquire_restore_locks`.
//! - `CONFIG <site> <edge>` (mTLS như PEERS) -> gói cấu hình ký Ed25519:
//!   phiên bản tăng đơn điệu bền, chính sách 3 lớp + mạng site (dòng SITE:
//!   LAN/MTU/DNS từng site, khi đã khai) + peer, dòng SIGNATURE, END.
//! - `set-site-network <store> <site> <lan_cidr> [mtu|-] [dns_csv|-]`,
//!   `clear-site-network <store> <site>`, `list-site-networks <store>` ->
//!   khai/xoá/liệt kê mạng LAN của site qua truy cập file máy chủ, có audit;
//!   LAN chồng site khác/overlay/dải đặc biệt bị từ chối ngay khi khai.
//! - `signing-pubkey <store>` -> in khoá công khai ký cấu hình để ghim ở edge.
//! - `rotate-signing-key|revoke-signing-key|rollback-signing-key|
//!   purge-previous-signing-key <store>` -> xoay/thu hồi khoá ký kèm tuyên
//!   bố do khoá cũ ký cho edge (cần khởi động lại controller).
//! - `recover-admin <store> <username>` -> khôi phục admin qua truy cập
//!   file máy chủ, mật khẩu từ biến môi trường, có audit.
//! - `console <store> [addr] [--tls|--http]` -> console web lab có đăng
//!   nhập/phân quyền admin/viewer. Mặc định TLS tích hợp chứng chỉ tự
//!   sinh (vân tay in ra để so khớp/ghim, cookie Secure mặc định);
//!   `--http` chỉ nghe loopback.
//! - `PING` -> `PONG`
//!
//! Sổ đăng ký và mã chờ lưu chung một file TSV, một lần rename nguyên tử; chứng chỉ/khoá TLS ở
//! `<store>.cert.der` / `<store>.key.der` (khoá riêng đặt quyền 0600).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

mod auth;

use sdwan_core::{
    canonical_overlay_ip, hex_decode, hex_encode, parse_site_line, render_site_line,
    rotation_statement, sign_bytes, signing_public_key_hex, valid_cert_fingerprint, valid_endpoint,
    valid_name, valid_wireguard_public_key, Cidr, EdgeRecord, OverlayAllocator, SignedConfig,
    SiteNetwork, DEFAULT_WG_MTU,
};

/// Khoá mutex fail-closed: nếu mutex đã bị poison (một thread panic khi
/// đang giữ khoá, trạng thái có thể dở dang) thì từ chối thao tác thay vì
/// tiếp tục trên trạng thái không chắc chắn hoặc panic dây chuyền.
fn lock_mutex<'a, T>(mutex: &'a Mutex<T>) -> Option<MutexGuard<'a, T>> {
    mutex.lock().ok()
}

/// Tên file tạm duy nhất cho ghi nguyên tử: pid + thời gian nano + bộ đếm,
/// nên tmp sót từ lần crash trước không chặn lần ghi sau và hai tiến trình
/// không giẫm nhau. File tạm luôn tạo mới (create_new) quyền 0600.
fn unique_tmp_path(path: &str) -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{path}.tmp{}-{nanos}-{n}", std::process::id())
}

/// Ghi file mới quyền cho trước ngay từ lúc tạo (không cửa sổ umask,
/// không đi theo symlink có sẵn vì create_new).
fn write_new_file(path: &str, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    sync_parent_dir(path)
}

fn sync_parent_dir(path: &str) -> std::io::Result<()> {
    let parent = std::path::Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::File::open(parent)?.sync_all()
}

/// Ghi nguyên tử một file bí mật/nội dung: tmp duy nhất 0600 + fsync +
/// rename + sync thư mục; lỗi ở bất kỳ bước nào cũng dọn tmp, không sót.
fn write_atomic_secret(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = unique_tmp_path(path);
    let result = (|| -> std::io::Result<()> {
        write_new_file(&tmp, bytes, 0o600)?;
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        sync_parent_dir(path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Đọc file có trần kích thước (fail-closed khi vượt trần).
fn read_bounded_file(path: &str, max: u64) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file-too-large",
        ));
    }
    Ok(buf)
}

struct PendingCode {
    site: String,
    edge: String,
    code_hash_hex: String,
    expires_unix: u64,
}

/// Mạng LAN đã khai cho một site. MTU vắng mặt (`None`) nghĩa là edge
/// dùng mặc định 1420; DNS rỗng nghĩa là không phát dòng DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SiteNet {
    lan: Cidr,
    mtu: Option<u16>,
    dns: Vec<std::net::Ipv4Addr>,
}

impl SiteNet {
    fn network(&self) -> SiteNetwork {
        SiteNetwork {
            lan: self.lan,
            mtu: self.mtu.unwrap_or(DEFAULT_WG_MTU),
            dns: self.dns.clone(),
        }
    }

    fn site_line(&self, site: &str) -> String {
        render_site_line(site, self.lan, self.mtu, &self.dns)
    }
}

struct Registry {
    edges: BTreeMap<(String, String), EdgeRecord>,
    site_networks: BTreeMap<String, SiteNet>,
    codes: Vec<PendingCode>,
    allocator: OverlayAllocator,
    config_version: u64,
    store_path: String,
    /// Đếm lần đăng ký sai mã theo site/edge (chỉ trong bộ nhớ): chặn dò
    /// mã đăng ký và cạn tài nguyên; không lưu đĩa.
    enroll_failures: std::collections::HashMap<String, (u32, u64)>,
    /// Lần MEASURE gần nhất theo site|edge (chỉ bộ nhớ): giới hạn tần
    /// suất đo độc lập, chống biến controller thành máy phát echo.
    measure_last: std::collections::HashMap<String, u64>,
}

fn sha256_hex(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn random_bytes<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Một dòng lần liên lạc gần nhất của edge: site, edge, thời điểm unix,
/// độ trễ mili-giây và mất gói (% nhân 10) do edge tự báo qua REPORT;
/// `-` khi chưa báo số đo. File `<store>.seen.tsv` quyền 0600, ghi nguyên
/// tử dưới cùng khoá file với sổ đăng ký (người gọi đã giữ khoá).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SeenEntry {
    unix: u64,
    rtt_ms: Option<u32>,
    loss_x10: Option<u32>,
    /// Nguồn của số đo: "edge" (tự báo) hoặc "controller" (tự đo);
    /// None khi chưa có số đo. File cũ 5 trường đọc thành nguồn edge.
    source: Option<&'static str>,
}

const SEEN_MAX_ENTRIES: usize = 4096;
/// Quá 5 phút không liên lạc xác thực = mất kết nối trên console.
const SEEN_LOST_AFTER_S: u64 = 300;
/// Ngưỡng suy thoái trùng lớp realtime của POLICY: trễ >= 150 ms hoặc
/// mất gói >= 2,0% (20 phần mười phần trăm).
const DEGRADED_RTT_MS: u32 = 150;
const DEGRADED_LOSS_X10: u32 = 20;

fn seen_path(store: &str) -> String {
    format!("{store}.seen.tsv")
}

fn parse_seen(text: &str) -> Result<BTreeMap<(String, String), SeenEntry>, String> {
    let mut map = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let bad = || format!("seen line {} invalid", i + 1);
        if !(f.len() == 5 || f.len() == 6) || !valid_name(f[0]) || !valid_name(f[1]) {
            return Err(bad());
        }
        let source = match f.get(5) {
            None | Some(&"edge") => Some("edge"),
            Some(&"controller") => Some("controller"),
            Some(&"-") => None,
            _ => return Err(bad()),
        };
        let unix: u64 = f[2].parse().map_err(|_| bad())?;
        let num = |v: &str, max: u32| -> Result<Option<u32>, String> {
            if v == "-" {
                return Ok(None);
            }
            let n: u32 = v.parse().map_err(|_| bad())?;
            if n > max || v != n.to_string() {
                return Err(bad());
            }
            Ok(Some(n))
        };
        let entry = SeenEntry {
            unix,
            rtt_ms: num(f[3], 10_000)?,
            loss_x10: num(f[4], 1_000)?,
            source: if f[3] == "-" && f[4] == "-" {
                None
            } else {
                source
            },
        };
        if map
            .insert((f[0].to_string(), f[1].to_string()), entry)
            .is_some()
        {
            return Err(bad());
        }
        if map.len() > SEEN_MAX_ENTRIES {
            return Err(bad());
        }
    }
    Ok(map)
}

/// Ghi lần liên lạc xác thực. Người gọi PHẢI đang giữ khoá file của sổ
/// (store_lock) để hai tiến trình không ghi đè nhau. Lỗi ghi seen không
/// chặn lệnh chính (PEERS/CONFIG/ENROLL vẫn thành công) nhưng REPORT thì
/// báo lỗi rõ vì đó là toàn bộ mục đích của lệnh.
fn record_seen(
    store: &str,
    site: &str,
    edge: &str,
    metrics: Option<(u32, u32, &'static str)>,
) -> std::io::Result<()> {
    let path = seen_path(store);
    let mut map = match read_bounded_file(&path, 1024 * 1024) {
        // File seen hỏng: bắt đầu lại từ trống (tự lành), console báo
        // chưa rõ cho tới lần liên lạc xác thực tiếp theo, không bịa số.
        Ok(bytes) => parse_seen(&String::from_utf8_lossy(&bytes)).unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => return Err(e),
    };
    if map.len() >= SEEN_MAX_ENTRIES && !map.contains_key(&(site.to_string(), edge.to_string())) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "seen-full",
        ));
    }
    let prev = map.get(&(site.to_string(), edge.to_string()));
    let (rtt_ms, loss_x10, source) = match metrics {
        Some((r, l, src)) => (Some(r), Some(l), Some(src)),
        None => (
            prev.and_then(|e| e.rtt_ms),
            prev.and_then(|e| e.loss_x10),
            prev.and_then(|e| e.source),
        ),
    };
    map.insert(
        (site.to_string(), edge.to_string()),
        SeenEntry {
            unix: now_unix(),
            rtt_ms,
            loss_x10,
            source,
        },
    );
    let mut out = String::new();
    for ((site, edge), e) in &map {
        out.push_str(&format!(
            "{site}\t{edge}\t{}\t{}\t{}\t{}\n",
            e.unix,
            e.rtt_ms
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            e.loss_x10
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            e.source.unwrap_or("-")
        ));
    }
    write_atomic_secret(&path, out.as_bytes())
}

/// Trạng thái cảnh báo suy từ lần liên lạc gần nhất, tại thời điểm `now`.
fn seen_state(entry: Option<&SeenEntry>, now: u64) -> (&'static str, Option<u64>) {
    let Some(e) = entry else {
        return ("unknown", None);
    };
    let age = now.saturating_sub(e.unix);
    if age > SEEN_LOST_AFTER_S {
        return ("lost", Some(age));
    }
    let degraded = e.rtt_ms.is_some_and(|r| r >= DEGRADED_RTT_MS)
        || e.loss_x10.is_some_and(|l| l >= DEGRADED_LOSS_X10);
    (if degraded { "degraded" } else { "ok" }, Some(age))
}

// ---- Lịch sử chất lượng đường + SLA ------------------------------------
// Mỗi REPORT xác thực và mỗi MEASURE của controller thêm một mẫu vào
// `<store>.history.tsv` (0600, ghi nguyên tử dưới khoá sổ): unix, site,
// edge, đường, rtt_ms, jitter_x10 (mili-giây nhân 10, `-` khi edge cũ
// không báo), loss_x10, nguồn đo (`edge` tự báo / `controller` tự đo;
// file cũ 7 trường đọc thành nguồn edge). Không chứa
// secret/nội dung lưu lượng. Retention rõ: tối đa 30 ngày VÀ tối đa
// 50.000 mẫu mới nhất (trần nào chạm trước thì cắt theo trần đó); mẫu
// cùng site/edge/đường trong 10 giây bị gộp thành mẫu mới nhất để một
// edge báo dồn dập không đẩy lịch sử của edge khác ra ngoài trần.
const HISTORY_RETENTION_S: u64 = 30 * 86_400;
const HISTORY_MAX_ENTRIES: usize = 50_000;
const HISTORY_MAX_BYTES: u64 = 4 * 1024 * 1024;
const SLA_WINDOW_S: u64 = 7 * 86_400;

#[derive(Debug, Clone, PartialEq, Eq)]
struct HistoryEntry {
    unix: u64,
    site: String,
    edge: String,
    path: String,
    rtt_ms: u32,
    jitter_x10: Option<u32>,
    loss_x10: u32,
    source: &'static str,
}

fn history_path(store: &str) -> String {
    format!("{store}.history.tsv")
}

fn parse_history(text: &str) -> Result<Vec<HistoryEntry>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let bad = || format!("history line {} invalid", i + 1);
        if !(f.len() == 7 || f.len() == 8)
            || !valid_name(f[1])
            || !valid_name(f[2])
            || !(f[3] == "-" || valid_name(f[3]))
        {
            return Err(bad());
        }
        let num = |v: &str, max: u32| -> Result<u32, String> {
            let n: u32 = v.parse().map_err(|_| bad())?;
            if n > max || v != n.to_string() {
                return Err(bad());
            }
            Ok(n)
        };
        let unix: u64 = f[0].parse().map_err(|_| bad())?;
        if f[0] != unix.to_string() {
            return Err(bad());
        }
        out.push(HistoryEntry {
            unix,
            site: f[1].to_string(),
            edge: f[2].to_string(),
            path: f[3].to_string(),
            rtt_ms: num(f[4], 10_000)?,
            jitter_x10: if f[5] == "-" {
                None
            } else {
                Some(num(f[5], 10_000)?)
            },
            loss_x10: num(f[6], 1_000)?,
            source: match f.get(7) {
                None | Some(&"edge") => "edge",
                Some(&"controller") => "controller",
                _ => return Err(bad()),
            },
        });
        if out.len() > HISTORY_MAX_ENTRIES {
            return Err(bad());
        }
    }
    Ok(out)
}

/// Cắt lịch sử theo retention + trần mẫu + gộp mẫu dồn dập, tại `now`.
/// Mẫu ở tương lai quá 300 giây (lệch đồng hồ bất thường) bị loại để
/// không làm sai khoảng báo cáo.
fn prune_history(mut entries: Vec<HistoryEntry>, now: u64) -> Vec<HistoryEntry> {
    let from = now.saturating_sub(HISTORY_RETENTION_S);
    entries.retain(|e| e.unix >= from && e.unix <= now.saturating_add(300));
    entries.sort_by_key(|e| e.unix);
    // Gộp: mẫu mới hơn trong 10 giây cùng site/edge/đường thay mẫu cũ.
    let mut kept: Vec<HistoryEntry> = Vec::with_capacity(entries.len());
    for e in entries {
        if let Some(prev) = kept.iter_mut().rev().find(|p: &&mut HistoryEntry| {
            p.site == e.site && p.edge == e.edge && p.path == e.path && p.source == e.source
        }) {
            if e.unix.saturating_sub(prev.unix) < 10 {
                *prev = e;
                continue;
            }
        }
        kept.push(e);
    }
    if kept.len() > HISTORY_MAX_ENTRIES {
        kept.drain(..kept.len() - HISTORY_MAX_ENTRIES);
    }
    kept
}

fn render_history(entries: &[HistoryEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            e.unix,
            e.site,
            e.edge,
            e.path,
            e.rtt_ms,
            e.jitter_x10
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            e.loss_x10,
            e.source
        ));
    }
    out
}

/// Ghi một mẫu lịch sử. Người gọi giữ khoá sổ. File lịch sử hỏng: lỗi rõ
/// (không tự xoá bằng chứng), REPORT báo storage để vận hành viên xử lý.
#[allow(clippy::too_many_arguments)]
fn record_history(
    store: &str,
    site: &str,
    edge: &str,
    path: &str,
    rtt_ms: u32,
    jitter_x10: Option<u32>,
    loss_x10: u32,
    source: &'static str,
) -> std::io::Result<()> {
    let file = history_path(store);
    let mut entries = match read_bounded_file(&file, HISTORY_MAX_BYTES) {
        Ok(bytes) => parse_history(&String::from_utf8_lossy(&bytes))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "history-corrupt"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    // Trần đường phân biệt mỗi edge: edge xác thực không được bịa vô hạn
    // tên đường làm phình báo cáo SLA/lịch sử của người khác.
    let mut paths: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for e in entries.iter().filter(|e| e.site == site && e.edge == edge) {
        paths.insert(e.path.as_str());
    }
    if !paths.contains(path) && paths.len() >= 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "too-many-paths",
        ));
    }
    let now = now_unix();
    entries.push(HistoryEntry {
        unix: now,
        site: site.to_string(),
        edge: edge.to_string(),
        path: path.to_string(),
        rtt_ms,
        jitter_x10,
        loss_x10,
        source,
    });
    let entries = prune_history(entries, now);
    write_atomic_secret(&file, render_history(&entries).as_bytes())
}

/// Số thập phân một chữ số từ tử/mẫu nguyên (tránh float trong JSON).
fn decimal1(numerator: u64, denominator: u64) -> String {
    if denominator == 0 {
        return "null".to_string();
    }
    let x10 = numerator * 10 / denominator;
    format!("{}.{}", x10 / 10, x10 % 10)
}

/// JSON SLA 7 ngày theo site/edge/đường: tỉ lệ đạt luôn kèm mẫu số
/// (ok_samples/samples), khoảng thời gian from/to, ngưỡng rõ ràng.
/// Đạt = rtt < 150 ms và mất gói < 2,0% (cùng ngưỡng cảnh báo suy thoái).
/// Không mẫu = paths rỗng trung thực; lịch sử hỏng = history_unreadable.
fn sla_json(history_text: Option<&str>, now: u64) -> String {
    let from = now.saturating_sub(SLA_WINDOW_S);
    let head = format!(
        "\"window_days\":7,\"from_unix\":{from},\"to_unix\":{now},\"rtt_threshold_ms\":{DEGRADED_RTT_MS},\"loss_threshold_x10\":{DEGRADED_LOSS_X10},\"retention_days\":30"
    );
    let entries = match history_text {
        None => Vec::new(),
        Some(text) => match parse_history(text) {
            Ok(entries) => entries,
            Err(_) => {
                return format!("{{{head},\"history_unreadable\":true,\"paths\":[]}}");
            }
        },
    };
    // (samples, ok, rtt_sum, jitter_sum_x10, jitter_n, loss_sum_x10, first, last)
    type Agg = (u64, u64, u64, u64, u64, u64, u64, u64);
    let mut groups: BTreeMap<(String, String, String, &'static str), Agg> = BTreeMap::new();
    for e in entries.iter().filter(|e| e.unix >= from && e.unix <= now) {
        let a = groups
            .entry((e.site.clone(), e.edge.clone(), e.path.clone(), e.source))
            .or_insert((0, 0, 0, 0, 0, 0, e.unix, e.unix));
        a.0 += 1;
        if e.rtt_ms < DEGRADED_RTT_MS && e.loss_x10 < DEGRADED_LOSS_X10 {
            a.1 += 1;
        }
        a.2 += e.rtt_ms as u64;
        if let Some(j) = e.jitter_x10 {
            a.3 += j as u64;
            a.4 += 1;
        }
        a.5 += e.loss_x10 as u64;
        a.6 = a.6.min(e.unix);
        a.7 = a.7.max(e.unix);
    }
    let paths: Vec<String> = groups
        .iter()
        .map(|((site, edge, path, source), a)| {
            format!(
                "{{\"site\":\"{}\",\"edge\":\"{}\",\"path\":\"{}\",\"source\":\"{}\",\"samples\":{},\"ok_samples\":{},\"sla_percent\":{},\"avg_rtt_ms\":{},\"avg_jitter_ms\":{},\"avg_loss_percent\":{},\"first_unix\":{},\"last_unix\":{}}}",
                json_escape(site),
                json_escape(edge),
                json_escape(path),
                if *source == "controller" {
                    "controller-measured"
                } else {
                    "edge-reported"
                },
                a.0,
                a.1,
                decimal1(a.1 * 100, a.0),
                decimal1(a.2, a.0),
                if a.4 == 0 {
                    "null".to_string()
                } else {
                    decimal1(a.3, a.4 * 10)
                },
                decimal1(a.5, a.0 * 10),
                a.6,
                a.7
            )
        })
        .collect();
    format!(
        "{{{head},\"history_unreadable\":false,\"paths\":[{}]}}",
        paths.join(",")
    )
}

/// So sánh hằng-thời-gian cho băm mã đăng ký.
fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

impl Registry {
    fn load(store_path: &str) -> Self {
        // Một file duy nhất: dòng edge, rồi "#codes", rồi dòng mã, rồi
        // "#config-version". Dòng hỏng = dừng ồn ào kèm số dòng, không bỏ
        // qua lặng lẽ (bỏ qua sẽ cấp trùng địa chỉ overlay).
        let bytes = match read_bounded_file(store_path, 4 * 1024 * 1024) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Registry::empty(store_path)
            }
            Err(e) => panic!("không đọc được sổ đăng ký {store_path}: {e}"),
        };
        let text = String::from_utf8(bytes)
            .unwrap_or_else(|_| panic!("sổ đăng ký hỏng: không phải UTF-8"));
        Registry::parse(&text, store_path).unwrap_or_else(|e| panic!("sổ đăng ký hỏng: {e}"))
    }

    fn empty(store_path: &str) -> Self {
        Registry {
            edges: BTreeMap::new(),
            site_networks: BTreeMap::new(),
            codes: Vec::new(),
            allocator: OverlayAllocator::default(),
            config_version: 0,
            store_path: store_path.to_string(),
            enroll_failures: std::collections::HashMap::new(),
            measure_last: std::collections::HashMap::new(),
        }
    }

    /// Phân tích + validate ngữ nghĩa toàn bộ sổ khi nạp (fail-closed):
    /// tên/khoá/vân tay/endpoint đúng dạng chuẩn, IP overlay dạng chuẩn
    /// trong dải, không trùng site/edge/IP/khoá/vân tay/mã chờ, thứ tự
    /// mục cố định, phiên bản và hạn mã là số thập phân chuẩn.
    fn parse(text: &str, store_path: &str) -> Result<Self, String> {
        if text.len() > 4 * 1024 * 1024 {
            return Err("sổ quá lớn".to_string());
        }
        let mut reg = Registry::empty(store_path);
        #[derive(PartialEq)]
        enum Section {
            Edges,
            SiteNetworks,
            Codes,
            Version,
            Done,
        }
        let mut section = Section::Edges;
        let mut seen_any_line = false;
        let mut seen_ips = std::collections::BTreeSet::new();
        let mut seen_keys = std::collections::BTreeSet::new();
        let mut seen_fingerprints = std::collections::BTreeSet::new();
        let mut seen_code_targets = std::collections::BTreeSet::new();
        let mut seen_code_hashes = std::collections::BTreeSet::new();
        let canonical_u64 = |raw: &str| -> Option<u64> {
            if raw.is_empty()
                || raw.len() > 19
                || !raw.bytes().all(|b| b.is_ascii_digit())
                || (raw.len() > 1 && raw.starts_with('0'))
            {
                return None;
            }
            raw.parse().ok()
        };
        for (idx, line) in text.lines().enumerate() {
            let lineno = idx + 1;
            let bad = |why: &str| format!("dòng {lineno}: {why}");
            if line.is_empty() {
                continue;
            }
            seen_any_line = true;
            if line.len() > 1024 || line.contains('\r') {
                return Err(bad("dòng quá dài hoặc chứa CR"));
            }
            match line {
                "#site-networks" => {
                    if section != Section::Edges {
                        return Err(bad("mục #site-networks sai thứ tự/trùng"));
                    }
                    section = Section::SiteNetworks;
                    continue;
                }
                "#codes" => {
                    if section != Section::Edges && section != Section::SiteNetworks {
                        return Err(bad("mục #codes sai thứ tự/trùng"));
                    }
                    section = Section::Codes;
                    continue;
                }
                "#config-version" => {
                    if section != Section::Codes {
                        return Err(bad("mục #config-version sai thứ tự/trùng"));
                    }
                    section = Section::Version;
                    continue;
                }
                _ => {}
            }
            match section {
                Section::Version => {
                    reg.config_version = canonical_u64(line)
                        .ok_or_else(|| bad("phiên bản cấu hình không phải số chuẩn"))?;
                    section = Section::Done;
                }
                Section::Done => return Err(bad("nội dung thừa sau phiên bản cấu hình")),
                Section::SiteNetworks => {
                    // site \t lan_cidr \t mtu|- \t dns_csv|-
                    // Cùng grammar/validate với dòng SITE của gói ký số;
                    // LAN chồng site khác bị chặn ngay khi nạp (fail-closed).
                    let f: Vec<&str> = line.split('\t').collect();
                    if f.len() != 4 {
                        return Err(bad("mạng site cần 4 trường"));
                    }
                    let Some((site, network)) =
                        parse_site_line(&format!("SITE {} {} {} {}", f[0], f[1], f[2], f[3]))
                    else {
                        return Err(bad("mạng site không hợp lệ (LAN/MTU/DNS)"));
                    };
                    if reg
                        .site_networks
                        .values()
                        .any(|other| other.lan.overlaps(&network.lan))
                    {
                        return Err(bad("LAN của site chồng LAN site khác"));
                    }
                    let net = SiteNet {
                        lan: network.lan,
                        mtu: if f[2] == "-" { None } else { Some(network.mtu) },
                        dns: network.dns,
                    };
                    if reg.site_networks.insert(site, net).is_some() {
                        return Err(bad("trùng mạng cho cùng site"));
                    }
                }
                Section::Codes => {
                    let f: Vec<&str> = line.split('\t').collect();
                    if f.len() != 4 {
                        return Err(bad("mã chờ cần 4 trường"));
                    }
                    if !valid_name(f[0]) || !valid_name(f[1]) {
                        return Err(bad("tên site/edge của mã chờ không hợp lệ"));
                    }
                    if !valid_cert_fingerprint(f[2]) {
                        return Err(bad("băm mã chờ không phải hex 64 chuẩn"));
                    }
                    let exp =
                        canonical_u64(f[3]).ok_or_else(|| bad("hạn mã không phải số chuẩn"))?;
                    if !seen_code_targets.insert((f[0].to_string(), f[1].to_string())) {
                        return Err(bad("trùng mã chờ cho cùng site/edge"));
                    }
                    if !seen_code_hashes.insert(f[2].to_string()) {
                        return Err(bad("trùng băm mã chờ"));
                    }
                    reg.codes.push(PendingCode {
                        site: f[0].to_string(),
                        edge: f[1].to_string(),
                        code_hash_hex: f[2].to_string(),
                        expires_unix: exp,
                    });
                }
                Section::Edges => {
                    let f: Vec<&str> = line.split('\t').collect();
                    if f.len() != 5 && f.len() != 6 {
                        return Err(bad("edge cần 5-6 trường"));
                    }
                    if !valid_name(f[0]) || !valid_name(f[1]) {
                        return Err(bad("tên site/edge không hợp lệ"));
                    }
                    if !valid_wireguard_public_key(f[2]) {
                        return Err(bad("khoá công khai không hợp lệ"));
                    }
                    if !canonical_overlay_ip(f[3]) {
                        return Err(bad("địa chỉ overlay không dạng chuẩn/trong dải"));
                    }
                    if f[4] != "-" && !valid_endpoint(f[4]) {
                        return Err(bad("endpoint không hợp lệ"));
                    }
                    let fingerprint = if f.len() == 6 && f[5] != "-" {
                        if !valid_cert_fingerprint(f[5]) {
                            return Err(bad("vân tay chứng chỉ không phải hex 64 chuẩn"));
                        }
                        Some(f[5].to_string())
                    } else {
                        None
                    };
                    if !seen_ips.insert(f[3].to_string()) {
                        return Err(format!("dòng {lineno}: trùng địa chỉ overlay {}", f[3]));
                    }
                    if !seen_keys.insert(f[2].to_string()) {
                        return Err(bad("trùng khoá công khai giữa hai edge"));
                    }
                    if let Some(fp) = &fingerprint {
                        if !seen_fingerprints.insert(fp.clone()) {
                            return Err(bad("trùng vân tay chứng chỉ giữa hai edge"));
                        }
                    }
                    let rec = EdgeRecord {
                        site: f[0].to_string(),
                        edge: f[1].to_string(),
                        public_key: f[2].to_string(),
                        overlay_ip: f[3].to_string(),
                        endpoint: if f[4] == "-" {
                            None
                        } else {
                            Some(f[4].to_string())
                        },
                        cert_fingerprint: fingerprint,
                    };
                    reg.allocator.observe(&rec.overlay_ip);
                    if reg
                        .edges
                        .insert((rec.site.clone(), rec.edge.clone()), rec)
                        .is_some()
                    {
                        return Err(bad("trùng site/edge"));
                    }
                }
            }
        }
        // Sổ cụt fail-closed: file rỗng (khởi tạo lần đầu) hợp lệ, nhưng
        // đã có nội dung thì bắt buộc đủ #codes + #config-version + số
        // phiên bản. Thiếu mục nghĩa là ghi dở/hỏng — nạp tiếp sẽ quên
        // mã chờ hoặc hạ mốc phiên bản cấu hình.
        if seen_any_line && section != Section::Done {
            return Err("sổ cụt: thiếu mục #codes/#config-version hoặc số phiên bản".to_string());
        }
        Ok(reg)
    }

    fn save(&self) -> std::io::Result<()> {
        // Sổ + mã trong MỘT file, một lần rename nguyên tử, fsync trước
        // rename và sync thư mục sau: không còn khe mã dùng lại được
        // khi lưu thất bại một nửa. Tmp duy nhất, lỗi thì dọn tmp.
        let mut text = String::new();
        for rec in self.edges.values() {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                rec.site,
                rec.edge,
                rec.public_key,
                rec.overlay_ip,
                rec.endpoint.as_deref().unwrap_or("-"),
                rec.cert_fingerprint.as_deref().unwrap_or("-")
            ));
        }
        // Chỉ ghi mục mạng site khi đã khai: sổ chưa khai mạng site giữ
        // nguyên định dạng cũ, bản controller trước vẫn đọc được.
        if !self.site_networks.is_empty() {
            text.push_str("#site-networks\n");
            for (site, net) in &self.site_networks {
                text.push_str(&format!(
                    "{}\t{}\t{}\t{}\n",
                    site,
                    net.lan,
                    net.mtu
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    if net.dns.is_empty() {
                        "-".to_string()
                    } else {
                        net.dns
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    }
                ));
            }
        }
        text.push_str("#codes\n");
        for c in &self.codes {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                c.site, c.edge, c.code_hash_hex, c.expires_unix
            ));
        }
        text.push_str(&format!("#config-version\n{}\n", self.config_version));
        write_atomic_secret(&self.store_path, text.as_bytes())
    }

    /// Khai/cập nhật mạng LAN của một site. LAN chồng LAN của site khác
    /// bị từ chối (định tuyến site-to-site sẽ mơ hồ); validate từng mạng
    /// (chồng overlay/dải đặc biệt/MTU/DNS) do nơi gọi kiểm trước bằng
    /// cùng grammar dòng SITE. Khai trước khi edge đăng ký được phép.
    fn set_site_network(&mut self, site: &str, net: SiteNet) -> Result<(), String> {
        if !valid_name(site) {
            return Err("ERR invalid-name".to_string());
        }
        if net.network().validate().is_err() {
            return Err("ERR invalid-site-network".to_string());
        }
        if self
            .site_networks
            .iter()
            .any(|(other, existing)| other != site && existing.lan.overlaps(&net.lan))
        {
            return Err("ERR site-network-overlap".to_string());
        }
        self.site_networks.insert(site.to_string(), net);
        Ok(())
    }

    fn clear_site_network(&mut self, site: &str) -> bool {
        self.site_networks.remove(site).is_some()
    }

    /// Kiểm tra và tiêu huỷ mã một lần cho đúng site/edge. Sai/hết hạn: giữ nguyên.
    fn consume_code(&mut self, site: &str, edge: &str, code: &str) -> bool {
        let hash = sha256_hex(code.as_bytes());
        let now = now_unix();
        if let Some(pos) = self.codes.iter().position(|c| {
            c.site == site
                && c.edge == edge
                && c.expires_unix >= now
                && constant_time_eq(&c.code_hash_hex, &hash)
        }) {
            self.codes.remove(pos);
            true
        } else {
            false
        }
    }

    /// Đăng ký/đăng ký lại một edge. Người gọi (enroll_reply) đã kiểm mã
    /// một lần mới cấp cho đúng site/edge này trước khi gọi: không có mã
    /// mới thì không ghi đè được khoá/vân tay của danh tính cũ. Khoá hoặc
    /// vân tay đang thuộc edge khác bị từ chối (chống chiếm danh tính).
    /// Trả (địa chỉ overlay, danh tính có thay đổi không, có phải edge mới).
    fn enroll(
        &mut self,
        site: &str,
        edge: &str,
        public_key: &str,
        endpoint: Option<String>,
        cert_fingerprint: Option<String>,
    ) -> Result<(String, bool, bool), String> {
        if !valid_name(site) || !valid_name(edge) {
            return Err("ERR invalid-name".to_string());
        }
        if !valid_wireguard_public_key(public_key) {
            return Err("ERR invalid-public-key".to_string());
        }
        if let Some(ep) = &endpoint {
            if !valid_endpoint(ep) {
                return Err("ERR invalid-endpoint".to_string());
            }
        }
        if let Some(fp) = &cert_fingerprint {
            if !valid_cert_fingerprint(fp) {
                return Err("ERR invalid-fingerprint".to_string());
            }
        }
        let key = (site.to_string(), edge.to_string());
        for (other_key, rec) in &self.edges {
            if *other_key == key {
                continue;
            }
            if rec.public_key == public_key
                || (cert_fingerprint.is_some()
                    && rec.cert_fingerprint.is_some()
                    && rec.cert_fingerprint == cert_fingerprint)
            {
                return Err("ERR identity-in-use".to_string());
            }
        }
        if let Some(existing) = self.edges.get_mut(&key) {
            // Đăng ký lại cùng edge (đã chứng minh bằng mã mới): giữ nguyên
            // địa chỉ, cập nhật khoá/endpoint/vân tay, báo rõ có đổi danh
            // tính để ghi audit.
            let changed = existing.public_key != public_key
                || (cert_fingerprint.is_some() && existing.cert_fingerprint != cert_fingerprint);
            existing.public_key = public_key.to_string();
            if cert_fingerprint.is_some() {
                existing.cert_fingerprint = cert_fingerprint;
            }
            if endpoint.is_some() {
                existing.endpoint = endpoint;
            }
            let ip = existing.overlay_ip.clone();
            return Ok((ip, changed, false));
        }
        let ip = self
            .allocator
            .allocate()
            .ok_or_else(|| "ERR overlay-exhausted".to_string())?;
        self.edges.insert(
            key,
            EdgeRecord {
                site: site.to_string(),
                edge: edge.to_string(),
                public_key: public_key.to_string(),
                overlay_ip: ip.clone(),
                endpoint,
                cert_fingerprint,
            },
        );
        Ok((ip, false, true))
    }
}

/// Nạp lại sổ từ đĩa dưới khoá file: issue-code (tiến trình riêng) và
/// controller đang chạy không ghi đè lẫn nhau.
/// Nạp lại sổ từ đĩa; sổ hỏng thì giữ nguyên trạng thái cũ và trả false
/// (fail-closed) thay vì panic làm poison mutex.
fn reload_locked(reg: &mut Registry) -> bool {
    let bytes = match read_bounded_file(&reg.store_path.clone(), 4 * 1024 * 1024) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let fresh = Registry::empty(&reg.store_path.clone());
            reg.edges = fresh.edges;
            reg.site_networks = fresh.site_networks;
            reg.codes = fresh.codes;
            reg.allocator = fresh.allocator;
            reg.config_version = fresh.config_version;
            return true;
        }
        Err(_) => return false,
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return false;
    };
    match Registry::parse(&text, &reg.store_path.clone()) {
        Ok(fresh) => {
            reg.edges = fresh.edges;
            reg.site_networks = fresh.site_networks;
            reg.codes = fresh.codes;
            reg.allocator = fresh.allocator;
            reg.config_version = fresh.config_version;
            true
        }
        Err(_) => false,
    }
}

fn store_lock(store: &str) -> std::io::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(format!("{store}.lock"))?;
    file.lock()?;
    Ok(file)
}

// ---- Khoá "đang chạy" theo vai: khôi phục an toàn khi tiến trình sống ----
// Controller và console giữ trạng thái trong bộ nhớ (sổ đăng ký, tài
// khoản, phiên, khoá ký, chứng chỉ TLS) nên ghi đè file dưới chân chúng
// sẽ làm đĩa và bộ nhớ lệch nhau. Mỗi vai giữ một khoá chia sẻ (shared
// flock) trên `<store>.<vai>.running.lock` suốt đời tiến trình, lấy
// TRƯỚC khi nạp bất kỳ trạng thái nào. `restore` phải lấy được khoá độc
// quyền (exclusive, không chờ) trên cả hai file và giữ tới khi ghi audit
// xong; không lấy được nghĩa là còn tiến trình cùng sổ đang chạy (hoặc
// đang khởi động) nên khôi phục bị từ chối fail-closed, chưa chạm thành
// phần nào của gói. Ngược lại tiến trình khởi động trong lúc khôi phục
// sẽ chờ ở khoá chia sẻ rồi mới nạp trạng thái đã khôi phục, không nạp
// nửa chừng. Khoá file do nhân hệ điều hành giữ nên tiến trình chết
// (kể cả crash/kill -9) tự nhả khoá, không còn pidfile cũ gây chặn oan;
// dòng pid ghi trong file chỉ để vận hành viên tham khảo, có thể cũ.
// Giới hạn trung thực: flock chỉ phát hiện tiến trình bản có cơ chế
// này (0.9.0 trở đi) trên cùng máy/cùng hệ file hỗ trợ flock. Từ
// 0.10.0 restore còn quét /proc tìm tiến trình vai controller/console
// bản cũ (chưa có flock) cùng sổ theo dòng lệnh, fail-closed khi thấy;
// quét này là lớp phòng thủ phụ, không thay flock: tiến trình chạy
// bằng sổ mặc định không ghi trong dòng lệnh, khác máy/container, hoặc
// dòng lệnh bị che vẫn không thấy được nên vận hành viên vẫn phải dừng
// mọi controller/console cũ trước khi khôi phục.
fn running_lock_path(store: &str, role: &str) -> String {
    format!("{store}.{role}.running.lock")
}

fn open_running_lock(store: &str, role: &str) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(running_lock_path(store, role))
}

/// Lấy khoá chia sẻ "đang chạy" cho vai này và giữ suốt đời tiến trình
/// (người gọi giữ `File` trả về tới khi thoát). Nếu khôi phục đang giữ
/// khoá độc quyền thì chờ nó xong rồi mới nạp trạng thái.
fn acquire_running_lock(store: &str, role: &str) -> std::fs::File {
    let file = open_running_lock(store, role)
        .unwrap_or_else(|e| panic!("không mở được khoá đang chạy ({role}): {e}"));
    match file.try_lock_shared() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            eprintln!(
                "đang chờ khôi phục trên cùng sổ kết thúc trước khi {role} nạp trạng thái..."
            );
            file.lock_shared()
                .unwrap_or_else(|e| panic!("không lấy được khoá đang chạy ({role}): {e}"));
        }
        Err(std::fs::TryLockError::Error(e)) => {
            panic!("không lấy được khoá đang chạy ({role}): {e}")
        }
    }
    // Pid tham khảo cho vận hành viên; flock mới là bằng chứng đang chạy.
    let _ = writeln!(&file, "{} {role}", std::process::id());
    file
}

/// Thử lấy khoá độc quyền cả hai vai cho khôi phục. Lỗi trả về là thông
/// điệp sẵn cho vận hành viên: vai nào đang chạy, hoặc lỗi khoá thật.
fn try_acquire_restore_locks(store: &str) -> Result<Vec<std::fs::File>, String> {
    let mut held = Vec::new();
    for role in ["controller", "console"] {
        let file = open_running_lock(store, role)
            .map_err(|e| format!("không mở được khoá đang chạy ({role}): {e}"))?;
        match file.try_lock() {
            Ok(()) => held.push(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "{role} đang chạy trên cùng sổ (khoá {} đang bị giữ); \
                     dừng controller/console trước (Ctrl-C hoặc dừng dịch vụ), \
                     xác nhận tiến trình đã thoát rồi chạy lại restore; \
                     chưa thành phần nào bị chạm",
                    running_lock_path(store, role)
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(format!(
                    "không khoá được trạng thái đang chạy ({role}): {e}; chưa chạm đĩa"
                ));
            }
        }
    }
    // Flock trống chưa đủ: tiến trình bản cũ (trước 0.9.0) không giữ
    // flock nên vẫn có thể đang giữ trạng thái bộ nhớ cùng sổ. Quét
    // /proc theo dòng lệnh; thấy vai controller/console cùng sổ thì
    // từ chối fail-closed như khi flock bị giữ (khoá độc quyền vừa lấy
    // được nhả khi `held` bị huỷ theo đường lỗi này).
    if let Some((pid, role)) = find_legacy_running_role(store) {
        return Err(format!(
            "{role} đang chạy trên cùng sổ (tiến trình pid {pid} không giữ khoá đang chạy, \
             có thể là bản cũ); dừng controller/console trước (Ctrl-C hoặc dừng dịch vụ), \
             xác nhận tiến trình đã thoát rồi chạy lại restore; \
             chưa thành phần nào bị chạm"
        ));
    }
    Ok(held)
}

/// Nhận diện dòng lệnh của vai chạy dài cùng sổ: `console <store> ...`
/// hoặc `<addr> <store>` (controller không có lệnh con). Chỉ khớp khi
/// token sổ đúng một biến thể đường dẫn của sổ đang khôi phục và token
/// ngay trước là `console` hoặc một địa chỉ socket hợp lệ, để lệnh
/// ngắn hạn (backup/restore/issue-code...) và công cụ khác mở file sổ
/// không bị chặn oan.
fn cmdline_looks_like_running_role(
    tokens: &[String],
    store_variants: &[String],
) -> Option<&'static str> {
    for pair in tokens.windows(2) {
        if !store_variants.iter().any(|v| v == &pair[1]) {
            continue;
        }
        if pair[0] == "console" {
            return Some("console");
        }
        if pair[0].parse::<std::net::SocketAddr>().is_ok() {
            return Some("controller");
        }
    }
    None
}

/// Các biến thể đường dẫn của sổ để so với dòng lệnh tiến trình khác:
/// nguyên văn, tuyệt đối hoá, và canonical (giải symlink thư mục cha
/// khi file chưa tồn tại, ví dụ sổ vừa bị xoá trước khôi phục).
fn store_path_variants(store: &str) -> Vec<String> {
    let mut variants = vec![store.to_string()];
    let mut push = |p: std::path::PathBuf| {
        let s = p.to_string_lossy().into_owned();
        if !variants.contains(&s) {
            variants.push(s);
        }
    };
    if let Ok(abs) = std::path::absolute(store) {
        push(abs.clone());
        if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                push(canon_parent.join(name));
            }
        }
    }
    if let Ok(canon) = std::fs::canonicalize(store) {
        push(canon);
    }
    variants
}

/// Quét /proc tìm tiến trình vai controller/console cùng sổ mà flock
/// không thấy (bản cũ). Chỉ Linux; nơi khác trả None và flock vẫn là
/// cơ chế chính. Không đọc được /proc của tiến trình khác (quyền,
/// tiến trình vừa thoát) thì bỏ qua tiến trình đó — đây là lớp phụ
/// fail-closed khi thấy bằng chứng, không tự bịa bằng chứng khi mù.
#[cfg(target_os = "linux")]
fn find_legacy_running_role(store: &str) -> Option<(u32, &'static str)> {
    let variants = store_path_variants(store);
    let self_pid = std::process::id();
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let Ok(raw) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if raw.is_empty() || raw.len() > 64 * 1024 {
            continue;
        }
        let tokens: Vec<String> = raw
            .split(|b| *b == 0)
            .filter(|t| !t.is_empty())
            .map(|t| String::from_utf8_lossy(t).into_owned())
            .collect();
        // Token sổ trong dòng lệnh có thể là đường dẫn tương đối khác
        // thư mục làm việc của tiến trình đó; chuẩn hoá thêm dạng
        // tuyệt đối/canonical của từng token ứng viên trước khi khớp.
        let mut expanded: Vec<String> = Vec::with_capacity(tokens.len());
        for token in &tokens {
            if variants.iter().any(|v| v == token)
                || (token.contains('/')
                    && store_path_variants(token)
                        .iter()
                        .any(|v| variants.contains(v)))
            {
                expanded.push(store.to_string());
            } else {
                expanded.push(token.clone());
            }
        }
        if let Some(role) = cmdline_looks_like_running_role(&expanded, &variants) {
            return Some((pid, role));
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn find_legacy_running_role(_store: &str) -> Option<(u32, &'static str)> {
    None
}

/// Đọc một dòng với trần cứng bộ nhớ: không bao giờ cấp phát quá limit+1.
fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "line-too-long",
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn handle(
    stream: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    registry: Arc<Mutex<Registry>>,
    signing_seed: Arc<SigningSeed>,
) {
    let mut reader = BufReader::new(stream);
    // Trần số lệnh trên một kết nối: chống cạn tài nguyên bằng vòng lệnh vô hạn.
    let mut commands = 0u32;
    loop {
        commands += 1;
        if commands > 1000 {
            let _ = reader.get_mut().write_all(b"ERR too-many-commands\n");
            return;
        }
        let line = match read_bounded_line(&mut reader, 8192) {
            Ok(Some(line)) => line,
            Ok(None) => return,
            Err(_) => {
                let _ = reader.get_mut().write_all(b"ERR line-too-long\n");
                return;
            }
        };
        let peer_fingerprint = reader
            .get_ref()
            .conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| sha256_hex(cert.as_ref()));
        let parts: Vec<&str> = line.split_whitespace().collect();
        let reply = match parts.as_slice() {
            ["PING"] => "PONG\n".to_string(),
            ["ENROLL", site, edge, public_key, code] => enroll_reply(
                &registry,
                site,
                edge,
                public_key,
                code,
                None,
                peer_fingerprint.clone(),
            ),
            ["ENROLL", site, edge, public_key, code, endpoint] => enroll_reply(
                &registry,
                site,
                edge,
                public_key,
                code,
                Some(endpoint.to_string()),
                peer_fingerprint.clone(),
            ),
            ["PEERS", site, edge] => {
                let Some(mut reg) = lock_mutex(&registry) else {
                    // Mutex poison: fail-closed, không phục vụ trên trạng thái dở.
                    let _ = reader.get_mut().write_all(b"ERR storage\n");
                    return;
                };
                match store_lock(&reg.store_path.clone()) {
                    Err(_) => "ERR storage\n".to_string(),
                    Ok(_lock) if !reload_locked(&mut reg) => "ERR storage\n".to_string(),
                    Ok(_lock) => {
                        let known = reg
                            .edges
                            .get(&(site.to_string(), edge.to_string()))
                            .map(|rec| {
                                rec.cert_fingerprint.is_some()
                                    && rec.cert_fingerprint == peer_fingerprint
                            })
                            .unwrap_or(false);
                        if !known {
                            "ERR not-authenticated\n".to_string()
                        } else {
                            let _ = record_seen(&reg.store_path.clone(), site, edge, None);
                            let mut out = String::new();
                            for rec in reg.edges.values() {
                                out.push_str(&format!(
                                    "PEER {} {} {} {} {}\n",
                                    rec.site,
                                    rec.edge,
                                    rec.public_key,
                                    rec.overlay_ip,
                                    rec.endpoint.as_deref().unwrap_or("-")
                                ));
                            }
                            for (site, net) in &reg.site_networks {
                                out.push_str(&net.site_line(site));
                                out.push('\n');
                            }
                            out.push_str("END\n");
                            out
                        }
                    }
                }
            }
            ["CONFIG", site, edge] => {
                config_reply(&registry, site, edge, &peer_fingerprint, &signing_seed.0)
            }
            ["REPORT", site, edge, rtt, loss] => report_reply(
                &registry,
                site,
                edge,
                (rtt, loss, "-", "-"),
                &peer_fingerprint,
            ),
            ["REPORT", site, edge, rtt, loss, jitter, path] => report_reply(
                &registry,
                site,
                edge,
                (rtt, loss, jitter, path),
                &peer_fingerprint,
            ),
            ["MEASURE", site, edge] => {
                measure_reply(&mut reader, &registry, site, edge, &peer_fingerprint)
            }
            ["POLICY"] => concat!(
                "CLASS realtime max_latency_ms=150 max_jitter_ms=30 max_loss=0.01\n",
                "CLASS business max_latency_ms=250 max_jitter_ms=50 max_loss=0.02\n",
                "CLASS bulk max_latency_ms=500 max_jitter_ms=100 max_loss=0.05\n",
                "END\n"
            )
            .to_string(),
            _ => "ERR unknown-command\n".to_string(),
        };
        if reader.get_mut().write_all(reply.as_bytes()).is_err() {
            return;
        }
        let _ = reader.get_mut().flush();
    }
}

/// Hạt giống khoá ký cấu hình trong bộ nhớ: tự xoá (zeroize) khi drop,
/// không để khoá riêng nằm lại trong heap sau khi tiến trình/lệnh kết thúc.
struct SigningSeed([u8; 32]);

impl Drop for SigningSeed {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            // SAFETY: ghi volatile vào bộ nhớ của chính struct này.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn signing_lock(store: &str) -> std::fs::File {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts
        .open(format!("{store}.signing.lock"))
        .expect("open signing lock");
    f.lock().expect("lock signing key");
    f
}

fn read_signing_seed_file(path: &str) -> SigningSeed {
    let bytes = read_bounded_file(path, 1024)
        .unwrap_or_else(|e| panic!("không đọc được khoá ký cấu hình {path}: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // File có sẵn quyền rộng hơn 0600: siết lại ngay khi nạp.
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    let text = String::from_utf8_lossy(&bytes);
    let raw = hex_decode(text.trim()).unwrap_or_else(|| panic!("khoá ký cấu hình hỏng: {path}"));
    SigningSeed(
        raw.try_into()
            .unwrap_or_else(|_| panic!("khoá ký cấu hình sai độ dài: {path}")),
    )
}

fn random_seed() -> SigningSeed {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .expect("read /dev/urandom for signing seed");
    SigningSeed(seed)
}

/// Khoá ký cấu hình: hạt giống 32 byte ở `<store>.signing.key`, tạo với
/// quyền 0600 ngay từ đầu (create_new + mode), không cửa sổ umask.
/// File có sẵn nhưng sai độ dài/hỏng: dừng ồn ào, không tự sinh khoá mới
/// lặng lẽ (edge đang ghim khoá cũ sẽ từ chối mọi gói).
fn load_or_create_signing_seed(store: &str) -> SigningSeed {
    let path = format!("{store}.signing.key");
    // Khoá riêng cho việc tạo khoá: hai tiến trình khởi động cùng lúc
    // không giẫm nhau; bên thua đọc khoá bên thắng đã tạo.
    let _key_lock = signing_lock(store);
    if std::path::Path::new(&path).exists() {
        return read_signing_seed_file(&path);
    }
    let seed = random_seed();
    write_new_file(
        &path,
        format!("{}\n", hex_encode(&seed.0)).as_bytes(),
        0o600,
    )
    .expect("create signing key file");
    seed
}

/// Audit fail-closed cho thao tác nhạy cảm qua file máy chủ: kiểm tra
/// ghi được TRƯỚC khi thay đổi trạng thái; không ghi được thì từ chối
/// thao tác, không làm xong rồi mất dấu vết.
fn require_audit_writable(store: &str, operation: &str) {
    if let Err(e) = auth::audit_writable(store) {
        eprintln!("ERR không ghi được audit log ({e}); từ chối {operation} (fail-closed)");
        std::process::exit(1);
    }
}

/// Ghi audit sau thao tác nhạy cảm; lỗi ghi là thoát khác 0 và không in
/// tuyên bố thành công (trạng thái có thể đã đổi — vận hành viên phải
/// kiểm tra lại, không được coi là chưa làm).
fn audit_checked_or_exit(store: &str, event: &str, target: &str) {
    if let Err(e) = auth::append_audit_checked(store, event, "server-file", target, "ok") {
        eprintln!(
            "ERR thao tác đã áp nhưng không ghi được audit log ({e}); kiểm tra trạng thái trước khi chạy lại"
        );
        std::process::exit(1);
    }
}

/// Xoá hẳn file khoá dự phòng `.prev`: ghi đè số 0 rồi xoá + sync thư
/// mục (không tuyên bố xoá an toàn tuyệt đối trên mọi loại đĩa). Trả
/// lỗi thật để người gọi fail-closed; kể cả khi ghi đè lỗi vẫn cố xoá
/// tên file để khoá cũ không còn đường rollback.
fn purge_prev_file(prev_path: &str) -> std::io::Result<()> {
    if !std::path::Path::new(prev_path).exists() {
        return Ok(());
    }
    let len = std::fs::metadata(prev_path).map(|m| m.len()).unwrap_or(65);
    let overwrite = write_atomic_secret(prev_path, &vec![b'0'; len as usize]);
    let remove = std::fs::remove_file(prev_path);
    let sync = sync_parent_dir(prev_path);
    overwrite.and(remove).and(sync)
}

/// Xoay/thu hồi khoá ký cấu hình (lab, cần khởi động lại controller để
/// dùng khoá mới vì tiến trình đang chạy giữ khoá cũ trong bộ nhớ):
/// - rotate: giữ khoá cũ ở `<store>.signing.key.prev` (0600) để rollback
///   được cho tới khi mọi edge đã nhận khoá mới rồi purge.
/// - revoke (nghi lộ khoá cũ): KHÔNG giữ khoá cũ, tuyên bố ghi kind
///   revoke-old để edge thu hồi hẳn khoá cũ kể cả cho rollback. Nếu còn
///   `.prev` từ lần rotate trước, revoke PURGE luôn `.prev` trong cùng
///   giao dịch (chọn purge tự động thay vì từ chối chờ purge thủ công:
///   khi khoá đang nghi lộ, chặn revoke kéo dài cửa sổ khoá lộ còn
///   active; purge xong rollback-signing-key không còn đường hồi sinh
///   khoá trước đó). Purge lỗi thì abort trước khi cài khoá mới.
///   Cả hai đều phát tuyên bố xoay khoá do khoá CŨ ký ở
///   `<store>.signing-rotation.txt` để chuyển cho edge qua kênh tin cậy;
///   edge chỉ nhận khoá mới khi tuyên bố này khớp khoá đang active.
fn rotate_signing_key(store: &str, revoke_old: bool) {
    let path = format!("{store}.signing.key");
    let prev_path = format!("{store}.signing.key.prev");
    let _key_lock = signing_lock(store);
    if !std::path::Path::new(&path).exists() {
        eprintln!("ERR chưa có khoá ký để xoay; chạy controller hoặc signing-pubkey trước");
        std::process::exit(1);
    }
    if !revoke_old && std::path::Path::new(&prev_path).exists() {
        eprintln!(
            "ERR còn khoá cũ dự phòng (.prev): rollback-signing-key hoặc purge-previous-signing-key trước khi xoay tiếp"
        );
        std::process::exit(1);
    }
    require_audit_writable(
        store,
        if revoke_old {
            "thu hồi khoá ký"
        } else {
            "xoay khoá ký"
        },
    );
    let old_seed = read_signing_seed_file(&path);
    let old_pub = signing_public_key_hex(&old_seed.0);
    let new_seed = random_seed();
    let new_pub = signing_public_key_hex(&new_seed.0);
    let kind = if revoke_old { "revoke-old" } else { "rotate" };
    let statement = rotation_statement(&old_pub, &new_pub, kind);
    let signature = sign_bytes(&old_seed.0, statement.as_bytes());
    let rotation_text = format!(
        "sdwanlite-signing-rotation-v1\nold {old_pub}\nnew {new_pub}\nkind {kind}\nSIGNATURE {signature}\n"
    );
    // Revoke khi còn .prev: purge .prev TRƯỚC khi cài khoá mới, dưới
    // cùng signing_lock. Purge lỗi = abort, khoá hiện tại chưa đổi;
    // chạy lại revoke sau khi xử lý lỗi đĩa. Sau bước này không còn
    // đường rollback về khoá trước lần rotate.
    if revoke_old {
        if let Err(e) = purge_prev_file(&prev_path) {
            eprintln!(
                "ERR không xoá được khoá dự phòng (.prev) khi thu hồi: {e}; chưa cài khoá mới, xử lý lỗi rồi chạy lại revoke-signing-key"
            );
            std::process::exit(1);
        }
    }
    // Ghi tuyên bố trước, rồi mới thay khoá: crash giữa chừng vẫn còn
    // đường chuyển khoá mới cho edge hoặc quay lại khoá cũ.
    write_atomic_secret(
        &format!("{store}.signing-rotation.txt"),
        rotation_text.as_bytes(),
    )
    .expect("write rotation statement");
    if !revoke_old {
        write_new_file(
            &prev_path,
            format!("{}\n", hex_encode(&old_seed.0)).as_bytes(),
            0o600,
        )
        .expect("archive previous signing key");
    }
    write_atomic_secret(&path, format!("{}\n", hex_encode(&new_seed.0)).as_bytes())
        .expect("install new signing key");
    audit_checked_or_exit(
        store,
        if revoke_old {
            "signing_key_revoke"
        } else {
            "signing_key_rotate"
        },
        "-",
    );
    println!("old-pubkey {old_pub}");
    println!("new-pubkey {new_pub}");
    println!("rotation-file {store}.signing-rotation.txt");
    println!(
        "Buoc tiep: khoi dong lai controller de dung khoa moi; chuyen file tuyen bo cho tung edge (trust-rotate) qua kenh tin cay."
    );
    if revoke_old {
        println!(
            "Khoa cu da bi thu hoi, ban du phong .prev (neu co) da bi xoa; rollback khoa ky khong con duong hoi sinh khoa truoc. Edge se tu choi moi goi ky bang khoa cu."
        );
    } else {
        println!(
            "Khoa cu du phong o {prev_path} de rollback; khi moi edge da nhan khoa moi, chay purge-previous-signing-key."
        );
    }
}

/// Rollback xoay khoá: đổi khoá hiện tại với bản dự phòng .prev.
/// Chỉ dùng khi khoá cũ chưa bị thu hồi/nghi lộ.
fn rollback_signing_key(store: &str) {
    let path = format!("{store}.signing.key");
    let prev_path = format!("{store}.signing.key.prev");
    let _key_lock = signing_lock(store);
    if !std::path::Path::new(&prev_path).exists() {
        eprintln!("ERR không có khoá dự phòng để rollback");
        std::process::exit(1);
    }
    require_audit_writable(store, "rollback khoá ký");
    let current = read_signing_seed_file(&path);
    let previous = read_signing_seed_file(&prev_path);
    write_atomic_secret(&path, format!("{}\n", hex_encode(&previous.0)).as_bytes())
        .expect("restore previous signing key");
    write_atomic_secret(
        &prev_path,
        format!("{}\n", hex_encode(&current.0)).as_bytes(),
    )
    .expect("archive rolled-back signing key");
    audit_checked_or_exit(store, "signing_key_rollback", "-");
    println!("config-pubkey {}", signing_public_key_hex(&previous.0));
    println!("Da rollback khoa ky; khoi dong lai controller de dung khoa nay.");
}

/// Xoá hẳn khoá dự phòng sau khi mọi edge đã nhận khoá mới: ghi đè số 0
/// rồi xoá file (không tuyên bố xoá an toàn tuyệt đối trên mọi loại đĩa).
fn purge_previous_signing_key(store: &str) {
    let prev_path = format!("{store}.signing.key.prev");
    let _key_lock = signing_lock(store);
    if !std::path::Path::new(&prev_path).exists() {
        eprintln!("ERR không có khoá dự phòng để xoá");
        std::process::exit(1);
    }
    require_audit_writable(store, "xoá khoá dự phòng");
    if let Err(e) = purge_prev_file(&prev_path) {
        eprintln!("ERR không xoá được khoá dự phòng: {e}");
        std::process::exit(1);
    }
    audit_checked_or_exit(store, "signing_key_purge_prev", "-");
    println!("Da xoa khoa ky du phong.");
}

/// Khôi phục khi mất admin duy nhất, qua truy cập file máy chủ (chứng
/// minh quyền sở hữu máy chủ): đặt lại mật khẩu cho một tài khoản thành
/// admin, hoặc tạo admin mới nếu chưa có. Mật khẩu đọc từ biến môi trường
/// SDWAN_RECOVERY_PASSWORD, không qua argv. Ghi audit; phải khởi động lại
/// console để huỷ mọi phiên đang sống.
fn recover_admin(store: &str, username: &str) {
    if !auth::valid_username(username) {
        eprintln!("ERR tên đăng nhập không hợp lệ");
        std::process::exit(2);
    }
    let password = std::env::var("SDWAN_RECOVERY_PASSWORD").unwrap_or_else(|_| {
        eprintln!("thiếu SDWAN_RECOVERY_PASSWORD");
        std::process::exit(2);
    });
    if !auth::valid_password(&password) {
        eprintln!("ERR mật khẩu cần từ 10 đến 128 ký tự");
        std::process::exit(2);
    }
    let phc = auth::hash_password(&password).unwrap_or_else(|e| {
        eprintln!("ERR {e}");
        std::process::exit(1);
    });
    let _lock = auth::accounts_lock(store).expect("lock accounts for recovery");
    let mut accounts = auth::load_accounts(store).unwrap_or_else(|e| {
        eprintln!("ERR {e}");
        std::process::exit(1);
    });
    require_audit_writable(store, "khôi phục admin");
    match accounts
        .iter_mut()
        .find(|a| a.username.eq_ignore_ascii_case(username))
    {
        Some(account) => {
            account.role = auth::Role::Admin;
            account.phc = phc;
        }
        None => accounts.push(auth::Account {
            username: username.to_string(),
            role: auth::Role::Admin,
            phc,
            created_unix: auth::now_unix(),
        }),
    }
    auth::save_accounts(store, &accounts).expect("save recovered admin");
    audit_checked_or_exit(store, "admin_recovery", username);
    println!("OK admin {username} da duoc khoi phuc qua truy cap file may chu.");
    println!(
        "Khoi dong lai console de huy moi phien dang nhap cu, roi dang nhap bang mat khau moi."
    );
}

fn config_reply(
    registry: &Arc<Mutex<Registry>>,
    site: &str,
    edge: &str,
    peer_fingerprint: &Option<String>,
    signing_seed: &[u8; 32],
) -> String {
    let Some(mut reg) = lock_mutex(registry) else {
        return "ERR storage\n".to_string();
    };
    let _lock = match store_lock(&reg.store_path.clone()) {
        Ok(lock) => lock,
        Err(_) => return "ERR storage\n".to_string(),
    };
    if !reload_locked(&mut reg) {
        return "ERR storage\n".to_string();
    }
    let known = reg
        .edges
        .get(&(site.to_string(), edge.to_string()))
        .map(|rec| rec.cert_fingerprint.is_some() && &rec.cert_fingerprint == peer_fingerprint)
        .unwrap_or(false);
    if !known {
        return "ERR not-authenticated\n".to_string();
    }
    // Phiên bản tăng đơn điệu và ghi bền TRƯỚC khi phát gói: khởi động lại
    // không bao giờ phát lại phiên bản cũ.
    let Some(next_version) = reg.config_version.checked_add(1) else {
        return "ERR version-exhausted\n".to_string();
    };
    reg.config_version = next_version;
    if reg.save().is_err() {
        let _ = reload_locked(&mut reg);
        return "ERR storage\n".to_string();
    }
    let _ = record_seen(&reg.store_path.clone(), site, edge, None);
    let mut lines = vec![
        "CLASS realtime max_latency_ms=150 max_jitter_ms=30 max_loss=0.01".to_string(),
        "CLASS business max_latency_ms=250 max_jitter_ms=50 max_loss=0.02".to_string(),
        "CLASS bulk max_latency_ms=500 max_jitter_ms=100 max_loss=0.05".to_string(),
    ];
    // Mạng site đã khai đi vào gói ký số (dòng SITE). Chưa khai site nào
    // thì gói giữ nguyên dạng cũ không SITE (edge cũ/mới đều áp được);
    // khai một phần thì edge health-check từ chối toàn phần thay vì áp
    // nửa vời — quản trị viên khai đủ mọi site rồi phát lại.
    for (site, net) in &reg.site_networks {
        lines.push(net.site_line(site));
    }
    for rec in reg.edges.values() {
        lines.push(format!(
            "PEER {} {} {} {} {}",
            rec.site,
            rec.edge,
            rec.public_key,
            rec.overlay_ip,
            rec.endpoint.as_deref().unwrap_or("-")
        ));
    }
    let cfg = SignedConfig {
        version: reg.config_version,
        site: site.to_string(),
        edge: edge.to_string(),
        lines,
    };
    let signature = cfg.sign(signing_seed);
    let mut out = String::new();
    for line in cfg.canonical().lines().skip(1) {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!("SIGNATURE {signature}\nEND\n"));
    out
}

fn report_reply(
    registry: &Arc<Mutex<Registry>>,
    site: &str,
    edge: &str,
    // (rtt_ms, loss_x10, jitter_x10, path) dạng chuỗi giao thức.
    metrics: (&str, &str, &str, &str),
    peer_fingerprint: &Option<String>,
) -> String {
    let (rtt, loss, jitter, path) = metrics;
    // Số đo phải dạng chuẩn trong trần; dạng lạ bị từ chối trước khi chạm sổ.
    let parse = |v: &str, max: u32| -> Option<u32> {
        let n: u32 = v.parse().ok()?;
        (n <= max && v == n.to_string()).then_some(n)
    };
    let (Some(rtt_ms), Some(loss_x10)) = (parse(rtt, 10_000), parse(loss, 1_000)) else {
        return "ERR invalid-metrics\n".to_string();
    };
    let jitter_x10 = if jitter == "-" {
        None
    } else {
        match parse(jitter, 10_000) {
            Some(v) => Some(v),
            None => return "ERR invalid-metrics\n".to_string(),
        }
    };
    if !(path == "-" || valid_name(path)) {
        return "ERR invalid-metrics\n".to_string();
    }
    let Some(mut reg) = lock_mutex(registry) else {
        return "ERR storage\n".to_string();
    };
    let _lock = match store_lock(&reg.store_path.clone()) {
        Ok(lock) => lock,
        Err(_) => return "ERR storage\n".to_string(),
    };
    if !reload_locked(&mut reg) {
        return "ERR storage\n".to_string();
    }
    let known = reg
        .edges
        .get(&(site.to_string(), edge.to_string()))
        .map(|rec| rec.cert_fingerprint.is_some() && &rec.cert_fingerprint == peer_fingerprint)
        .unwrap_or(false);
    if !known {
        return "ERR not-authenticated\n".to_string();
    }
    // Lịch sử trước, seen sau: lịch sử hỏng thì báo lỗi rõ và không cập
    // nhật seen, tránh console hiện "thông suốt" trên nền lịch sử hỏng.
    if record_history(
        &reg.store_path.clone(),
        site,
        edge,
        path,
        rtt_ms,
        jitter_x10,
        loss_x10,
        "edge",
    )
    .is_err()
    {
        return "ERR storage\n".to_string();
    }
    match record_seen(
        &reg.store_path.clone(),
        site,
        edge,
        Some((rtt_ms, loss_x10, "edge")),
    ) {
        Ok(()) => "OK reported\n".to_string(),
        Err(_) => "ERR storage\n".to_string(),
    }
}

// ---- Đo độc lập từ controller (MEASURE/ECHO) ---------------------------
// Edge mở kết nối mTLS như REPORT rồi gửi MEASURE; controller kiểm danh
// tính theo vân tay chứng chỉ đã đăng ký, sau đó tự gửi 10 thử thách
// `ECHO <seq> <nonce-hex-32>` và tự bấm giờ từng `ECHO-REPLY` khớp đúng
// seq+nonce. Nonce ngẫu nhiên 128 bit mỗi thử thách chống giả mạo/phát
// lại; trả lời sai nonce bị bỏ qua tới hạn 500 mili-giây của thử thách
// đó rồi tính mất gói. Giới hạn 1 lần đo/10 giây mỗi edge (đặt chỗ
// trước khi đo, kể cả đo hỏng) và tối đa 10 gói nhỏ mỗi lần: controller
// không thành máy phát echo/phản xạ. Số đo là của kênh điều khiển
// controller-edge (đường `control`, nguồn controller-measured), không
// phải đường dữ liệu overlay/WAN; console hiển thị tách nhãn nguồn.
const MEASURE_COUNT: u32 = 10;
const MEASURE_TIMEOUT_MS: u64 = 500;
const MEASURE_MIN_INTERVAL_S: u64 = 10;

/// Thống kê từ các mẫu RTT micro-giây (None = mất gói): trả
/// (rtt_ms trung bình làm tròn, jitter_x10 trung bình lệch tuyệt đối
/// giữa hai mẫu kề nhau cùng nhận được, loss_x10). Không mẫu nào nhận
/// được thì None — không bịa RTT cho lần đo mất toàn bộ.
fn measure_stats(samples: &[Option<u64>]) -> Option<(u32, Option<u32>, u32)> {
    let received: Vec<u64> = samples.iter().filter_map(|v| *v).collect();
    if received.is_empty() || samples.is_empty() {
        return None;
    }
    let mean_us = received.iter().sum::<u64>() / received.len() as u64;
    let rtt_ms = ((mean_us + 500) / 1000).min(10_000) as u32;
    let diffs: Vec<u64> = samples
        .windows(2)
        .filter_map(|w| match (w[0], w[1]) {
            (Some(a), Some(b)) => Some(a.abs_diff(b)),
            _ => None,
        })
        .collect();
    let jitter_x10 = if diffs.is_empty() {
        None
    } else {
        let mean_diff_us = diffs.iter().sum::<u64>() / diffs.len() as u64;
        Some(((mean_diff_us + 50) / 100).min(10_000) as u32)
    };
    let lost = (samples.len() - received.len()) as u64;
    let loss_x10 = (lost * 1000 / samples.len() as u64) as u32;
    Some((rtt_ms, jitter_x10, loss_x10))
}

fn measure_reply(
    reader: &mut BufReader<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>,
    registry: &Arc<Mutex<Registry>>,
    site: &str,
    edge: &str,
    peer_fingerprint: &Option<String>,
) -> String {
    // Xác thực + đặt chỗ giới hạn tần suất dưới khoá, rồi thả khoá trong
    // lúc đo (tối đa ~5 giây) để không chặn các lệnh khác.
    let store_path = {
        let Some(mut reg) = lock_mutex(registry) else {
            return "ERR storage\n".to_string();
        };
        let _lock = match store_lock(&reg.store_path.clone()) {
            Ok(lock) => lock,
            Err(_) => return "ERR storage\n".to_string(),
        };
        if !reload_locked(&mut reg) {
            return "ERR storage\n".to_string();
        }
        let known = reg
            .edges
            .get(&(site.to_string(), edge.to_string()))
            .map(|rec| rec.cert_fingerprint.is_some() && &rec.cert_fingerprint == peer_fingerprint)
            .unwrap_or(false);
        if !known {
            return "ERR not-authenticated\n".to_string();
        }
        let now = now_unix();
        let key = format!("{site}|{edge}");
        if reg
            .measure_last
            .get(&key)
            .is_some_and(|last| now.saturating_sub(*last) < MEASURE_MIN_INTERVAL_S)
        {
            return "ERR rate-limited\n".to_string();
        }
        if reg.measure_last.len() > 4096 {
            reg.measure_last
                .retain(|_, last| now.saturating_sub(*last) < MEASURE_MIN_INTERVAL_S);
        }
        reg.measure_last.insert(key, now);
        reg.store_path.clone()
    };
    let mut samples: Vec<Option<u64>> = Vec::new();
    let mut aborted = false;
    for seq in 0..MEASURE_COUNT {
        if aborted {
            samples.push(None);
            continue;
        }
        let Ok(nonce) = random_bytes::<16>() else {
            return "ERR storage\n".to_string();
        };
        let nonce_hex = hex_encode(&nonce);
        let challenge = format!("ECHO {seq} {nonce_hex}\n");
        let expected = format!("ECHO-REPLY {seq} {nonce_hex}");
        let start = std::time::Instant::now();
        if reader.get_mut().write_all(challenge.as_bytes()).is_err()
            || reader.get_mut().flush().is_err()
        {
            aborted = true;
            samples.push(None);
            continue;
        }
        let mut sample = None;
        loop {
            let elapsed = start.elapsed();
            if elapsed.as_millis() as u64 >= MEASURE_TIMEOUT_MS {
                break;
            }
            let remaining = std::time::Duration::from_millis(MEASURE_TIMEOUT_MS) - elapsed;
            let _ = reader.get_ref().get_ref().set_read_timeout(Some(remaining));
            match read_bounded_line(reader, 256) {
                Ok(Some(line)) => {
                    if line.trim_end() == expected {
                        sample = Some(start.elapsed().as_micros() as u64);
                        break;
                    }
                    // Trả lời sai seq/nonce (giả mạo, phát lại, đến muộn
                    // của thử thách trước): bỏ qua, chờ tiếp tới hạn.
                }
                Ok(None) => {
                    aborted = true;
                    break;
                }
                Err(_) => break,
            }
        }
        samples.push(sample);
    }
    let _ = reader
        .get_ref()
        .get_ref()
        .set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let received = samples.iter().filter(|v| v.is_some()).count();
    // Ghi lịch sử/seen dưới khoá sổ như REPORT; lịch sử hỏng thì báo lỗi.
    let Some(mut reg) = lock_mutex(registry) else {
        return "ERR storage\n".to_string();
    };
    let _lock = match store_lock(&store_path) {
        Ok(lock) => lock,
        Err(_) => return "ERR storage\n".to_string(),
    };
    if !reload_locked(&mut reg) {
        return "ERR storage\n".to_string();
    }
    let Some((rtt_ms, jitter_x10, loss_x10)) = measure_stats(&samples) else {
        // Mất toàn bộ: chỉ ghi lần liên lạc xác thực, không bịa số đo.
        let _ = record_seen(&store_path, site, edge, None);
        return "ERR measure-no-reply\n".to_string();
    };
    if record_history(
        &store_path,
        site,
        edge,
        "control",
        rtt_ms,
        jitter_x10,
        loss_x10,
        "controller",
    )
    .is_err()
    {
        return "ERR storage\n".to_string();
    }
    match record_seen(&store_path, site, edge, Some((rtt_ms, loss_x10, "controller"))) {
        Ok(()) => format!(
            "OK measured rtt_ms={rtt_ms} jitter_x10={} loss_x10={loss_x10} samples={MEASURE_COUNT} received={received} source=controller-measured\n",
            jitter_x10.map(|v| v.to_string()).unwrap_or_else(|| "-".into())
        ),
        Err(_) => "ERR storage\n".to_string(),
    }
}

fn enroll_reply(
    registry: &Arc<Mutex<Registry>>,
    site: &str,
    edge: &str,
    public_key: &str,
    code: &str,
    endpoint: Option<String>,
    cert_fingerprint: Option<String>,
) -> String {
    // Kiểm tra dữ liệu TRƯỚC khi tiêu huỷ mã: khoá sai không đốt mã đúng.
    if !valid_name(site) || !valid_name(edge) {
        return "ERR invalid-name\n".to_string();
    }
    if !valid_wireguard_public_key(public_key) {
        return "ERR invalid-public-key\n".to_string();
    }
    if let Some(ep) = &endpoint {
        if !valid_endpoint(ep) {
            return "ERR invalid-endpoint\n".to_string();
        }
    }
    if cert_fingerprint.is_none() {
        // mTLS bắt buộc: không có vân tay chứng chỉ thì không đăng ký,
        // tránh tạo danh tính không xác thực được về sau.
        return "ERR not-authenticated\n".to_string();
    }
    let Some(mut reg) = lock_mutex(registry) else {
        return "ERR storage\n".to_string();
    };
    let _lock = match store_lock(&reg.store_path.clone()) {
        Ok(lock) => lock,
        Err(_) => return "ERR storage\n".to_string(),
    };
    if !reload_locked(&mut reg) {
        return "ERR storage\n".to_string();
    }
    // Chống dò mã đăng ký: 10 lần sai cho cùng site/edge thì khoá 300 giây.
    let failure_key = format!("{site}|{edge}");
    let now = now_unix();
    if let Some((count, locked_until)) = reg.enroll_failures.get(&failure_key) {
        if *count >= 10 && *locked_until > now {
            return "ERR too-many-attempts\n".to_string();
        }
    }
    // Kiểm tra mã tồn tại trước, chỉ tiêu huỷ sau khi enroll thành công
    // trong bộ nhớ và ghi bền được; thất bại ở bất kỳ bước nào mã còn nguyên.
    // Đăng ký lại/đổi danh tính cũng bắt buộc mã MỚI này: không có mã thì
    // khoá/vân tay cũ không bị ghi đè.
    let hash = sha256_hex(code.as_bytes());
    let code_ok = reg.codes.iter().any(|c| {
        c.site == site
            && c.edge == edge
            && c.expires_unix >= now
            && constant_time_eq(&c.code_hash_hex, &hash)
    });
    if !code_ok {
        if reg.enroll_failures.len() > 4096 {
            reg.enroll_failures.retain(|_, (_, until)| *until > now);
        }
        let entry = reg.enroll_failures.entry(failure_key).or_insert((0, 0));
        entry.0 += 1;
        if entry.0 >= 10 {
            entry.1 = now + 300;
        }
        return "ERR invalid-or-expired-code\n".to_string();
    }
    match reg.enroll(site, edge, public_key, endpoint, cert_fingerprint) {
        Ok((ip, identity_changed, is_new)) => {
            reg.consume_code(site, edge, code);
            match reg.save() {
                Ok(()) => {
                    let _ = record_seen(&reg.store_path.clone(), site, edge, None);
                    reg.enroll_failures.remove(&failure_key);
                    let store_path = reg.store_path.clone();
                    drop(reg);
                    auth::append_audit(
                        &store_path,
                        "edge_enroll",
                        site,
                        edge,
                        if is_new {
                            "new"
                        } else if identity_changed {
                            "identity-changed"
                        } else {
                            "re-enroll"
                        },
                    );
                    format!("OK {ip}\n")
                }
                Err(_) => {
                    let _ = reload_locked(&mut reg);
                    "ERR storage\n".to_string()
                }
            }
        }
        Err(e) => {
            let _ = reload_locked(&mut reg);
            format!("{e}\n")
        }
    }
}

/// Chấp nhận mọi chứng chỉ client ở tầng TLS; danh tính được kiểm tra bằng
/// vân tay chứng chỉ đã ghi khi đăng ký (PEERS), không tin chuỗi CA ngoài.
#[derive(Debug)]
struct AcceptAnyClientCert;

impl rustls::server::danger::ClientCertVerifier for AcceptAnyClientCert {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }
    #[allow(deprecated)]
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &sdwan_core::TLS_SIG_ALGS)
    }
    #[allow(deprecated)]
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &sdwan_core::TLS_SIG_ALGS)
    }
    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// Nạp hoặc tạo cặp chứng chỉ/khoá tự ký. Khoá riêng tạo mới quyền 0600
/// ngay từ đầu (create_new, không cửa sổ umask, không theo symlink);
/// chứng chỉ 0644. Chỉ còn một nửa cặp = dừng ồn ào, không đổi danh tính
/// lặng lẽ. Khoá có sẵn quyền rộng hơn 0600 bị siết lại khi nạp.
fn load_or_create_cert_pair(
    cert_path: &str,
    key_path: &str,
    sans: Vec<String>,
    label: &str,
) -> (Vec<u8>, Vec<u8>) {
    match (
        read_bounded_file(cert_path, 64 * 1024),
        read_bounded_file(key_path, 64 * 1024),
    ) {
        (Ok(cert), Ok(key)) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
            }
            return (cert, key);
        }
        (Err(e1), Err(e2))
            if e1.kind() == std::io::ErrorKind::NotFound
                && e2.kind() == std::io::ErrorKind::NotFound => {}
        _ => panic!(
            "chỉ còn một nửa cặp chứng chỉ/khoá {label} — dừng để tránh đổi danh tính lặng lẽ"
        ),
    }
    let certified =
        rcgen::generate_simple_self_signed(sans).expect("generate self-signed certificate");
    let cert_der = certified.cert.der().to_vec();
    let key_der = certified.key_pair.serialize_der();
    // Khoá trước chứng chỉ: crash giữa chừng để lại nửa cặp và lần sau
    // dừng ồn ào thay vì dùng chứng chỉ không khớp khoá.
    write_new_file(key_path, &key_der, 0o600).expect("write private key 0600");
    write_new_file(cert_path, &cert_der, 0o644).expect("write certificate");
    (cert_der, key_der)
}

fn load_or_create_cert(store: &str) -> (Vec<u8>, Vec<u8>) {
    load_or_create_cert_pair(
        &format!("{store}.cert.der"),
        &format!("{store}.key.der"),
        vec!["sdwan-controller".to_string()],
        "controller",
    )
}

/// Chứng chỉ console TLS riêng (không dùng chung khoá kênh điều khiển):
/// SAN localhost/127.0.0.1/::1 cho truy cập cục bộ; vân tay in ra để
/// người dùng ghim/so khớp khi trình duyệt cảnh báo chứng chỉ tự ký.
fn load_or_create_console_cert(store: &str) -> (Vec<u8>, Vec<u8>) {
    load_or_create_cert_pair(
        &format!("{store}.console.cert.der"),
        &format!("{store}.console.key.der"),
        vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ],
        "console",
    )
}

fn issue_code(store: &str, site: &str, edge: &str) {
    if !valid_name(site) || !valid_name(edge) {
        eprintln!("ERR invalid-name");
        std::process::exit(2);
    }
    let mut raw = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .expect("read /dev/urandom");
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let code = format!(
        "{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..16],
        &hex[16..24],
        &hex[24..32]
    );
    let _lock = store_lock(store).expect("lock store for issue-code");
    let mut reg = Registry::load(store);
    // Mã mới thay mã cũ chưa dùng của cùng edge.
    reg.codes.retain(|c| !(c.site == site && c.edge == edge));
    reg.codes.push(PendingCode {
        site: site.to_string(),
        edge: edge.to_string(),
        code_hash_hex: sha256_hex(code.as_bytes()),
        expires_unix: now_unix() + 24 * 3600,
    });
    reg.save().expect("persist issued code");
    println!("{code}");
}

/// Khai mạng LAN của site qua truy cập file máy chủ (như xoay khoá ký):
/// audit fail-closed trước khi đổi sổ, ghi bền nguyên tử dưới khoá sổ.
/// Tham số MTU/DNS vắng mặt hoặc `-` = không khai (MTU mặc định ở edge).
fn set_site_network_cli(store: &str, site: &str, lan: &str, mtu: &str, dns: &str) {
    let Some((_, network)) = parse_site_line(&format!("SITE {site} {lan} {mtu} {dns}")) else {
        eprintln!("ERR mạng site không hợp lệ: cần LAN CIDR chuẩn không chồng overlay/dải đặc biệt, MTU 576..=9000 hoặc -, DNS IPv4 cách nhau dấu phẩy hoặc -");
        std::process::exit(2);
    };
    require_audit_writable(store, "khai mạng site");
    let _lock = store_lock(store).expect("lock store for set-site-network");
    let mut reg = Registry::load(store);
    let net = SiteNet {
        lan: network.lan,
        mtu: if mtu == "-" { None } else { Some(network.mtu) },
        dns: network.dns,
    };
    if let Err(e) = reg.set_site_network(site, net) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    reg.save().expect("persist site network");
    audit_checked_or_exit(store, "site_network_set", site);
    println!("OK site-network {site} {lan}");
    // Nhắc rõ điều kiện toàn phần để quản trị viên không tưởng đã áp một nửa.
    let missing: Vec<&str> = reg
        .edges
        .values()
        .map(|rec| rec.site.as_str())
        .filter(|name| !reg.site_networks.contains_key(*name))
        .collect();
    if !missing.is_empty() {
        let mut missing = missing;
        missing.sort_unstable();
        missing.dedup();
        println!(
            "Lưu ý: site chưa khai mạng LAN: {}. Gói cấu hình chỉ áp được khi mọi site đã khai đủ (hoặc xoá hết để về overlay).",
            missing.join(", ")
        );
    }
}

fn clear_site_network_cli(store: &str, site: &str) {
    if !valid_name(site) {
        eprintln!("ERR invalid-name");
        std::process::exit(2);
    }
    require_audit_writable(store, "xoá mạng site");
    let _lock = store_lock(store).expect("lock store for clear-site-network");
    let mut reg = Registry::load(store);
    if !reg.clear_site_network(site) {
        eprintln!("ERR site chưa khai mạng LAN");
        std::process::exit(1);
    }
    reg.save().expect("persist cleared site network");
    audit_checked_or_exit(store, "site_network_clear", site);
    println!("OK cleared site-network {site}");
}

fn list_site_networks_cli(store: &str) {
    let _lock = store_lock(store).expect("lock store for list-site-networks");
    let reg = Registry::load(store);
    if reg.site_networks.is_empty() {
        println!("chưa khai mạng site nào (gói cấu hình dạng overlay)");
    }
    for (site, net) in &reg.site_networks {
        println!("{}", net.site_line(site));
    }
}

// ---- Sao lưu / khôi phục controller ------------------------------------
// Gói mới mã hoá (bản 2): header rõ
//   SDWANLITE-BACKUP-ENC 2
//   kdf argon2id m=<KiB> t=<vòng> p=<luồng>
//   cipher aes-256-gcm
//   salt <hex 16 byte>
//   nonce <hex 12 byte>
// rồi ciphertext AES-256-GCM (ring) của toàn bộ gói rõ bản 1 dưới đây,
// khoá suy từ mật khẩu bằng Argon2id (thư viện argon2), muối/nonce
// ngẫu nhiên /dev/urandom mỗi gói, toàn bộ header là AAD nên sửa tham
// số/muối/nonce/ciphertext đều fail-closed; sai mật khẩu và gói bị sửa
// cho cùng một lỗi chung. Mật khẩu chỉ qua SDWAN_BACKUP_PASSWORD hoặc
// stdin khi SDWAN_BACKUP_PASSWORD_STDIN=1, không argv/log/audit, và bị
// xoá khỏi bộ nhớ sau khi dùng. Gói rõ bản 1 cũ vẫn verify/restore được
// kèm cảnh báo chưa mã hoá (đường chuyển: khôi phục rồi sao lưu lại có
// mật khẩu, xoá gói cũ theo quy trình của vận hành viên).
// Một file sao lưu duy nhất quyền 0600, định dạng phần rõ:
//   SDWANLITE-BACKUP 1
//   created <unix>
//   version <phiên bản>
//   FILE <tên-logic> <số-byte> <sha256>\n<nội dung thô>\n   (lặp lại)
//   END <sha256 của mọi byte trước dòng END>
// Tên logic thuộc danh sách trắng cố định (không đường dẫn tuỳ ý nên
// khôi phục không ghi ra ngoài các file trạng thái của store). Gói chứa
// khoá riêng/băm mật khẩu nên: file 0600, không ghi đè file có sẵn, khôi
// phục từ chối file quyền rộng hơn 0600, log chỉ in số file/số byte.
// Khôi phục: kiểm checksum + phân tích ngữ nghĩa (sổ/tài khoản/seen/
// lịch sử/khoá ký) TRƯỚC khi chạm đĩa; chụp trạng thái hiện tại trong bộ
// nhớ; ghi nguyên tử từng file; file vắng mặt trong gói bị xoá để về
// đúng trạng thái đã sao lưu; kiểm chứng lại sau ghi; bất kỳ lỗi nào
// cũng quay về ảnh chụp trước khôi phục. Vận hành viên phải dừng
// controller/console trước khi khôi phục (khoá file chỉ chặn các lệnh
// CLI cùng dùng khoá, không chặn tiến trình đang chạy đọc trạng thái cũ).
const BACKUP_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const BACKUP_MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

const BACKUP_ENC_MAGIC: &str = "SDWANLITE-BACKUP-ENC 2";
const BACKUP_KDF_M_KIB: u32 = 65_536;
const BACKUP_KDF_T: u32 = 3;
const BACKUP_KDF_P: u32 = 1;

type BackupMembers = Vec<(String, Vec<u8>)>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BackupKind {
    Encrypted,
    PlainLegacy,
}

impl BackupKind {
    fn label(self) -> &'static str {
        match self {
            BackupKind::Encrypted => "backup-encrypted",
            BackupKind::PlainLegacy => "backup-plain-legacy",
        }
    }
}

/// Xoá chuỗi secret khỏi bộ nhớ (ghi đè byte) trước khi drop.
fn wipe_string(secret: &mut String) {
    // SAFETY: ghi đè byte của chính chuỗi này, không đổi độ dài/UTF-8
    // quan sát được sau đó vì chuỗi không còn được đọc.
    unsafe {
        for b in secret.as_mut_vec().iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn valid_backup_password(password: &str) -> bool {
    (12..=128).contains(&password.chars().count()) && !password.chars().any(|c| c.is_control())
}

/// Lấy mật khẩu sao lưu từ env hoặc stdin (không bao giờ argv). Trả
/// Ok(None) khi không đặt nguồn mật khẩu nào và không bắt buộc (để đọc
/// gói rõ cũ); gói mã hoá thiếu mật khẩu sẽ bị từ chối ở decode_backup.
fn backup_password(required: bool) -> Result<Option<String>, String> {
    let password = if let Ok(value) = std::env::var("SDWAN_BACKUP_PASSWORD") {
        Some(value)
    } else if std::env::var("SDWAN_BACKUP_PASSWORD_STDIN").as_deref() == Ok("1") {
        let mut line = String::new();
        let n = std::io::stdin()
            .lock()
            .take(512)
            .read_line(&mut line)
            .map_err(|_| "không đọc được mật khẩu sao lưu từ stdin".to_string())?;
        if n == 0 {
            return Err("stdin không có mật khẩu sao lưu".to_string());
        }
        Some(line.trim_end_matches(['\n', '\r']).to_string())
    } else {
        None
    };
    match password {
        Some(mut pw) => {
            if valid_backup_password(&pw) {
                Ok(Some(pw))
            } else {
                wipe_string(&mut pw);
                Err("mật khẩu sao lưu cần 12-128 ký tự, không ký tự điều khiển".to_string())
            }
        }
        None if required => Err(
            "thiếu mật khẩu sao lưu: đặt SDWAN_BACKUP_PASSWORD hoặc SDWAN_BACKUP_PASSWORD_STDIN=1 rồi nhập qua stdin (không truyền qua argv)"
                .to_string(),
        ),
        None => Ok(None),
    }
}

fn derive_backup_key(
    password: &str,
    salt: &[u8],
    m_kib: u32,
    t: u32,
    lanes: u32,
) -> Result<[u8; 32], String> {
    let params = argon2::Params::new(m_kib, t, lanes, Some(32))
        .map_err(|_| "tham số Argon2id của gói không hợp lệ".to_string())?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|_| "không suy được khoá sao lưu".to_string())?;
    Ok(key)
}

fn encrypt_backup(payload: &[u8], password: &str) -> Result<Vec<u8>, String> {
    encrypt_backup_with_params(
        payload,
        password,
        BACKUP_KDF_M_KIB,
        BACKUP_KDF_T,
        BACKUP_KDF_P,
    )
}

fn encrypt_backup_with_params(
    payload: &[u8],
    password: &str,
    m_kib: u32,
    t: u32,
    lanes: u32,
) -> Result<Vec<u8>, String> {
    let salt = random_bytes::<16>().map_err(|_| "không đọc được /dev/urandom".to_string())?;
    let nonce = random_bytes::<12>().map_err(|_| "không đọc được /dev/urandom".to_string())?;
    let header = format!(
        "{BACKUP_ENC_MAGIC}\nkdf argon2id m={m_kib} t={t} p={lanes}\ncipher aes-256-gcm\nsalt {}\nnonce {}\n",
        hex_encode(&salt),
        hex_encode(&nonce)
    );
    let mut key = derive_backup_key(password, &salt, m_kib, t, lanes)?;
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key)
        .map_err(|_| "không tạo được khoá mã hoá sao lưu".to_string())?;
    for b in key.iter_mut() {
        // SAFETY: ghi đè khoá trong bộ nhớ của chính hàm này sau khi
        // ring đã sao chép vào UnboundKey.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    let sealing = ring::aead::LessSafeKey::new(unbound);
    let mut in_out = payload.to_vec();
    sealing
        .seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::from(header.as_bytes()),
            &mut in_out,
        )
        .map_err(|_| "không mã hoá được gói sao lưu".to_string())?;
    let mut out = header.into_bytes();
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Giải mã gói bản 2. Mọi lỗi xác thực (sai mật khẩu, sửa byte, cụt gói)
/// cho cùng một câu lỗi chung, không lộ điểm hỏng.
fn decrypt_backup(bytes: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let generic = || "mật khẩu sai hoặc gói mã hoá hỏng/bị sửa".to_string();
    if bytes.len() as u64 > BACKUP_MAX_TOTAL_BYTES + 64 * 1024 + 16 {
        return Err("gói sao lưu vượt trần".to_string());
    }
    // Header đúng 5 dòng ASCII; phần còn lại là ciphertext nhị phân.
    let mut pos = 0usize;
    let mut lines: Vec<&str> = Vec::new();
    for _ in 0..5 {
        let Some(rel) = bytes[pos..].iter().position(|b| *b == b'\n') else {
            return Err(generic());
        };
        let line = std::str::from_utf8(&bytes[pos..pos + rel]).map_err(|_| generic())?;
        lines.push(line);
        pos += rel + 1;
        if pos > 1024 {
            return Err(generic());
        }
    }
    if lines[0] != BACKUP_ENC_MAGIC || lines[2] != "cipher aes-256-gcm" {
        return Err(generic());
    }
    let parse_param = |text: &str, prefix: &str| -> Option<u32> {
        let value = text.strip_prefix(prefix)?;
        let n: u32 = value.parse().ok()?;
        (value == n.to_string()).then_some(n)
    };
    let kdf_parts: Vec<&str> = lines[1].split(' ').collect();
    if kdf_parts.len() != 5 || kdf_parts[0] != "kdf" || kdf_parts[1] != "argon2id" {
        return Err(generic());
    }
    let (Some(m_kib), Some(t), Some(lanes)) = (
        parse_param(kdf_parts[2], "m="),
        parse_param(kdf_parts[3], "t="),
        parse_param(kdf_parts[4], "p="),
    ) else {
        return Err(generic());
    };
    // Trần tham số KDF: gói bị sửa không biến verify thành cạn CPU/RAM.
    if !(8 * 1024..=128 * 1024).contains(&m_kib)
        || !(1..=5).contains(&t)
        || !(1..=4).contains(&lanes)
        || u64::from(m_kib) * u64::from(t) > 384 * 1024
    {
        return Err("tham số Argon2id của gói ngoài trần an toàn".to_string());
    }
    let parse_hex = |line: &str, prefix: &str, len: usize| -> Option<Vec<u8>> {
        let value = line.strip_prefix(prefix)?;
        if value.len() != len * 2
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        hex_decode(value).filter(|v| v.len() == len)
    };
    let (Some(salt), Some(nonce)) = (
        parse_hex(lines[3], "salt ", 16),
        parse_hex(lines[4], "nonce ", 12),
    ) else {
        return Err(generic());
    };
    let header = &bytes[..pos];
    let ciphertext = &bytes[pos..];
    if ciphertext.len() <= 16 {
        return Err(generic());
    }
    let mut key = derive_backup_key(password, &salt, m_kib, t, lanes)?;
    let unbound =
        ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key).map_err(|_| generic())?;
    for b in key.iter_mut() {
        // SAFETY: như encrypt: xoá bản sao khoá của hàm này.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    let opening = ring::aead::LessSafeKey::new(unbound);
    let mut in_out = ciphertext.to_vec();
    let nonce_arr: [u8; 12] = nonce.try_into().map_err(|_| generic())?;
    let plain = opening
        .open_in_place(
            ring::aead::Nonce::assume_unique_for_key(nonce_arr),
            ring::aead::Aad::from(header),
            &mut in_out,
        )
        .map_err(|_| generic())?;
    Ok(plain.to_vec())
}

/// Đọc gói sao lưu bất kỳ bản: mã hoá bản 2 (cần mật khẩu) hoặc rõ
/// bản 1 cũ (tương thích kèm cảnh báo ở lớp CLI).
fn decode_backup(
    bytes: &[u8],
    password: Option<&str>,
) -> Result<(BackupMembers, BackupKind), String> {
    if bytes.starts_with(format!("{BACKUP_ENC_MAGIC}\n").as_bytes()) {
        let password = password.ok_or(
            "gói sao lưu đã mã hoá: đặt SDWAN_BACKUP_PASSWORD hoặc SDWAN_BACKUP_PASSWORD_STDIN=1",
        )?;
        let plain = decrypt_backup(bytes, password)?;
        Ok((parse_backup(&plain)?, BackupKind::Encrypted))
    } else if bytes.starts_with(b"SDWANLITE-BACKUP 1\n") {
        Ok((parse_backup(bytes)?, BackupKind::PlainLegacy))
    } else {
        Err("không phải gói sao lưu SDWANLITE".to_string())
    }
}

fn backup_members(store: &str) -> Vec<(&'static str, String)> {
    vec![
        ("registry", store.to_string()),
        ("accounts", auth::accounts_path(store)),
        ("audit", auth::audit_path(store)),
        ("audit-prev", auth::audit_prev_path(store)),
        ("seen", seen_path(store)),
        ("history", history_path(store)),
        ("signing-key", format!("{store}.signing.key")),
        ("signing-key-prev", format!("{store}.signing.key.prev")),
        ("signing-rotation", format!("{store}.signing-rotation.txt")),
        ("cert", format!("{store}.cert.der")),
        ("key", format!("{store}.key.der")),
        ("console-cert", format!("{store}.console.cert.der")),
        ("console-key", format!("{store}.console.key.der")),
    ]
}

/// Phân tích ngữ nghĩa các thành phần có cấu trúc; thành phần nhị phân
/// (chứng chỉ/khoá DER) chỉ kiểm không rỗng và trong trần. Lỗi trả tên
/// thành phần, không kèm nội dung.
fn validate_backup_members(members: &[(String, Vec<u8>)]) -> Result<(), String> {
    let get = |name: &str| members.iter().find(|(n, _)| n == name).map(|(_, b)| b);
    let Some(registry) = get("registry") else {
        return Err("gói thiếu sổ đăng ký".to_string());
    };
    fn text<'a>(name: &str, bytes: &'a [u8]) -> Result<&'a str, String> {
        std::str::from_utf8(bytes).map_err(|_| format!("{name} không phải UTF-8"))
    }
    Registry::parse(text("registry", registry)?, "")
        .map_err(|_| "sổ đăng ký trong gói hỏng".to_string())?;
    for name in ["audit", "audit-prev"] {
        if let Some(b) = get(name) {
            text(name, b).map_err(|_| format!("{name} trong gói hỏng"))?;
        }
    }
    if let Some(b) = get("accounts") {
        auth::parse_accounts(text("accounts", b)?)
            .map_err(|_| "file tài khoản trong gói hỏng".to_string())?;
    }
    if let Some(b) = get("seen") {
        parse_seen(text("seen", b)?).map_err(|_| "file seen trong gói hỏng".to_string())?;
    }
    if let Some(b) = get("history") {
        parse_history(text("history", b)?).map_err(|_| "lịch sử đo trong gói hỏng".to_string())?;
    }
    for name in ["signing-key", "signing-key-prev"] {
        if let Some(b) = get(name) {
            let seed = text(name, b)?.trim();
            if hex_decode(seed).map(|v| v.len()) != Some(32) {
                return Err(format!("{name} trong gói hỏng"));
            }
        }
    }
    for name in ["cert", "key", "console-cert", "console-key"] {
        if let Some(b) = get(name) {
            if b.is_empty() || b.len() > 64 * 1024 {
                return Err(format!("{name} trong gói hỏng"));
            }
        }
    }
    // Cặp chứng chỉ/khoá phải đi cùng nhau, không khôi phục nửa cặp.
    for (cert, key) in [("cert", "key"), ("console-cert", "console-key")] {
        if get(cert).is_some() != get(key).is_some() {
            return Err(format!("gói thiếu một nửa cặp {cert}/{key}"));
        }
    }
    Ok(())
}

fn build_backup(store: &str) -> Result<Vec<u8>, String> {
    let _lock = store_lock(store).map_err(|e| format!("không khoá được sổ: {e}"))?;
    let _alock =
        auth::accounts_lock(store).map_err(|e| format!("không khoá được tài khoản: {e}"))?;
    // Giữ khoá audit khi đọc cặp audit/audit-prev: xoay/ghi audit giữa
    // chừng không làm gói chứa hai thế hệ lệch nhau.
    let _audit_lock =
        auth::audit_lock(store).map_err(|e| format!("không khoá được audit log: {e}"))?;
    let mut members: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total: u64 = 0;
    for (name, path) in backup_members(store) {
        match read_bounded_file(&path, BACKUP_MAX_FILE_BYTES) {
            Ok(bytes) => {
                total += bytes.len() as u64;
                if total > BACKUP_MAX_TOTAL_BYTES {
                    return Err("trạng thái vượt trần sao lưu 16 MiB".to_string());
                }
                members.push((name.to_string(), bytes));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if name == "registry" {
                    return Err("chưa có sổ đăng ký để sao lưu".to_string());
                }
            }
            Err(_) => return Err(format!("không đọc được {name} (hoặc vượt trần 8 MiB)")),
        }
    }
    // Seen/lịch sử là dữ liệu đo: hỏng thì loại khỏi gói kèm cảnh báo rõ
    // thay vì chặn sao lưu toàn bộ lúc sự cố; sau khôi phục trạng thái sẽ
    // "chưa rõ"/trống trung thực. Sổ/tài khoản/khoá hỏng vẫn chặn cứng.
    members.retain(|(name, bytes)| {
        let ok = match name.as_str() {
            "seen" => std::str::from_utf8(bytes)
                .map(parse_seen)
                .is_ok_and(|r| r.is_ok()),
            "history" => std::str::from_utf8(bytes)
                .map(parse_history)
                .is_ok_and(|r| r.is_ok()),
            _ => true,
        };
        if !ok {
            eprintln!("WARN {name} hỏng nên không đưa vào gói sao lưu");
        }
        ok
    });
    validate_backup_members(&members)?;
    let mut out = format!(
        "SDWANLITE-BACKUP 1\ncreated {}\nversion {}\n",
        now_unix(),
        env!("CARGO_PKG_VERSION")
    )
    .into_bytes();
    for (name, bytes) in &members {
        out.extend_from_slice(
            format!("FILE {name} {} {}\n", bytes.len(), sha256_hex(bytes)).as_bytes(),
        );
        out.extend_from_slice(bytes);
        out.push(b'\n');
    }
    let checksum = sha256_hex(&out);
    out.extend_from_slice(format!("END {checksum}\n").as_bytes());
    Ok(out)
}

/// Phân tích + kiểm chứng toàn gói. Trả danh sách (tên, nội dung).
fn parse_backup(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if bytes.len() as u64 > BACKUP_MAX_TOTAL_BYTES + 64 * 1024 {
        return Err("gói sao lưu vượt trần".to_string());
    }
    // Dòng END là dòng cuối; checksum phủ mọi byte trước nó. Quét trên
    // byte thô (nội dung DER nhị phân không qua chuyển đổi chuỗi).
    let Some(end_pos) = bytes.windows(5).rposition(|w| w == b"\nEND ") else {
        return Err("gói thiếu dòng END".to_string());
    };
    let end_line =
        std::str::from_utf8(&bytes[end_pos + 1..]).map_err(|_| "dòng END hỏng".to_string())?;
    let claimed = end_line
        .strip_prefix("END ")
        .and_then(|v| v.strip_suffix('\n'))
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("dòng END hỏng")?;
    if sha256_hex(&bytes[..end_pos + 1]) != claimed {
        return Err("checksum toàn gói không khớp".to_string());
    }
    let mut pos = 0usize;
    let next_line = |pos: &mut usize| -> Result<String, String> {
        let start = *pos;
        while *pos < bytes.len() && bytes[*pos] != b'\n' {
            *pos += 1;
        }
        if *pos >= bytes.len() {
            return Err("gói cụt".to_string());
        }
        let line = String::from_utf8(bytes[start..*pos].to_vec())
            .map_err(|_| "tiêu đề gói không phải UTF-8".to_string())?;
        *pos += 1;
        Ok(line)
    };
    if next_line(&mut pos)? != "SDWANLITE-BACKUP 1" {
        return Err("không phải gói sao lưu SDWANLITE bản 1".to_string());
    }
    let created = next_line(&mut pos)?;
    if !created.starts_with("created ") || created[8..].parse::<u64>().is_err() {
        return Err("dòng created hỏng".to_string());
    }
    if !next_line(&mut pos)?.starts_with("version ") {
        return Err("dòng version hỏng".to_string());
    }
    let allowed: Vec<&str> = backup_members("").iter().map(|(n, _)| *n).collect();
    let mut members: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total: u64 = 0;
    while pos <= end_pos {
        if pos == end_pos + 1 {
            break;
        }
        let header = next_line(&mut pos)?;
        let f: Vec<&str> = header.split(' ').collect();
        if f.len() != 4 || f[0] != "FILE" || !allowed.contains(&f[1]) {
            return Err("tiêu đề FILE hỏng hoặc tên ngoài danh sách trắng".to_string());
        }
        if members.iter().any(|(n, _)| n == f[1]) {
            return Err("gói trùng thành phần".to_string());
        }
        let len: usize = f[2].parse().map_err(|_| "độ dài FILE hỏng")?;
        if len as u64 > BACKUP_MAX_FILE_BYTES || f[2] != len.to_string() {
            return Err("độ dài FILE vượt trần".to_string());
        }
        total += len as u64;
        if total > BACKUP_MAX_TOTAL_BYTES {
            return Err("gói vượt trần tổng".to_string());
        }
        if pos + len >= bytes.len() || bytes[pos + len] != b'\n' {
            return Err("nội dung FILE cụt".to_string());
        }
        let content = bytes[pos..pos + len].to_vec();
        if sha256_hex(&content) != f[3] {
            return Err(format!("checksum {} không khớp", f[1]));
        }
        members.push((f[1].to_string(), content));
        pos += len + 1;
    }
    if pos != end_pos + 1 {
        return Err("gói có byte thừa".to_string());
    }
    validate_backup_members(&members)?;
    Ok(members)
}

fn read_backup_file(
    path: &str,
    password: Option<&str>,
) -> Result<(BackupMembers, BackupKind), String> {
    // Gói chứa khoá riêng: quyền rộng hơn 0600 là từ chối, không đọc tiếp.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("không đọc được gói sao lưu: {e}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err("gói sao lưu quyền rộng hơn 0600; siết quyền rồi thử lại".to_string());
        }
    }
    let bytes = read_bounded_file(path, BACKUP_MAX_TOTAL_BYTES + 64 * 1024 + 16)
        .map_err(|_| "không đọc được gói sao lưu (hoặc vượt trần)".to_string())?;
    decode_backup(&bytes, password)
}

fn warn_plain_legacy(kind: BackupKind) {
    if kind == BackupKind::PlainLegacy {
        eprintln!(
            "WARN gói sao lưu cũ chưa mã hoá (bản 1): chứa khoá riêng dạng rõ; sau khi khôi phục/kiểm chứng hãy sao lưu lại có mật khẩu và xoá gói cũ theo quy trình của vận hành viên"
        );
    }
}

fn backup_cli(store: &str, dest: &str) {
    require_audit_writable(store, "sao lưu");
    let mut password = match backup_password(true) {
        Ok(Some(pw)) => pw,
        Ok(None) => unreachable!("required password"),
        Err(e) => {
            eprintln!("ERR {e}");
            std::process::exit(2);
        }
    };
    let mut plain = match build_backup(store) {
        Ok(bytes) => bytes,
        Err(e) => {
            wipe_string(&mut password);
            eprintln!("ERR sao lưu thất bại: {e}");
            std::process::exit(1);
        }
    };
    let bytes = encrypt_backup(&plain, &password);
    for b in plain.iter_mut() {
        // SAFETY: xoá bản rõ trong bộ nhớ của chính hàm này sau mã hoá.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    wipe_string(&mut password);
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("ERR sao lưu thất bại: {e}");
            std::process::exit(1);
        }
    };
    // create_new 0600: không ghi đè bản sao lưu cũ, không cửa sổ umask.
    if let Err(e) = write_new_file(dest, &bytes, 0o600) {
        eprintln!("ERR không ghi được file sao lưu (đã tồn tại?): {e}");
        std::process::exit(1);
    }
    audit_checked_or_exit(store, "controller_backup", BackupKind::Encrypted.label());
    println!("OK backup-encrypted {} bytes", bytes.len());
}

fn verify_backup_cli(path: &str) {
    let mut password = match backup_password(false) {
        Ok(pw) => pw,
        Err(e) => {
            eprintln!("ERR {e}");
            std::process::exit(2);
        }
    };
    let result = read_backup_file(path, password.as_deref());
    if let Some(pw) = password.as_mut() {
        wipe_string(pw);
    }
    match result {
        Ok((members, kind)) => {
            warn_plain_legacy(kind);
            let total: usize = members.iter().map(|(_, b)| b.len()).sum();
            println!(
                "OK backup-valid {} files {} bytes {}",
                members.len(),
                total,
                kind.label()
            );
        }
        Err(e) => {
            eprintln!("ERR gói sao lưu không hợp lệ: {e}");
            std::process::exit(1);
        }
    }
}

fn restore_cli(store: &str, src: &str) {
    let mut password = match backup_password(false) {
        Ok(pw) => pw,
        Err(e) => {
            eprintln!("ERR {e}");
            std::process::exit(2);
        }
    };
    let result = read_backup_file(src, password.as_deref());
    if let Some(pw) = password.as_mut() {
        wipe_string(pw);
    }
    let (members, kind) = match result {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("ERR khôi phục bị từ chối trước khi chạm đĩa: {e}");
            std::process::exit(1);
        }
    };
    warn_plain_legacy(kind);
    // Fail-closed khi controller/console cùng sổ đang chạy: chúng giữ
    // trạng thái bộ nhớ, ghi đè file lúc này sẽ làm đĩa/bộ nhớ lệch và
    // lần ghi sau của chúng có thể đè mất bản khôi phục. Khoá độc quyền
    // giữ tới sau khi ghi audit; tiến trình khởi động giữa chừng chờ ở
    // khoá chia sẻ rồi mới nạp trạng thái đã khôi phục.
    let _running_locks = match try_acquire_restore_locks(store) {
        Ok(locks) => locks,
        Err(message) => {
            // Audit cố gắng ghi vết lần bị chặn (chỉ thêm dòng audit,
            // không chạm thành phần nào của gói); audit lỗi cũng vẫn
            // từ chối khôi phục.
            if let Err(e) = auth::append_audit_checked(
                store,
                "controller_restore_blocked",
                "server-file",
                kind.label(),
                "blocked-running",
            ) {
                eprintln!("WARN không ghi được audit lần khôi phục bị chặn: {e}");
            }
            eprintln!("ERR khôi phục bị từ chối: {message}");
            std::process::exit(1);
        }
    };
    let _lock = store_lock(store).expect("lock store for restore");
    let _alock = auth::accounts_lock(store).expect("lock accounts for restore");
    // Khoá audit trong lúc chụp/ghi/kiểm chứng: ghi audit đồng thời
    // không chen vào giữa cặp audit/audit-prev đang khôi phục. Nhả
    // trước dòng audit controller_restore ở cuối (hàm ghi tự lấy khoá).
    let audit_lock = auth::audit_lock(store).expect("lock audit for restore");
    let paths = backup_members(store);
    // Ảnh chụp trạng thái hiện tại để rollback khi bất kỳ bước nào lỗi.
    let mut snapshot: Vec<(String, Option<Vec<u8>>)> = Vec::new();
    for (name, path) in &paths {
        match read_bounded_file(path, BACKUP_MAX_FILE_BYTES) {
            Ok(bytes) => snapshot.push((name.to_string(), Some(bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                snapshot.push((name.to_string(), None))
            }
            Err(_) => {
                eprintln!("ERR không chụp được trạng thái hiện tại ({name}); chưa chạm đĩa");
                std::process::exit(1);
            }
        }
    }
    let apply = |want: &[(String, Option<Vec<u8>>)]| -> Result<(), String> {
        for (name, path) in &paths {
            let content = want
                .iter()
                .find(|(n, _)| n == name)
                .and_then(|(_, b)| b.as_ref());
            match content {
                Some(bytes) => write_atomic_secret(path, bytes)
                    .map_err(|_| format!("không ghi được {name}"))?,
                None => match std::fs::remove_file(path) {
                    Ok(()) => sync_parent_dir(path).map_err(|_| "không sync thư mục")?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(format!("không xoá được {name} cũ")),
                },
            }
        }
        Ok(())
    };
    let want: Vec<(String, Option<Vec<u8>>)> = paths
        .iter()
        .map(|(name, _)| {
            (
                name.to_string(),
                members
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, b)| b.clone()),
            )
        })
        .collect();
    let verify_after = |want: &[(String, Option<Vec<u8>>)]| -> Result<(), String> {
        for (name, path) in &paths {
            let expected = want
                .iter()
                .find(|(n, _)| n == name)
                .and_then(|(_, b)| b.as_ref());
            match (expected, read_bounded_file(path, BACKUP_MAX_FILE_BYTES)) {
                (Some(bytes), Ok(on_disk)) if &on_disk == bytes => {}
                (None, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(format!("kiểm chứng sau khôi phục lệch ở {name}")),
            }
        }
        Ok(())
    };
    if let Err(e) = apply(&want).and_then(|()| verify_after(&want)) {
        // Rollback về ảnh chụp trước khôi phục rồi kiểm chứng lại.
        match apply(&snapshot).and_then(|()| verify_after(&snapshot)) {
            Ok(()) => eprintln!("ERR khôi phục thất bại ({e}); đã quay về trạng thái trước"),
            Err(re) => eprintln!(
                "ERR khôi phục thất bại ({e}) và rollback cũng lỗi ({re}); kiểm tra thủ công ngay"
            ),
        }
        std::process::exit(1);
    }
    drop(audit_lock);
    drop(_alock);
    drop(_lock);
    audit_checked_or_exit(store, "controller_restore", kind.label());
    println!("OK restored {} files", members.len());
}

// ---- Console lab có đăng nhập/phân quyền --------------------------------
// HTTP tối giản bằng std trên TLS tích hợp (rustls, chứng chỉ tự sinh
// riêng cho console, vân tay in ra để người dùng so khớp/ghim) hoặc HTTP
// rõ chỉ loopback khi chọn --http. Mọi API dữ liệu yêu cầu phiên đăng
// nhập; thao tác ghi yêu cầu thêm CSRF token và quyền phù hợp kiểm tra
// phía máy chủ (xem auth.rs). Chứng chỉ tự ký không phải niềm tin mặc
// định của trình duyệt và không tuyên bố an toàn khi mở thẳng ra
// Internet: người dùng phải so khớp vân tay qua kênh tin cậy.

// Bản nhúng đã thu nhỏ lúc build (build.rs); nguồn console.html dễ đọc.
const CONSOLE_HTML: &str = include_str!(concat!(env!("OUT_DIR"), "/console.min.html"));
const LOGO_SVG: &str = include_str!("../../../assets/logo.svg");
const LOGO_DARK_SVG: &str = include_str!("../../../assets/logo-dark.svg");
const FAVICON_SVG: &str = include_str!("../../../assets/favicon.svg");
const MAX_BODY_BYTES: usize = 16 * 1024;

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// JSON trạng thái từ nội dung sổ đăng ký. Chỉ xuất site/edge/địa chỉ
/// overlay và phiên bản cấu hình — không khoá công khai, không vân tay chứng
/// chỉ, không mã đăng ký (kể cả dạng băm). Sổ chưa có (None) = chưa site thật.
fn console_status_json(
    store_text: Option<&str>,
    seen_text: Option<&str>,
    history_text: Option<&str>,
    now: u64,
) -> Result<String, String> {
    // Dùng chung phân tích + validate ngữ nghĩa của sổ đăng ký: sổ hỏng
    // hoặc chứa giá trị không chuẩn thì báo lỗi, không xuất ra console.
    // Chỉ xuất site/edge/địa chỉ overlay, phiên bản cấu hình và trạng thái
    // cảnh báo (ok/degraded/lost/unknown + tuổi liên lạc + số đo edge tự
    // báo) — không khoá công khai, vân tay, endpoint hay mã đăng ký.
    // File seen hỏng thì coi như chưa rõ trạng thái, không bịa số.
    let seen = seen_text
        .and_then(|t| parse_seen(t).ok())
        .unwrap_or_default();
    let (edges, config_version) = match store_text {
        None => (Vec::new(), 0),
        Some(text) => {
            let reg = Registry::parse(text, "")?;
            let edges = reg
                .edges
                .values()
                .map(|rec| {
                    let entry = seen.get(&(rec.site.clone(), rec.edge.clone()));
                    let (state, age) = seen_state(entry, now);
                    let num = |v: Option<u32>| {
                        v.map(|n| n.to_string()).unwrap_or_else(|| "null".into())
                    };
                    format!(
                        "{{\"site\":\"{}\",\"edge\":\"{}\",\"overlay_ip\":\"{}\",\"state\":\"{state}\",\"last_seen_age_s\":{},\"rtt_ms\":{},\"loss_x10\":{},\"metrics_source\":{}}}",
                        json_escape(&rec.site),
                        json_escape(&rec.edge),
                        json_escape(&rec.overlay_ip),
                        age.map(|n| n.to_string()).unwrap_or_else(|| "null".into()),
                        num(entry.and_then(|e| e.rtt_ms)),
                        num(entry.and_then(|e| e.loss_x10)),
                        match entry.and_then(|e| e.source) {
                            Some("controller") => "\"controller-measured\"",
                            Some(_) => "\"edge-reported\"",
                            None => "null",
                        }
                    )
                })
                .collect::<Vec<_>>();
            (edges, reg.config_version)
        }
    };
    Ok(format!(
        "{{\"version\":\"{}\",\"config_version\":{},\"edges\":[{}],\"sla\":{}}}",
        env!("CARGO_PKG_VERSION"),
        config_version,
        edges.join(","),
        sla_json(history_text, now)
    ))
}

/// Host có thuộc loopback không: `127.0.0.1`, `localhost` (không phân biệt
/// hoa/thường) hoặc `[::1]`, có hoặc không kèm cổng hợp lệ. Mọi dạng khác
/// (kể cả thiếu Host, userinfo, cổng hỏng) đều không thuộc loopback.
fn host_is_loopback(host: Option<&str>) -> bool {
    let Some(host) = host else { return false };
    let host = host.trim();
    if host.is_empty() || host.contains('@') || host.contains(char::is_whitespace) {
        return false;
    }
    let (name, port) = if let Some(rest) = host.strip_prefix('[') {
        // Dạng IPv6 trong ngoặc vuông: [::1] hoặc [::1]:cổng.
        let Some((addr, tail)) = rest.split_once(']') else {
            return false;
        };
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (addr, port)
    } else if let Some((name, p)) = host.rsplit_once(':') {
        if name.contains(':') {
            return false; // IPv6 không ngoặc vuông không phải Host hợp lệ.
        }
        (name, Some(p))
    } else {
        (host, None)
    };
    if let Some(port) = port {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port
                .parse::<u32>()
                .map(|p| p == 0 || p > 65535)
                .unwrap_or(true)
        {
            return false;
        }
    }
    name == "127.0.0.1" || name == "::1" || name.eq_ignore_ascii_case("localhost")
}

struct ConsoleHead {
    method: String,
    path: String,
    host: Option<String>,
    headers: std::collections::HashMap<String, String>,
}

impl ConsoleHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

/// Đọc phần đầu request console với deadline TỔNG (không phải timeout cho
/// từng lần đọc): trước mỗi lần đọc, timeout của socket được đặt lại bằng
/// thời gian còn lại tới deadline, nên client nhỏ giọt (slowloris) vẫn bị
/// cắt đúng hạn. Trần: tổng 8 KiB, tối đa 32 dòng header (quá -> 431),
/// quá deadline -> 408, hỏng định dạng -> 400. Trả Ok(None) nếu client đóng
/// kết nối trước khi gửi byte nào. Byte đã đọc vượt phần đầu (thân request
/// đến cùng gói) được trả kèm để đọc tiếp phần thân.
fn read_console_head<R: Read>(
    reader: &mut R,
    deadline: std::time::Instant,
    set_timeout: &mut dyn FnMut(std::time::Duration),
) -> Result<Option<(ConsoleHead, Vec<u8>)>, u16> {
    let mut buf: Vec<u8> = Vec::new();
    let head_len = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
            break pos + 2;
        }
        if buf.len() > 8192 {
            return Err(431);
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(408);
        }
        set_timeout(remaining);
        let mut chunk = [0u8; 1024];
        let want = chunk.len().min(8193 - buf.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => return if buf.is_empty() { Ok(None) } else { Err(400) },
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return Err(408)
            }
            Err(_) => return Err(400),
        }
    };
    if head_len > 8192 {
        return Err(431);
    }
    let rest = buf[head_len..].to_vec();
    let text = std::str::from_utf8(&buf[..head_len]).map_err(|_| 400u16)?;
    let mut lines = text.lines();
    let request_line = lines.next().ok_or(400u16)?;
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
        return Err(400);
    };
    let (method, path) = (method.to_string(), path.to_string());
    let mut headers: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut header_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > 32 {
            return Err(431);
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(400);
        };
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(400);
        }
        // Header nhạy cảm trùng lặp = mơ hồ, từ chối thay vì đoán.
        let sensitive = matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "content-type"
                | "cookie"
                | "x-csrf-token"
                | "origin"
                | "transfer-encoding"
                | "x-forwarded-proto"
        );
        if headers.contains_key(&name) {
            if sensitive {
                return Err(400);
            }
            continue;
        }
        headers.insert(name, value.trim().to_string());
    }
    let host = headers.get("host").cloned();
    Ok(Some((
        ConsoleHead {
            method,
            path,
            host,
            headers,
        },
        rest,
    )))
}

/// Đọc thân request đúng Content-Length byte, cùng deadline tổng với phần
/// đầu. Thân đã đến một phần trong `rest` được dùng trước.
fn read_console_body<R: Read>(
    reader: &mut R,
    mut body: Vec<u8>,
    len: usize,
    deadline: std::time::Instant,
    set_timeout: &mut dyn FnMut(std::time::Duration),
) -> Result<Vec<u8>, u16> {
    body.truncate(len);
    while body.len() < len {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(408);
        }
        set_timeout(remaining);
        let mut chunk = [0u8; 4096];
        let want = chunk.len().min(len - body.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => return Err(400),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return Err(408)
            }
            Err(_) => return Err(400),
        }
    }
    Ok(body)
}

/// Mọi phản hồi console — kể cả lỗi — đều đi qua đây để luôn đủ header bảo
/// mật như đường chính.
fn write_console_response<W: Write>(
    stream: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &[String],
) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'self'; img-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'\r\n\
         Referrer-Policy: no-referrer\r\n",
        body.len()
    );
    for header in extra_headers {
        head.push_str(header);
        head.push_str("\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

type ConsoleReply = (u16, &'static str, Vec<u8>, Vec<String>);

fn json_reply(status: u16, json: String) -> ConsoleReply {
    (status, "application/json", json.into_bytes(), Vec::new())
}

fn error_reply(status: u16, code: &str, message: &str) -> ConsoleReply {
    json_reply(
        status,
        format!(
            "{{\"error\":\"{}\",\"message\":\"{}\"}}",
            json_escape(code),
            json_escape(message)
        ),
    )
}

/// Cookie phiên: HttpOnly (JS không đọc được), SameSite=Strict (không gửi
/// theo request chéo trang), Path=/, hạn theo TTL phiên. Secure chỉ thêm
/// khi console chạy sau TLS (biến môi trường hoặc reverse proxy báo
/// X-Forwarded-Proto: https) — trên HTTP localhost, Secure sẽ làm trình
/// duyệt không gửi cookie nữa.
fn session_cookie_header(tok: &str, ttl_secs: u64, secure: bool) -> String {
    format!(
        "Set-Cookie: {}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        auth::SESSION_COOKIE,
        tok,
        ttl_secs,
        if secure { "; Secure" } else { "" }
    )
}

fn clear_cookie_header(secure: bool) -> String {
    format!(
        "Set-Cookie: {}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
        auth::SESSION_COOKIE,
        if secure { "; Secure" } else { "" }
    )
}

/// Origin (nếu trình duyệt gửi) phải cùng Host của request: chặn form/JS
/// từ trang khác gọi API ghi của console.
fn origin_matches_host(origin: Option<&str>, host: Option<&str>) -> bool {
    let Some(origin) = origin else { return true };
    let Some(host) = host else { return false };
    let Some((_, rest)) = origin.split_once("://") else {
        return false;
    };
    let origin_host = rest.split('/').next().unwrap_or("");
    !origin_host.is_empty() && origin_host.eq_ignore_ascii_case(host.trim())
}

struct ConsoleCtx {
    store: String,
    auth: Mutex<auth::AuthState>,
    /// Trần việc băm/kiểm mật khẩu Argon2id đồng thời (xem auth.rs):
    /// đầy trần thì 429 ngay, không xếp hàng giữ thread/bộ nhớ.
    password_work: auth::PasswordWorkLimit,
    /// Console đang phục vụ qua TLS tích hợp: cookie luôn mang Secure.
    tls: bool,
    /// Ép cookie Secure (khi đặt console sau reverse proxy TLS).
    secure_cookie_env: bool,
    /// Chỉ tin X-Forwarded-Proto khi vận hành viên bật rõ ràng
    /// (SDWAN_CONSOLE_TRUST_PROXY=1) vì console thật sự nằm sau reverse
    /// proxy; mặc định header này do client tự gửi nên không tin.
    trust_proxy: bool,
}

impl ConsoleCtx {
    /// Đặt chỗ một việc mật khẩu Argon2id cho request này; guard giữ
    /// tới hết thao tác băm/kiểm rồi tự nhả khi drop.
    fn password_work(&self) -> Result<auth::PasswordWorkGuard<'_>, ConsoleReply> {
        self.password_work.try_acquire().ok_or_else(|| {
            error_reply(
                429,
                "busy",
                "Hệ thống đang xử lý nhiều yêu cầu đăng nhập. Vui lòng chờ một lúc rồi thử lại.",
            )
        })
    }

    fn secure_cookie(&self, head: &ConsoleHead) -> bool {
        self.tls
            || self.secure_cookie_env
            || (self.trust_proxy
                && head
                    .header("x-forwarded-proto")
                    .map(|v| v.eq_ignore_ascii_case("https"))
                    .unwrap_or(false))
    }

    fn session_token(&self, head: &ConsoleHead) -> Option<String> {
        auth::cookie_value(head.header("cookie"), auth::SESSION_COOKIE)
    }

    /// Tài khoản của phiên hiện tại (quyền đọc tươi từ đĩa mỗi request, đổi
    /// quyền có hiệu lực ngay). None = chưa đăng nhập/phiên hết hạn/tài
    /// khoản đã bị xoá.
    fn current_account(&self, head: &ConsoleHead) -> Result<Option<auth::Account>, ConsoleReply> {
        let Some(tok) = self.session_token(head) else {
            return Ok(None);
        };
        let username = {
            let Some(mut state) = lock_mutex(&self.auth) else {
                return Err(error_reply(
                    500,
                    "storage",
                    "Hệ thống đang bận. Vui lòng thử lại.",
                ));
            };
            state.session_username(&tok)
        };
        let Some(username) = username else {
            return Ok(None);
        };
        let accounts = auth::load_accounts(&self.store).map_err(|_| {
            error_reply(
                500,
                "accounts-unreadable",
                "Không đọc được dữ liệu tài khoản.",
            )
        })?;
        Ok(accounts
            .into_iter()
            .find(|a| a.username.eq_ignore_ascii_case(&username)))
    }

    /// Cổng cho API cần đăng nhập; `admin_only` thêm kiểm tra quyền quản
    /// trị, `csrf` thêm kiểm tra CSRF token cho thao tác ghi.
    fn require(
        &self,
        head: &ConsoleHead,
        admin_only: bool,
        csrf: bool,
    ) -> Result<auth::Account, ConsoleReply> {
        let account = self
            .current_account(head)?
            .ok_or_else(|| error_reply(401, "unauthorized", "Vui lòng đăng nhập để tiếp tục."))?;
        if admin_only && account.role != auth::Role::Admin {
            return Err(error_reply(
                403,
                "forbidden",
                "Tài khoản của bạn chỉ được xem, không thực hiện được thao tác này.",
            ));
        }
        if csrf {
            let tok = self.session_token(head).unwrap_or_default();
            let sent = head.header("x-csrf-token").unwrap_or("");
            let ok = {
                let Some(state) = lock_mutex(&self.auth) else {
                    return Err(error_reply(
                        500,
                        "storage",
                        "Hệ thống đang bận. Vui lòng thử lại.",
                    ));
                };
                state.check_csrf(&tok, sent)
            };
            if !ok {
                return Err(error_reply(
                    403,
                    "csrf",
                    "Phiên làm việc đã thay đổi. Vui lòng tải lại trang rồi thử lại.",
                ));
            }
        }
        Ok(account)
    }

    fn start_session_reply(&self, head: &ConsoleHead, account: &auth::Account) -> ConsoleReply {
        let (tok, csrf, ttl) = {
            let Some(mut state) = lock_mutex(&self.auth) else {
                return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
            };
            let pair = state.create_session(&account.username);
            (pair.0, pair.1, state.session_ttl_secs)
        };
        let (status, content_type, body, _) = json_reply(
            200,
            format!(
                "{{\"version\":\"{}\",\"username\":\"{}\",\"role\":\"{}\",\"csrf\":\"{}\"}}",
                env!("CARGO_PKG_VERSION"),
                json_escape(&account.username),
                account.role.as_str(),
                csrf
            ),
        );
        (
            status,
            content_type,
            body,
            vec![session_cookie_header(&tok, ttl, self.secure_cookie(head))],
        )
    }
}

fn parse_json_body(body: &[u8]) -> Result<std::collections::HashMap<String, String>, ConsoleReply> {
    let text = std::str::from_utf8(body)
        .map_err(|_| error_reply(400, "bad-request", "Dữ liệu gửi lên chưa đúng định dạng."))?;
    auth::parse_flat_json_object(text)
        .ok_or_else(|| error_reply(400, "bad-request", "Dữ liệu gửi lên chưa đúng định dạng."))
}

fn field<'a>(
    fields: &'a std::collections::HashMap<String, String>,
    name: &str,
) -> Result<&'a str, ConsoleReply> {
    fields
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| error_reply(400, "bad-request", "Thiếu thông tin cần thiết."))
}

fn validate_new_account(username: &str, pw: &str) -> Result<(), ConsoleReply> {
    if !auth::valid_username(username) {
        return Err(error_reply(
            400,
            "invalid-username",
            "Tên đăng nhập cần 3-32 ký tự chữ, số hoặc dấu . _ - và không có khoảng trắng.",
        ));
    }
    if !auth::valid_password(pw) {
        return Err(error_reply(
            400,
            "invalid-password",
            "Mật khẩu cần từ 10 đến 128 ký tự.",
        ));
    }
    Ok(())
}

/// Định tuyến console. Mọi quyết định quyền đều ở phía máy chủ tại đây;
/// giao diện chỉ ẩn/hiện theo quyền cho dễ dùng.
fn console_dispatch(
    ctx: &ConsoleCtx,
    head: &ConsoleHead,
    body: &[u8],
    source_ip: &str,
) -> ConsoleReply {
    let path = head.path.split('?').next().unwrap_or("/").to_string();
    let method = head.method.as_str();
    match (method, path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => (
            200,
            "text/html; charset=utf-8",
            CONSOLE_HTML.as_bytes().to_vec(),
            Vec::new(),
        ),
        ("GET", "/logo.svg") => (
            200,
            "image/svg+xml",
            LOGO_SVG.as_bytes().to_vec(),
            Vec::new(),
        ),
        ("GET", "/logo-dark.svg") => (
            200,
            "image/svg+xml",
            LOGO_DARK_SVG.as_bytes().to_vec(),
            Vec::new(),
        ),
        ("GET", "/favicon.svg") => (
            200,
            "image/svg+xml",
            FAVICON_SVG.as_bytes().to_vec(),
            Vec::new(),
        ),
        ("GET", "/api/me") => {
            let account = match ctx.current_account(head) {
                Ok(account) => account,
                Err(reply) => return reply,
            };
            match account {
                Some(account) => {
                    // Tải lại trang: cấp CSRF token mới (máy chủ chỉ giữ băm
                    // nên không trả lại được token cũ).
                    let tok = ctx.session_token(head).unwrap_or_default();
                    let csrf = {
                        let Some(mut state) = lock_mutex(&ctx.auth) else {
                            return error_reply(
                                500,
                                "storage",
                                "Hệ thống đang bận. Vui lòng thử lại.",
                            );
                        };
                        state.rotate_csrf(&tok)
                    };
                    match csrf {
                        Some(csrf) => json_reply(
                            200,
                            format!(
                                "{{\"version\":\"{}\",\"username\":\"{}\",\"role\":\"{}\",\"csrf\":\"{}\"}}",
                                env!("CARGO_PKG_VERSION"),
                                json_escape(&account.username),
                                account.role.as_str(),
                                csrf
                            ),
                        ),
                        None => error_reply(401, "unauthorized", "Vui lòng đăng nhập để tiếp tục."),
                    }
                }
                None => {
                    // Chưa có tài khoản nào: giao diện hiện màn thiết lập
                    // đầu tiên (cần mã in ở console máy chủ).
                    match auth::load_accounts(&ctx.store) {
                        Ok(accounts) if accounts.is_empty() => json_reply(
                            200,
                            format!(
                                "{{\"version\":\"{}\",\"setup_required\":true}}",
                                env!("CARGO_PKG_VERSION")
                            ),
                        ),
                        Ok(_) => json_reply(
                            401,
                            format!(
                                "{{\"version\":\"{}\",\"error\":\"unauthorized\",\"message\":\"Vui lòng đăng nhập để tiếp tục.\"}}",
                                env!("CARGO_PKG_VERSION")
                            ),
                        ),
                        Err(_) => error_reply(
                            500,
                            "accounts-unreadable",
                            "Không đọc được dữ liệu tài khoản.",
                        ),
                    }
                }
            }
        }
        ("GET", "/api/status") => {
            if let Err(reply) = ctx.require(head, false, false) {
                return reply;
            }
            let store_text = match std::fs::read_to_string(&ctx.store) {
                Ok(text) => Some(text),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => {
                    return error_reply(
                        500,
                        "registry-unreadable",
                        "Không đọc được sổ đăng ký chi nhánh.",
                    )
                }
            };
            let seen_text = std::fs::read_to_string(seen_path(&ctx.store)).ok();
            let history_text = std::fs::read_to_string(history_path(&ctx.store)).ok();
            match console_status_json(
                store_text.as_deref(),
                seen_text.as_deref(),
                history_text.as_deref(),
                now_unix(),
            ) {
                Ok(json) => json_reply(200, json),
                Err(_) => error_reply(
                    500,
                    "registry-unreadable",
                    "Không đọc được sổ đăng ký chi nhánh.",
                ),
            }
        }
        ("GET", "/api/users") => {
            if let Err(reply) = ctx.require(head, true, false) {
                return reply;
            }
            match auth::load_accounts(&ctx.store) {
                Ok(accounts) => {
                    let items: Vec<String> = accounts
                        .iter()
                        .map(|a| {
                            format!(
                                "{{\"username\":\"{}\",\"role\":\"{}\",\"created_unix\":{}}}",
                                json_escape(&a.username),
                                a.role.as_str(),
                                a.created_unix
                            )
                        })
                        .collect();
                    json_reply(200, format!("{{\"users\":[{}]}}", items.join(",")))
                }
                Err(_) => error_reply(
                    500,
                    "accounts-unreadable",
                    "Không đọc được dữ liệu tài khoản.",
                ),
            }
        }
        ("POST", "/api/setup") => {
            let fields = match parse_json_body(body) {
                Ok(fields) => fields,
                Err(reply) => return reply,
            };
            let (code, username, pw) = match (
                field(&fields, "code"),
                field(&fields, "username"),
                field(&fields, "password"),
            ) {
                (Ok(c), Ok(u), Ok(p)) => (c.to_string(), u.to_string(), p.to_string()),
                _ => return error_reply(400, "bad-request", "Thiếu thông tin cần thiết."),
            };
            if let Err(reply) = validate_new_account(&username, &pw) {
                return reply;
            }
            let _password_work = match ctx.password_work() {
                Ok(guard) => guard,
                Err(reply) => return reply,
            };
            let phc = match auth::hash_password(&pw) {
                Ok(phc) => phc,
                Err(_) => {
                    return error_reply(500, "hash-failed", "Không tạo được tài khoản lúc này.")
                }
            };
            let _lock = match auth::accounts_lock(&ctx.store) {
                Ok(lock) => lock,
                Err(_) => return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản."),
            };
            let accounts = match auth::load_accounts(&ctx.store) {
                Ok(accounts) => accounts,
                Err(_) => {
                    return error_reply(
                        500,
                        "accounts-unreadable",
                        "Không đọc được dữ liệu tài khoản.",
                    )
                }
            };
            if !accounts.is_empty() {
                return error_reply(
                    409,
                    "already-setup",
                    "Hệ thống đã có tài khoản quản trị. Vui lòng đăng nhập.",
                );
            }
            let code_ok = {
                let Some(state) = lock_mutex(&ctx.auth) else {
                    return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
                };
                state.check_setup_code(&code)
            };
            if !code_ok {
                auth::append_audit(&ctx.store, "setup_admin", &username, "-", "rejected");
                return error_reply(
                    403,
                    "invalid-setup-code",
                    "Mã thiết lập chưa đúng hoặc đã hết hạn. Mã được in ở console máy chủ khi khởi động.",
                );
            }
            let account = auth::Account {
                username: username.clone(),
                role: auth::Role::Admin,
                phc,
                created_unix: auth::now_unix(),
            };
            if auth::save_accounts(&ctx.store, std::slice::from_ref(&account)).is_err() {
                return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản.");
            }
            {
                let Some(mut state) = lock_mutex(&ctx.auth) else {
                    return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
                };
                state.clear_setup_code();
            }
            auth::append_audit(&ctx.store, "setup_admin", &username, &username, "ok");
            ctx.start_session_reply(head, &account)
        }
        ("POST", "/api/login") => {
            let fields = match parse_json_body(body) {
                Ok(fields) => fields,
                Err(reply) => return reply,
            };
            let (username, pw) = match (field(&fields, "username"), field(&fields, "password")) {
                (Ok(u), Ok(p)) => (u.to_string(), p.to_string()),
                _ => return error_reply(400, "bad-request", "Thiếu thông tin cần thiết."),
            };
            {
                let Some(state) = lock_mutex(&ctx.auth) else {
                    return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
                };
                if state.is_locked(&username, source_ip) {
                    drop(state);
                    auth::append_audit(&ctx.store, "login_locked", &username, "-", "rejected");
                    return error_reply(
                        429,
                        "locked",
                        "Thử đăng nhập quá nhiều lần. Vui lòng chờ một lúc rồi thử lại.",
                    );
                }
            }
            let _password_work = match ctx.password_work() {
                Ok(guard) => guard,
                Err(reply) => return reply,
            };
            let accounts = match auth::load_accounts(&ctx.store) {
                Ok(accounts) => accounts,
                Err(_) => {
                    return error_reply(
                        500,
                        "accounts-unreadable",
                        "Không đọc được dữ liệu tài khoản.",
                    )
                }
            };
            let account = accounts
                .into_iter()
                .find(|a| a.username.eq_ignore_ascii_case(&username));
            // Tài khoản không tồn tại vẫn kiểm tra với băm giả: thời gian
            // phản hồi và câu lỗi giống hệt sai mật khẩu.
            let phc = match &account {
                Some(a) => a.phc.clone(),
                None => match lock_mutex(&ctx.auth) {
                    Some(state) => state.dummy_phc.clone(),
                    None => {
                        return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.")
                    }
                },
            };
            let password_ok = auth::verify_password(&pw, &phc);
            match account {
                Some(account) if password_ok => {
                    {
                        let Some(mut state) = lock_mutex(&ctx.auth) else {
                            return error_reply(
                                500,
                                "storage",
                                "Hệ thống đang bận. Vui lòng thử lại.",
                            );
                        };
                        state.clear_failures(&username, source_ip);
                    }
                    auth::append_audit(&ctx.store, "login_ok", &account.username, "-", "ok");
                    ctx.start_session_reply(head, &account)
                }
                _ => {
                    let locked_now = {
                        let Some(mut state) = lock_mutex(&ctx.auth) else {
                            return error_reply(
                                500,
                                "storage",
                                "Hệ thống đang bận. Vui lòng thử lại.",
                            );
                        };
                        state.record_failure(&username, source_ip)
                    };
                    auth::append_audit(
                        &ctx.store,
                        "login_fail",
                        &username,
                        "-",
                        if locked_now { "locked" } else { "rejected" },
                    );
                    error_reply(
                        401,
                        "invalid-credentials",
                        "Tên đăng nhập hoặc mật khẩu chưa đúng.",
                    )
                }
            }
        }
        ("POST", "/api/logout") => {
            let account = match ctx.require(head, false, true) {
                Ok(account) => account,
                Err(reply) => return reply,
            };
            if let Some(tok) = ctx.session_token(head) {
                let Some(mut state) = lock_mutex(&ctx.auth) else {
                    return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
                };
                state.destroy_session(&tok);
            }
            auth::append_audit(&ctx.store, "logout", &account.username, "-", "ok");
            let (status, content_type, body, _) = json_reply(200, "{\"ok\":true}".to_string());
            (
                status,
                content_type,
                body,
                vec![clear_cookie_header(ctx.secure_cookie(head))],
            )
        }
        ("POST", "/api/password") => {
            let account = match ctx.require(head, false, true) {
                Ok(account) => account,
                Err(reply) => return reply,
            };
            let fields = match parse_json_body(body) {
                Ok(fields) => fields,
                Err(reply) => return reply,
            };
            let (current_pw, new_pw) = match (
                field(&fields, "current_password"),
                field(&fields, "new_password"),
            ) {
                (Ok(c), Ok(n)) => (c.to_string(), n.to_string()),
                _ => return error_reply(400, "bad-request", "Thiếu thông tin cần thiết."),
            };
            if !auth::valid_password(&new_pw) {
                return error_reply(
                    400,
                    "invalid-password",
                    "Mật khẩu mới cần từ 10 đến 128 ký tự.",
                );
            }
            {
                let Some(state) = lock_mutex(&ctx.auth) else {
                    return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
                };
                if state.is_locked(&account.username, source_ip) {
                    return error_reply(
                        429,
                        "locked",
                        "Thử quá nhiều lần. Vui lòng chờ một lúc rồi thử lại.",
                    );
                }
            }
            let _password_work = match ctx.password_work() {
                Ok(guard) => guard,
                Err(reply) => return reply,
            };
            if !auth::verify_password(&current_pw, &account.phc) {
                {
                    let Some(mut state) = lock_mutex(&ctx.auth) else {
                        return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
                    };
                    state.record_failure(&account.username, source_ip);
                }
                auth::append_audit(
                    &ctx.store,
                    "password_change",
                    &account.username,
                    &account.username,
                    "rejected",
                );
                return error_reply(401, "invalid-credentials", "Mật khẩu hiện tại chưa đúng.");
            }
            let phc = match auth::hash_password(&new_pw) {
                Ok(phc) => phc,
                Err(_) => {
                    return error_reply(500, "hash-failed", "Không đổi được mật khẩu lúc này.")
                }
            };
            let _lock = match auth::accounts_lock(&ctx.store) {
                Ok(lock) => lock,
                Err(_) => return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản."),
            };
            let mut accounts = match auth::load_accounts(&ctx.store) {
                Ok(accounts) => accounts,
                Err(_) => {
                    return error_reply(
                        500,
                        "accounts-unreadable",
                        "Không đọc được dữ liệu tài khoản.",
                    )
                }
            };
            let Some(target) = accounts
                .iter_mut()
                .find(|a| a.username.eq_ignore_ascii_case(&account.username))
            else {
                return error_reply(401, "unauthorized", "Vui lòng đăng nhập để tiếp tục.");
            };
            if target.phc != account.phc {
                // Mật khẩu vừa bị đổi ở nơi khác giữa lúc kiểm tra.
                return error_reply(
                    409,
                    "changed",
                    "Mật khẩu vừa thay đổi ở nơi khác. Vui lòng đăng nhập lại.",
                );
            }
            target.phc = phc;
            if auth::save_accounts(&ctx.store, &accounts).is_err() {
                return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản.");
            }
            {
                let Some(mut state) = lock_mutex(&ctx.auth) else {
                    return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
                };
                state.destroy_user_sessions(&account.username);
                state.clear_failures(&account.username, source_ip);
            }
            auth::append_audit(
                &ctx.store,
                "password_change",
                &account.username,
                &account.username,
                "ok",
            );
            let (status, content_type, body, _) = json_reply(
                200,
                "{\"ok\":true,\"message\":\"Đã đổi mật khẩu. Vui lòng đăng nhập lại.\"}"
                    .to_string(),
            );
            (
                status,
                content_type,
                body,
                vec![clear_cookie_header(ctx.secure_cookie(head))],
            )
        }
        ("POST", "/api/users") => {
            let actor = match ctx.require(head, true, true) {
                Ok(account) => account,
                Err(reply) => return reply,
            };
            let fields = match parse_json_body(body) {
                Ok(fields) => fields,
                Err(reply) => return reply,
            };
            let (username, pw, role_text) = match (
                field(&fields, "username"),
                field(&fields, "password"),
                field(&fields, "role"),
            ) {
                (Ok(u), Ok(p), Ok(r)) => (u.to_string(), p.to_string(), r.to_string()),
                _ => return error_reply(400, "bad-request", "Thiếu thông tin cần thiết."),
            };
            if let Err(reply) = validate_new_account(&username, &pw) {
                return reply;
            }
            let Some(role) = auth::Role::parse(&role_text) else {
                return error_reply(400, "invalid-role", "Quyền tài khoản chưa hợp lệ.");
            };
            let _password_work = match ctx.password_work() {
                Ok(guard) => guard,
                Err(reply) => return reply,
            };
            let phc = match auth::hash_password(&pw) {
                Ok(phc) => phc,
                Err(_) => {
                    return error_reply(500, "hash-failed", "Không tạo được tài khoản lúc này.")
                }
            };
            let _lock = match auth::accounts_lock(&ctx.store) {
                Ok(lock) => lock,
                Err(_) => return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản."),
            };
            let mut accounts = match auth::load_accounts(&ctx.store) {
                Ok(accounts) => accounts,
                Err(_) => {
                    return error_reply(
                        500,
                        "accounts-unreadable",
                        "Không đọc được dữ liệu tài khoản.",
                    )
                }
            };
            if accounts
                .iter()
                .any(|a| a.username.eq_ignore_ascii_case(&username))
            {
                return error_reply(409, "username-taken", "Tên đăng nhập này đã có người dùng.");
            }
            accounts.push(auth::Account {
                username: username.clone(),
                role,
                phc,
                created_unix: auth::now_unix(),
            });
            if auth::save_accounts(&ctx.store, &accounts).is_err() {
                return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản.");
            }
            auth::append_audit(&ctx.store, "user_create", &actor.username, &username, "ok");
            json_reply(200, "{\"ok\":true}".to_string())
        }
        ("POST", "/api/users/role") => {
            let actor = match ctx.require(head, true, true) {
                Ok(account) => account,
                Err(reply) => return reply,
            };
            let fields = match parse_json_body(body) {
                Ok(fields) => fields,
                Err(reply) => return reply,
            };
            let (username, role_text) = match (field(&fields, "username"), field(&fields, "role")) {
                (Ok(u), Ok(r)) => (u.to_string(), r.to_string()),
                _ => return error_reply(400, "bad-request", "Thiếu thông tin cần thiết."),
            };
            let Some(role) = auth::Role::parse(&role_text) else {
                return error_reply(400, "invalid-role", "Quyền tài khoản chưa hợp lệ.");
            };
            if username.eq_ignore_ascii_case(&actor.username) {
                return error_reply(400, "self-role", "Không tự đổi quyền của chính mình được.");
            }
            let _lock = match auth::accounts_lock(&ctx.store) {
                Ok(lock) => lock,
                Err(_) => return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản."),
            };
            let mut accounts = match auth::load_accounts(&ctx.store) {
                Ok(accounts) => accounts,
                Err(_) => {
                    return error_reply(
                        500,
                        "accounts-unreadable",
                        "Không đọc được dữ liệu tài khoản.",
                    )
                }
            };
            let admins = accounts
                .iter()
                .filter(|a| a.role == auth::Role::Admin)
                .count();
            let Some(target) = accounts
                .iter_mut()
                .find(|a| a.username.eq_ignore_ascii_case(&username))
            else {
                return error_reply(404, "no-such-user", "Không tìm thấy tài khoản này.");
            };
            if target.role == auth::Role::Admin && role == auth::Role::Viewer && admins <= 1 {
                return error_reply(
                    400,
                    "last-admin",
                    "Phải còn ít nhất một tài khoản quản trị.",
                );
            }
            target.role = role;
            let target_name = target.username.clone();
            if auth::save_accounts(&ctx.store, &accounts).is_err() {
                return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản.");
            }
            auth::append_audit(
                &ctx.store,
                "role_change",
                &actor.username,
                &target_name,
                role.as_str(),
            );
            json_reply(200, "{\"ok\":true}".to_string())
        }
        ("POST", "/api/users/password") => {
            let actor = match ctx.require(head, true, true) {
                Ok(account) => account,
                Err(reply) => return reply,
            };
            let fields = match parse_json_body(body) {
                Ok(fields) => fields,
                Err(reply) => return reply,
            };
            let (username, new_pw) =
                match (field(&fields, "username"), field(&fields, "new_password")) {
                    (Ok(u), Ok(p)) => (u.to_string(), p.to_string()),
                    _ => return error_reply(400, "bad-request", "Thiếu thông tin cần thiết."),
                };
            if !auth::valid_password(&new_pw) {
                return error_reply(
                    400,
                    "invalid-password",
                    "Mật khẩu mới cần từ 10 đến 128 ký tự.",
                );
            }
            let _password_work = match ctx.password_work() {
                Ok(guard) => guard,
                Err(reply) => return reply,
            };
            let phc = match auth::hash_password(&new_pw) {
                Ok(phc) => phc,
                Err(_) => {
                    return error_reply(500, "hash-failed", "Không đặt lại được mật khẩu lúc này.")
                }
            };
            let _lock = match auth::accounts_lock(&ctx.store) {
                Ok(lock) => lock,
                Err(_) => return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản."),
            };
            let mut accounts = match auth::load_accounts(&ctx.store) {
                Ok(accounts) => accounts,
                Err(_) => {
                    return error_reply(
                        500,
                        "accounts-unreadable",
                        "Không đọc được dữ liệu tài khoản.",
                    )
                }
            };
            let Some(target) = accounts
                .iter_mut()
                .find(|a| a.username.eq_ignore_ascii_case(&username))
            else {
                return error_reply(404, "no-such-user", "Không tìm thấy tài khoản này.");
            };
            target.phc = phc;
            let target_name = target.username.clone();
            if auth::save_accounts(&ctx.store, &accounts).is_err() {
                return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản.");
            }
            {
                let Some(mut state) = lock_mutex(&ctx.auth) else {
                    return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
                };
                state.destroy_user_sessions(&target_name);
            }
            auth::append_audit(
                &ctx.store,
                "password_reset",
                &actor.username,
                &target_name,
                "ok",
            );
            json_reply(200, "{\"ok\":true}".to_string())
        }
        ("POST", "/api/users/delete") => {
            let actor = match ctx.require(head, true, true) {
                Ok(account) => account,
                Err(reply) => return reply,
            };
            let fields = match parse_json_body(body) {
                Ok(fields) => fields,
                Err(reply) => return reply,
            };
            let username = match field(&fields, "username") {
                Ok(u) => u.to_string(),
                Err(reply) => return reply,
            };
            if username.eq_ignore_ascii_case(&actor.username) {
                return error_reply(
                    400,
                    "self-delete",
                    "Không tự xoá tài khoản của chính mình được.",
                );
            }
            let _lock = match auth::accounts_lock(&ctx.store) {
                Ok(lock) => lock,
                Err(_) => return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản."),
            };
            let mut accounts = match auth::load_accounts(&ctx.store) {
                Ok(accounts) => accounts,
                Err(_) => {
                    return error_reply(
                        500,
                        "accounts-unreadable",
                        "Không đọc được dữ liệu tài khoản.",
                    )
                }
            };
            let Some(pos) = accounts
                .iter()
                .position(|a| a.username.eq_ignore_ascii_case(&username))
            else {
                return error_reply(404, "no-such-user", "Không tìm thấy tài khoản này.");
            };
            if accounts[pos].role == auth::Role::Admin
                && accounts
                    .iter()
                    .filter(|a| a.role == auth::Role::Admin)
                    .count()
                    <= 1
            {
                return error_reply(
                    400,
                    "last-admin",
                    "Phải còn ít nhất một tài khoản quản trị.",
                );
            }
            let removed = accounts.remove(pos);
            if auth::save_accounts(&ctx.store, &accounts).is_err() {
                return error_reply(500, "storage", "Không lưu được dữ liệu tài khoản.");
            }
            {
                let Some(mut state) = lock_mutex(&ctx.auth) else {
                    return error_reply(500, "storage", "Hệ thống đang bận. Vui lòng thử lại.");
                };
                state.destroy_user_sessions(&removed.username);
            }
            auth::append_audit(
                &ctx.store,
                "user_delete",
                &actor.username,
                &removed.username,
                "ok",
            );
            json_reply(200, "{\"ok\":true}".to_string())
        }
        _ => {
            let known = matches!(
                path.as_str(),
                "/" | "/index.html"
                    | "/logo.svg"
                    | "/logo-dark.svg"
                    | "/favicon.svg"
                    | "/api/me"
                    | "/api/status"
                    | "/api/users"
                    | "/api/setup"
                    | "/api/login"
                    | "/api/logout"
                    | "/api/password"
                    | "/api/users/role"
                    | "/api/users/password"
                    | "/api/users/delete"
            );
            if known {
                error_reply(405, "method-not-allowed", "Thao tác này không được hỗ trợ.")
            } else {
                error_reply(404, "not-found", "Không tìm thấy trang này.")
            }
        }
    }
}

/// Xử lý một kết nối console (HTTP loopback hoặc TLS tích hợp dùng chung
/// toàn bộ kiểm tra auth/CSRF/trần kích thước/deadline).
fn handle_console<S: Read + Write>(
    mut stream: S,
    timeout_handle: TcpStream,
    source_ip: String,
    ctx: Arc<ConsoleCtx>,
    bind_loopback: bool,
) {
    let _ = timeout_handle.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    // Deadline tổng 5 giây cho toàn bộ việc đọc phần đầu + thân request
    // (kể cả bắt tay TLS đã diễn ra trước đó với timeout socket riêng).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut set_timeout = |remaining: std::time::Duration| {
        let _ = timeout_handle.set_read_timeout(Some(remaining));
    };
    let (head, rest) = match read_console_head(&mut stream, deadline, &mut set_timeout) {
        Ok(Some(pair)) => pair,
        Ok(None) => return,
        Err(status) => {
            let body: &[u8] = match status {
                408 => b"request timeout\n",
                431 => b"request header too large\n",
                _ => b"bad request\n",
            };
            write_console_response(&mut stream, status, "text/plain; charset=utf-8", body, &[]);
            return;
        }
    };
    // Nghe loopback thì Host phải thuộc loopback (chống DNS rebinding);
    // Host lạ hoặc thiếu -> 403.
    if bind_loopback && !host_is_loopback(head.host.as_deref()) {
        write_console_response(
            &mut stream,
            403,
            "text/plain; charset=utf-8",
            b"host khong thuoc loopback\n",
            &[],
        );
        return;
    }
    if head.header("transfer-encoding").is_some() {
        let (status, content_type, body, extra) =
            error_reply(400, "bad-request", "Dữ liệu gửi lên chưa đúng định dạng.");
        write_console_response(&mut stream, status, content_type, &body, &extra);
        return;
    }
    let content_len = match head.header("content-length") {
        Some(text) => match text.parse::<usize>() {
            Ok(len) => len,
            Err(_) => {
                let (status, content_type, body, extra) =
                    error_reply(400, "bad-request", "Dữ liệu gửi lên chưa đúng định dạng.");
                write_console_response(&mut stream, status, content_type, &body, &extra);
                return;
            }
        },
        None => 0,
    };
    if content_len > MAX_BODY_BYTES {
        let (status, content_type, body, extra) =
            error_reply(413, "too-large", "Dữ liệu gửi lên quá lớn.");
        write_console_response(&mut stream, status, content_type, &body, &extra);
        return;
    }
    let body = match read_console_body(&mut stream, rest, content_len, deadline, &mut set_timeout) {
        Ok(body) => body,
        Err(status) => {
            let text: &[u8] = if status == 408 {
                b"request timeout\n"
            } else {
                b"bad request\n"
            };
            write_console_response(&mut stream, status, "text/plain; charset=utf-8", text, &[]);
            return;
        }
    };
    // Thao tác ghi: Origin phải cùng Host (nếu trình duyệt gửi) và thân
    // phải là JSON — form chéo trang không đặt được hai thứ này.
    if head.method == "POST" {
        if !origin_matches_host(head.header("origin"), head.host.as_deref()) {
            let (status, content_type, body, extra) =
                error_reply(403, "origin", "Yêu cầu từ trang khác bị từ chối.");
            write_console_response(&mut stream, status, content_type, &body, &extra);
            return;
        }
        let json = head
            .header("content-type")
            .map(|v| {
                v.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            })
            .unwrap_or(false);
        if !json {
            let (status, content_type, body, extra) =
                error_reply(400, "bad-request", "Dữ liệu gửi lên chưa đúng định dạng.");
            write_console_response(&mut stream, status, content_type, &body, &extra);
            return;
        }
    }
    let (status, content_type, body, extra) = console_dispatch(&ctx, &head, &body, &source_ip);
    write_console_response(&mut stream, status, content_type, &body, &extra);
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

/// Console mặc định TLS tích hợp (chứng chỉ tự sinh riêng, vân tay in ra
/// để người dùng so khớp/ghim khi trình duyệt cảnh báo). HTTP rõ chỉ được
/// nghe loopback khi vận hành viên chọn rõ `--http` (lab cục bộ); nghe
/// ngoài loopback qua HTTP bị từ chối khởi động, không chỉ cảnh báo.
#[allow(deprecated)] // ring provider: chưa dùng hậu lượng tử ở giai đoạn lab
fn run_console(store: &str, addr: &str, use_tls: bool) {
    let socket_addr: std::net::SocketAddr = addr.parse().unwrap_or_else(|_| {
        eprintln!("ERR địa chỉ console không hợp lệ: {addr}");
        std::process::exit(2);
    });
    if !use_tls && !socket_addr.ip().is_loopback() {
        eprintln!(
            "ERR console HTTP chi duoc nghe loopback; dung TLS mac dinh hoac dat sau reverse proxy TLS"
        );
        std::process::exit(2);
    }
    // Khoá đang chạy lấy trước khi nạp tài khoản/chứng chỉ: khôi phục
    // cùng sổ sẽ bị từ chối trong lúc console sống, và console khởi
    // động giữa khôi phục chờ xong mới nạp trạng thái.
    let _running_lock = acquire_running_lock(store, "console");
    let accounts = auth::load_accounts(store)
        .unwrap_or_else(|e| panic!("không nạp được tài khoản console: {e}"));
    // Tuỳ chọn vận hành (lab có thể rút ngắn để kiểm chứng hết hạn/khoá):
    // SDWAN_SESSION_TTL_SECS, SDWAN_LOCK_THRESHOLD, SDWAN_LOCK_SECS,
    // SDWAN_CONSOLE_SECURE_COOKIE=1 / SDWAN_CONSOLE_TRUST_PROXY=1 khi đặt
    // sau reverse proxy TLS thật.
    let (state, setup_code) = auth::AuthState::new(
        !accounts.is_empty(),
        env_u64("SDWAN_SESSION_TTL_SECS", auth::DEFAULT_SESSION_TTL_SECS),
        env_u64("SDWAN_LOCK_THRESHOLD", auth::DEFAULT_LOCK_THRESHOLD as u64) as u32,
        env_u64("SDWAN_LOCK_SECS", auth::DEFAULT_LOCK_SECS),
    );
    let tls_config = if use_tls {
        let (cert_der, key_der) = load_or_create_console_cert(store);
        let fingerprint = sha256_hex(&cert_der);
        println!("console-cert-sha256 {fingerprint}");
        println!(
            "Chung chi console la chung chi tu ky: trinh duyet se canh bao. Chi tiep tuc khi van tay SHA-256 trong chi tiet chung chi khop dung dong console-cert-sha256 o tren; khong khop thi dung lai."
        );
        let config = rustls::ServerConfig::builder_with_provider(sdwan_core::tls_provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der)],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
            )
            .expect("console tls server config");
        Some(Arc::new(config))
    } else {
        None
    };
    let listener = TcpListener::bind(socket_addr).expect("bind console");
    let loopback = socket_addr.ip().is_loopback();
    println!(
        "SDWANLITE console {} (co dang nhap/phan quyen, lab) {}://{addr}/",
        env!("CARGO_PKG_VERSION"),
        if use_tls { "https" } else { "http" }
    );
    if !use_tls {
        println!("HTTP chi nghe loopback cho lab cuc bo; dung TLS mac dinh khi mo ra mang.");
    }
    if let Some(code) = setup_code {
        println!("CHUA CO TAI KHOAN QUAN TRI.");
        println!("Ma thiet lap mot lan (het han sau 60 phut): {code}");
        println!("Mo console, nhap ma nay de tao tai khoan quan tri dau tien. Khong chia se ma.");
    }
    let ctx = Arc::new(ConsoleCtx {
        store: store.to_string(),
        auth: Mutex::new(state),
        password_work: auth::PasswordWorkLimit::new(auth::PASSWORD_WORK_MAX_CONCURRENT),
        tls: use_tls,
        secure_cookie_env: std::env::var("SDWAN_CONSOLE_SECURE_COOKIE")
            .map(|v| v == "1")
            .unwrap_or(false),
        trust_proxy: std::env::var("SDWAN_CONSOLE_TRUST_PROXY")
            .map(|v| v == "1")
            .unwrap_or(false),
    });
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(tcp) => {
                if active.load(std::sync::atomic::Ordering::SeqCst) >= 32 {
                    drop(tcp);
                    continue;
                }
                active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let active_done = Arc::clone(&active);
                let ctx = Arc::clone(&ctx);
                let tls_config = tls_config.clone();
                std::thread::spawn(move || {
                    let source_ip = tcp
                        .peer_addr()
                        .map(|a| a.ip().to_string())
                        .unwrap_or_else(|_| "-".to_string());
                    let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let _ = tcp.set_write_timeout(Some(std::time::Duration::from_secs(5)));
                    match tls_config {
                        Some(config) => {
                            if let Ok(timeout_handle) = tcp.try_clone() {
                                if let Ok(conn) = rustls::ServerConnection::new(config) {
                                    handle_console(
                                        rustls::StreamOwned::new(conn, tcp),
                                        timeout_handle,
                                        source_ip,
                                        ctx,
                                        loopback,
                                    );
                                }
                            }
                        }
                        None => {
                            if let Ok(timeout_handle) = tcp.try_clone() {
                                handle_console(tcp, timeout_handle, source_ip, ctx, loopback);
                            }
                        }
                    }
                    active_done.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                });
            }
            Err(e) => eprintln!("console accept error: {e}"),
        }
    }
}

#[allow(deprecated)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("issue-code") {
        // issue-code <store> <site> <edge> — in mã một lần duy nhất ra stdout.
        let (Some(store), Some(site), Some(edge)) = (args.get(2), args.get(3), args.get(4)) else {
            eprintln!("dùng: issue-code <store> <site> <edge>");
            std::process::exit(2);
        };
        issue_code(store, site, edge);
        return;
    }
    if args.get(1).map(String::as_str) == Some("signing-pubkey") {
        let Some(store) = args.get(2) else {
            eprintln!("dùng: signing-pubkey <store>");
            std::process::exit(2);
        };
        println!(
            "{}",
            signing_public_key_hex(&load_or_create_signing_seed(store).0)
        );
        return;
    }
    match args.get(1).map(String::as_str) {
        Some("set-site-network") => {
            let (Some(store), Some(site), Some(lan)) = (args.get(2), args.get(3), args.get(4))
            else {
                eprintln!("dùng: set-site-network <store> <site> <lan_cidr> [mtu|-] [dns_csv|-]");
                std::process::exit(2);
            };
            let mtu = args.get(5).map(String::as_str).unwrap_or("-");
            let dns = args.get(6).map(String::as_str).unwrap_or("-");
            set_site_network_cli(store, site, lan, mtu, dns);
            return;
        }
        Some("clear-site-network") => {
            let (Some(store), Some(site)) = (args.get(2), args.get(3)) else {
                eprintln!("dùng: clear-site-network <store> <site>");
                std::process::exit(2);
            };
            clear_site_network_cli(store, site);
            return;
        }
        Some("list-site-networks") => {
            let Some(store) = args.get(2) else {
                eprintln!("dùng: list-site-networks <store>");
                std::process::exit(2);
            };
            list_site_networks_cli(store);
            return;
        }
        _ => {}
    }
    // Lệnh vận hành qua truy cập file máy chủ: xoay/thu hồi/rollback khoá
    // ký, khôi phục admin. Không lệnh nào nhận secret qua argv.
    match args.get(1).map(String::as_str) {
        Some(
            cmd @ ("rotate-signing-key"
            | "revoke-signing-key"
            | "rollback-signing-key"
            | "purge-previous-signing-key"),
        ) => {
            let Some(store) = args.get(2) else {
                eprintln!("dùng: {cmd} <store>");
                std::process::exit(2);
            };
            match cmd {
                "rotate-signing-key" => rotate_signing_key(store, false),
                "revoke-signing-key" => rotate_signing_key(store, true),
                "rollback-signing-key" => rollback_signing_key(store),
                _ => purge_previous_signing_key(store),
            }
            return;
        }
        Some("recover-admin") => {
            let (Some(store), Some(username)) = (args.get(2), args.get(3)) else {
                eprintln!("dùng: SDWAN_RECOVERY_PASSWORD=... recover-admin <store> <username>");
                std::process::exit(2);
            };
            recover_admin(store, username);
            return;
        }
        Some("console-fingerprint") => {
            let Some(store) = args.get(2) else {
                eprintln!("dùng: console-fingerprint <store>");
                std::process::exit(2);
            };
            let (cert_der, _key) = load_or_create_console_cert(store);
            println!("console-cert-sha256 {}", sha256_hex(&cert_der));
            return;
        }
        _ => {}
    }
    match args.get(1).map(String::as_str) {
        Some("backup") => {
            let (Some(store), Some(dest)) = (args.get(2), args.get(3)) else {
                eprintln!("dùng: SDWAN_BACKUP_PASSWORD=... backup <store> <file> (hoặc SDWAN_BACKUP_PASSWORD_STDIN=1)");
                std::process::exit(2);
            };
            backup_cli(store, dest);
            return;
        }
        Some("verify-backup") => {
            let Some(path) = args.get(2) else {
                eprintln!("dùng: [SDWAN_BACKUP_PASSWORD=...] verify-backup <file>");
                std::process::exit(2);
            };
            verify_backup_cli(path);
            return;
        }
        Some("restore") => {
            let (Some(store), Some(src)) = (args.get(2), args.get(3)) else {
                eprintln!("dùng: [SDWAN_BACKUP_PASSWORD=...] restore <store> <file> (dừng controller/console trước)");
                std::process::exit(2);
            };
            restore_cli(store, src);
            return;
        }
        _ => {}
    }
    if args.get(1).map(String::as_str) == Some("console") {
        // console <store> [addr] [--tls|--http] — mặc định TLS tích hợp,
        // mặc định nghe localhost; HTTP chỉ loopback.
        let Some(store) = args.get(2) else {
            eprintln!("dùng: console <store> [addr] [--tls|--http]");
            std::process::exit(2);
        };
        let mut addr = "127.0.0.1:51823";
        let mut use_tls = true;
        for arg in &args[3..] {
            match arg.as_str() {
                "--tls" => use_tls = true,
                "--http" => use_tls = false,
                other => addr = other,
            }
        }
        run_console(store, addr, use_tls);
        return;
    }
    let addr = args.get(1).map(String::as_str).unwrap_or("127.0.0.1:51822");
    let store = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("controller-registry.tsv");
    // Khoá đang chạy lấy trước khi nạp chứng chỉ/khoá ký/sổ: khôi phục
    // cùng sổ bị từ chối trong lúc controller sống, controller khởi
    // động giữa khôi phục chờ xong mới nạp trạng thái.
    let _running_lock = acquire_running_lock(store, "controller");
    let (cert_der, key_der) = load_or_create_cert(store);
    println!("cert-sha256 {}", sha256_hex(&cert_der));
    let signing_seed = Arc::new(load_or_create_signing_seed(store));
    println!("config-pubkey {}", signing_public_key_hex(&signing_seed.0));
    let config = rustls::ServerConfig::builder_with_provider(sdwan_core::tls_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCert))
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
        )
        .expect("tls server config");
    let config = Arc::new(config);
    let registry = Arc::new(Mutex::new(Registry::load(store)));
    let listener = TcpListener::bind(addr).expect("bind controller");
    println!(
        "sdwan-controller {} listening on {addr} (TLS, cert pinning)",
        env!("CARGO_PKG_VERSION")
    );
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(tcp) => {
                if active.load(std::sync::atomic::Ordering::SeqCst) >= 64 {
                    drop(tcp);
                    continue;
                }
                let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                let _ = tcp.set_write_timeout(Some(std::time::Duration::from_secs(30)));
                active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let active_done = Arc::clone(&active);
                let reg = Arc::clone(&registry);
                let seed = Arc::clone(&signing_seed);
                let cfg = Arc::clone(&config);
                std::thread::spawn(move || {
                    if let Ok(conn) = rustls::ServerConnection::new(cfg) {
                        handle(rustls::StreamOwned::new(conn, tcp), reg, seed);
                    }
                    active_done.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                });
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_line_rejects_oversized_without_newline() {
        let data = vec![b'a'; 100_000];
        let mut reader = std::io::BufReader::new(&data[..]);
        assert!(read_bounded_line(&mut reader, 8192).is_err());
    }

    #[test]
    fn restore_locks_blocked_while_role_running_then_free_after_drop() {
        // flock tính theo file description nên khoá chia sẻ giữ trong
        // chính tiến trình test cũng chặn khoá độc quyền của restore,
        // đúng như tiến trình controller/console riêng đang chạy.
        let dir =
            std::env::temp_dir().join(format!("sdwan-test-running-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("reg.tsv").to_str().unwrap().to_string();
        for role in ["controller", "console"] {
            let running = acquire_running_lock(&store, role);
            let err = try_acquire_restore_locks(&store)
                .expect_err("restore must be blocked while a role is running");
            assert!(err.contains(&format!("{role} đang chạy")), "{err}");
            assert!(err.contains("dừng controller/console"), "{err}");
            drop(running);
            // Tiến trình thoát/crash nhả flock: restore lấy được cả hai.
            let held = try_acquire_restore_locks(&store)
                .expect("restore locks free after running process exits");
            assert_eq!(held.len(), 2);
            drop(held);
        }
        // Hai vai cùng chạy vẫn chỉ cần một vai chặn là đủ; cả hai
        // thoát thì restore đi tiếp.
        let a = acquire_running_lock(&store, "controller");
        let b = acquire_running_lock(&store, "console");
        assert!(try_acquire_restore_locks(&store).is_err());
        drop(a);
        assert!(try_acquire_restore_locks(&store).is_err());
        drop(b);
        assert!(try_acquire_restore_locks(&store).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_cmdline_matcher_only_flags_running_roles_same_store() {
        let variants = vec!["/lab/reg.tsv".to_string(), "reg.tsv".to_string()];
        let toks = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Controller bản cũ: <bin> <addr> <store>; console: <bin> console <store>.
        assert_eq!(
            cmdline_looks_like_running_role(
                &toks(&["sdwan-controller", "127.0.0.1:51822", "/lab/reg.tsv"]),
                &variants
            ),
            Some("controller")
        );
        assert_eq!(
            cmdline_looks_like_running_role(
                &toks(&["sdwan-controller", "console", "reg.tsv", "127.0.0.1:51823"]),
                &variants
            ),
            Some("console")
        );
        // Lệnh ngắn hạn cùng sổ không chặn oan.
        for args in [
            vec!["sdwan-controller", "backup", "/lab/reg.tsv", "out.bin"],
            vec!["sdwan-controller", "restore", "/lab/reg.tsv", "in.bin"],
            vec![
                "sdwan-controller",
                "issue-code",
                "/lab/reg.tsv",
                "hub",
                "e1",
            ],
            vec!["vim", "/lab/reg.tsv"],
            vec!["grep", "hub", "/lab/reg.tsv"],
        ] {
            assert_eq!(
                cmdline_looks_like_running_role(&toks(&args), &variants),
                None,
                "{args:?}"
            );
        }
        // Sổ khác không chặn; addr hỏng không phải controller.
        assert_eq!(
            cmdline_looks_like_running_role(
                &toks(&["sdwan-controller", "127.0.0.1:51822", "/lab/other.tsv"]),
                &variants
            ),
            None
        );
        assert_eq!(
            cmdline_looks_like_running_role(
                &toks(&["sdwan-controller", "not-an-addr", "/lab/reg.tsv"]),
                &variants
            ),
            None
        );
    }

    #[test]
    fn parser_fuzz_mutations_never_panic() {
        // Fuzz xác định theo hạt giống cho các parser đầu vào chưa có
        // fuzz riêng: gói sao lưu rõ, JSON phẳng của console, seen và
        // history. Bất biến: không panic; parse thành công thì kết quả
        // vẫn trong trần và (seen/history) ghi lại rồi parse lại khớp.
        let mut pack = b"SDWANLITE-BACKUP 1\ncreated 1767225600\nversion 0.9.0\n".to_vec();
        let reg = b"hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t203.0.113.10:51820\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n#codes\n#config-version\n7\n";
        pack.extend_from_slice(
            format!("FILE registry {} {}\n", reg.len(), sha256_hex(reg)).as_bytes(),
        );
        pack.extend_from_slice(reg);
        pack.push(b'\n');
        let end = format!("END {}\n", sha256_hex(&pack));
        pack.extend_from_slice(end.as_bytes());
        assert_eq!(
            parse_backup(&pack).map(|m| m.len()),
            Ok(1),
            "seed pack must parse"
        );

        let seeds: Vec<Vec<u8>> = vec![
            pack,
            br#"{"username":"admin","password":"lab-pass-123","role":"viewer"}"#.to_vec(),
            b"hub\tedge-1\t1767225600\t35\t12\tcontroller\nbranch\tedge-2\t1767225601\t-\t-\t-\n"
                .to_vec(),
            b"1767225600\thub\tedge-1\twan-main\t35\t120\t12\tedge\n1767225700\tbranch\tedge-2\t-\t40\t-\t0\tcontroller\n"
                .to_vec(),
        ];
        let mut state: u64 = 0x0bad_2026_1227;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..6000 {
            let seed = &seeds[(next() as usize) % seeds.len()];
            let mut bytes = seed.clone();
            for _ in 0..(next() % 6) {
                if bytes.is_empty() {
                    break;
                }
                let i = (next() as usize) % bytes.len();
                match next() % 4 {
                    0 => bytes[i] = (next() % 256) as u8,
                    1 => {
                        bytes.remove(i);
                    }
                    2 => bytes.insert(i, b'\n'),
                    _ => bytes.truncate(i),
                }
            }
            if let Ok(members) = parse_backup(&bytes) {
                assert!(members.len() <= backup_members("").len());
                let total: usize = members.iter().map(|(_, b)| b.len()).sum();
                assert!(total as u64 <= BACKUP_MAX_TOTAL_BYTES);
            }
            let _ = parse_json_body(&bytes);
            let text = String::from_utf8_lossy(&bytes);
            if let Ok(seen) = parse_seen(&text) {
                assert!(seen.len() <= SEEN_MAX_ENTRIES);
            }
            if let Ok(history) = parse_history(&text) {
                assert!(history.len() <= HISTORY_MAX_ENTRIES);
            }
        }
    }

    #[test]
    #[should_panic(expected = "sổ đăng ký hỏng")]
    fn load_rejects_malformed_line_loudly() {
        let path = std::env::temp_dir().join("sdwan-test-malformed.tsv");
        std::fs::write(&path, "hub\tedge-1\n").unwrap();
        let _ = Registry::load(path.to_str().unwrap());
    }

    #[test]
    #[should_panic(expected = "trùng địa chỉ overlay")]
    fn load_rejects_duplicate_overlay_ip() {
        let path = std::env::temp_dir().join("sdwan-test-dup.tsv");
        std::fs::write(
            &path,
            "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t-\t-\nbranch\tedge-2\tAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\t10.77.0.1\t-\t-\n",
        )
        .unwrap();
        let _ = Registry::load(path.to_str().unwrap());
    }

    #[test]
    fn console_status_empty_registry_is_honest() {
        let json = console_status_json(None, None, None, 1_000).unwrap();
        assert!(json.contains("\"edges\":[]"), "{json}");
        assert!(json.contains("\"config_version\":0"), "{json}");
    }

    #[test]
    fn console_status_never_leaks_keys_or_codes() {
        let fingerprint = "ab".repeat(32);
        let code_hash = "cd".repeat(32);
        let store = format!(
            "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t203.0.113.10:51820\t{fingerprint}\n#codes\nhub\tedge-2\t{code_hash}\t9999999999\n#config-version\n7\n"
        );
        let store = store.as_str();
        let json = console_status_json(Some(store), None, None, 1_000).unwrap();
        assert!(json.contains("\"site\":\"hub\""), "{json}");
        assert!(json.contains("\"overlay_ip\":\"10.77.0.1\""), "{json}");
        assert!(json.contains("\"config_version\":7"), "{json}");
        assert!(!json.contains("AAAAAAAA"), "khoá công khai bị lộ: {json}");
        assert!(!json.contains(&code_hash), "băm mã bị lộ: {json}");
        assert!(!json.contains(&fingerprint), "vân tay bị lộ: {json}");
        assert!(!json.contains("203.0.113.10"), "endpoint bị lộ: {json}");
    }

    #[test]
    fn seen_state_thresholds_and_status_json_alerts() {
        let now = 10_000u64;
        assert_eq!(seen_state(None, now), ("unknown", None));
        let ok = SeenEntry {
            unix: now - 10,
            rtt_ms: Some(40),
            loss_x10: Some(2),
            source: Some("edge"),
        };
        assert_eq!(seen_state(Some(&ok), now), ("ok", Some(10)));
        let slow = SeenEntry {
            unix: now - 10,
            rtt_ms: Some(150),
            loss_x10: Some(0),
            source: Some("edge"),
        };
        assert_eq!(seen_state(Some(&slow), now).0, "degraded");
        let lossy = SeenEntry {
            unix: now - 10,
            rtt_ms: Some(40),
            loss_x10: Some(20),
            source: Some("edge"),
        };
        assert_eq!(seen_state(Some(&lossy), now).0, "degraded");
        let stale = SeenEntry {
            unix: now - 301,
            rtt_ms: Some(40),
            loss_x10: Some(0),
            source: Some("edge"),
        };
        assert_eq!(seen_state(Some(&stale), now), ("lost", Some(301)));
        // Đồng hồ lệch (seen ở tương lai) không thành mất kết nối.
        let future = SeenEntry {
            unix: now + 60,
            rtt_ms: None,
            loss_x10: None,
            source: None,
        };
        assert_eq!(seen_state(Some(&future), now), ("ok", Some(0)));
        // Parse seen: dạng chuẩn nhận, dạng lạ/trùng/vượt trần từ chối.
        assert!(parse_seen("hub\tedge-1\t9990\t40\t2\n").is_ok());
        // Nguồn đo: file cũ 5 trường = edge, 6 trường controller nhận,
        // nguồn lạ bị từ chối.
        let seen = parse_seen("hub\tedge-1\t9990\t40\t2\n").unwrap();
        assert_eq!(seen.values().next().unwrap().source, Some("edge"));
        let seen = parse_seen("hub\tedge-1\t9990\t40\t2\tcontroller\n").unwrap();
        assert_eq!(seen.values().next().unwrap().source, Some("controller"));
        assert!(parse_seen("hub\tedge-1\t9990\t40\t2\tla\n").is_err());
        assert!(parse_seen("hub\tedge-1\t9990\t-\t-\n").is_ok());
        assert!(parse_seen("hub\tedge-1\t9990\t040\t2\n").is_err());
        assert!(parse_seen("hub\tedge-1\t9990\t10001\t2\n").is_err());
        assert!(parse_seen("hub\tedge-1\t9990\t40\t1001\n").is_err());
        assert!(parse_seen("hub\tedge-1\t9990\t40\t2\nhub\tedge-1\t9991\t40\t2\n").is_err());
        // JSON trạng thái mang cảnh báo, file seen hỏng -> unknown, không bịa.
        let store = "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t-\t-\n#codes\n#config-version\n3\n";
        let json = console_status_json(Some(store), Some("hub\tedge-1\t9990\t200\t5\n"), None, now)
            .unwrap();
        assert!(json.contains("\"state\":\"degraded\""), "{json}");
        assert!(json.contains("\"rtt_ms\":200"), "{json}");
        let json = console_status_json(Some(store), Some("hong\n"), None, now).unwrap();
        assert!(json.contains("\"state\":\"unknown\""), "{json}");
        assert!(json.contains("\"last_seen_age_s\":null"), "{json}");
    }

    #[test]
    fn console_html_plain_language_accessibility_and_no_secrets() {
        let html = CONSOLE_HTML;
        assert!(
            html.contains("DỮ LIỆU MẪU"),
            "thiếu nhãn dữ liệu mẫu tiếng đời thường"
        );
        assert!(html.contains("Đăng nhập"), "thiếu màn đăng nhập");
        assert!(
            html.contains("Chưa có chi nhánh thật"),
            "thiếu trạng thái trống thật"
        );
        // Phase 3 dễ dùng: trợ năng là kiểm xác định, không chỉ lời hứa.
        for token in [
            "Bỏ qua tới nội dung chính",
            "<main",
            "aria-live",
            "aria-pressed",
            "aria-describedby",
            "tabindex",
            "Cần chú ý",
            "Mất kết nối",
            "Đường đang chậm",
            "aria-live=\"assertive\"",
            "Chất lượng đường 7 ngày qua",
            "Nguồn đo",
            "Controller tự đo",
            "Edge tự báo",
            "Chưa có số đo nào trong 7 ngày qua",
            "lần đo",
        ] {
            assert!(html.contains(token), "console thiếu trợ năng: {token}");
        }
        assert!(
            !html.contains("$argon2"),
            "HTML không được chứa băm mật khẩu"
        );
    }

    #[test]
    fn console_cookie_flags_and_origin_check() {
        let plain = session_cookie_header("abc", 3600, false);
        assert!(plain.contains("HttpOnly"), "{plain}");
        assert!(plain.contains("SameSite=Strict"), "{plain}");
        assert!(plain.contains("Max-Age=3600"), "{plain}");
        assert!(
            !plain.contains("Secure"),
            "HTTP localhost không gắn Secure: {plain}"
        );
        let tls = session_cookie_header("abc", 3600, true);
        assert!(tls.contains("; Secure"), "{tls}");
        assert!(origin_matches_host(None, Some("127.0.0.1:51823")));
        assert!(origin_matches_host(
            Some("http://127.0.0.1:51823"),
            Some("127.0.0.1:51823")
        ));
        assert!(!origin_matches_host(
            Some("https://evil.example"),
            Some("127.0.0.1:51823")
        ));
        assert!(!origin_matches_host(Some("null"), Some("127.0.0.1:51823")));
    }

    #[test]
    fn console_dispatch_blocks_unauthenticated_api() {
        let dir = std::env::temp_dir().join(format!("sdwan-dispatch-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("reg.tsv").to_string_lossy().to_string();
        let (state, setup) = auth::AuthState::new(false, 3600, 5, 300);
        assert!(setup.is_some());
        let ctx = ConsoleCtx {
            store,
            auth: Mutex::new(state),
            password_work: auth::PasswordWorkLimit::new(auth::PASSWORD_WORK_MAX_CONCURRENT),
            tls: false,
            secure_cookie_env: false,
            trust_proxy: false,
        };
        let head = |method: &str, path: &str| ConsoleHead {
            method: method.to_string(),
            path: path.to_string(),
            host: Some("127.0.0.1".to_string()),
            headers: std::collections::HashMap::new(),
        };
        // Chưa đăng nhập: API dữ liệu bị chặn, /api/me báo cần thiết lập.
        assert_eq!(
            console_dispatch(&ctx, &head("GET", "/api/status"), b"", "127.0.0.1").0,
            401
        );
        assert_eq!(
            console_dispatch(&ctx, &head("GET", "/api/users"), b"", "127.0.0.1").0,
            401
        );
        let (status, _, body, _) =
            console_dispatch(&ctx, &head("GET", "/api/me"), b"", "127.0.0.1");
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).contains("setup_required"));
        // Sai phương thức/đường lạ.
        assert_eq!(
            console_dispatch(&ctx, &head("POST", "/api/status"), b"{}", "127.0.0.1").0,
            405
        );
        assert_eq!(
            console_dispatch(&ctx, &head("GET", "/khong-co"), b"", "127.0.0.1").0,
            404
        );
        // Đăng nhập sai khi chưa có tài khoản: lỗi chung chung, không lộ tồn tại.
        let (status, _, body, _) = console_dispatch(
            &ctx,
            &head("POST", "/api/login"),
            br#"{"username":"admin","password":"sai-mat-khau-dai"}"#,
            "127.0.0.1",
        );
        assert_eq!(status, 401);
        assert!(String::from_utf8_lossy(&body).contains("invalid-credentials"));
    }

    #[test]
    fn console_host_must_be_loopback() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:51823",
            "localhost",
            "LOCALHOST:51823",
            "[::1]",
            "[::1]:51823",
        ] {
            assert!(host_is_loopback(Some(ok)), "{ok} phải được nhận");
        }
        for bad in [
            "example.com",
            "example.com:51823",
            "127.0.0.1.evil.example",
            "192.168.1.10:51823",
            "0.0.0.0",
            "[::2]:51823",
            "::1",
            "localhost:0",
            "localhost:99999",
            "localhost:abc",
            "user@localhost",
            "",
        ] {
            assert!(!host_is_loopback(Some(bad)), "{bad} phải bị từ chối");
        }
        assert!(!host_is_loopback(None), "thiếu Host phải bị từ chối");
    }

    #[test]
    fn console_head_rejects_more_than_32_headers() {
        let mut req = String::from("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n");
        for i in 0..32 {
            req.push_str(&format!("X-Test-{i}: 1\r\n"));
        }
        req.push_str("\r\n");
        // Host + 32 header phụ = 33 dòng header -> 431, không xử lý tiếp.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut set_timeout = |_| {};
        let err = read_console_head(&mut req.as_bytes(), deadline, &mut set_timeout)
            .err()
            .expect("33 header phải bị từ chối");
        assert_eq!(err, 431);
        // Đúng 32 dòng header thì qua.
        let mut req = String::from("GET / HTTP/1.1\r\nHost: localhost:51823\r\n");
        for i in 0..31 {
            req.push_str(&format!("X-Test-{i}: 1\r\n"));
        }
        req.push_str("\r\n");
        let (head, _) = read_console_head(&mut req.as_bytes(), deadline, &mut set_timeout)
            .unwrap()
            .expect("32 header phải qua");
        assert_eq!(head.host.as_deref(), Some("localhost:51823"));
    }

    #[test]
    fn console_head_total_deadline_cuts_slowloris() {
        // Deadline đã hết trước khi đọc: từ chối 408 ngay, không đọc tiếp,
        // dù dữ liệu đang chờ sẵn (deadline là tổng, không theo từng lần đọc).
        let req = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let deadline = std::time::Instant::now() - std::time::Duration::from_secs(1);
        let mut timeouts = Vec::new();
        let mut set_timeout = |remaining: std::time::Duration| timeouts.push(remaining);
        let err = read_console_head(&mut &req[..], deadline, &mut set_timeout)
            .err()
            .expect("quá deadline tổng phải bị từ chối");
        assert_eq!(err, 408);
        // Còn hạn: timeout đặt cho socket không vượt quá thời gian còn lại.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
        let (head, _) = read_console_head(&mut &req[..], deadline, &mut set_timeout)
            .unwrap()
            .expect("trong hạn phải qua");
        assert_eq!(head.method, "GET");
        assert!(
            timeouts
                .iter()
                .all(|t| *t <= std::time::Duration::from_millis(200)),
            "timeout socket vượt deadline tổng: {timeouts:?}"
        );
    }

    #[test]
    fn registry_parse_validates_semantics_fail_closed() {
        let fp = "ab".repeat(32);
        let hash = "cd".repeat(32);
        let good = format!(
            "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t203.0.113.10:51820\t{fp}\n#codes\nbranch\tedge-2\t{hash}\t9999999999\n#config-version\n7\n"
        );
        let reg = Registry::parse(&good, "x.tsv").unwrap();
        assert_eq!(reg.edges.len(), 1);
        assert_eq!(reg.config_version, 7);
        for (why, bad) in [
            ("ten xau", good.replace("hub\tedge-1", "Hub Xau\tedge-1")),
            (
                "khoa xau",
                good.replace("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "bad-key"),
            ),
            ("ip khong chuan", good.replace("10.77.0.1", "10.77.00.1")),
            ("ip ngoai dai", good.replace("10.77.0.1", "192.168.1.1")),
            ("endpoint xau", good.replace("203.0.113.10:51820", "host:0")),
            ("van tay xau", good.replace(&fp, "abc123")),
            ("bam ma xau", good.replace(&hash, "deadbeef")),
            (
                "han ma khong chuan",
                good.replace("9999999999", "09999999999"),
            ),
            ("phien ban khong chuan", good.replace("\n7\n", "\n07\n")),
            ("thua sau phien ban", format!("{good}hub\tedge-9\n")),
            ("muc trung", good.replace("#codes", "#codes\n#codes")),
            ("sai thu tu muc", good.replace("#codes", "#config-version")),
        ] {
            assert!(
                Registry::parse(&bad, "x.tsv").is_err(),
                "phải từ chối: {why}"
            );
        }
        // Trùng khoá/vân tay giữa hai edge bị từ chối khi nạp.
        let dup = format!(
            "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t-\t{fp}\nbranch\tedge-2\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.2\t-\t-\n#codes\n#config-version\n1\n"
        );
        assert!(Registry::parse(&dup, "x.tsv").is_err(), "trùng khoá");
        // File rỗng khởi tạo hợp lệ; sổ cụt thiếu mục thì fail-closed.
        assert!(Registry::parse("", "x.tsv").is_ok(), "file rỗng khởi tạo");
        assert!(Registry::parse("\n\n", "x.tsv").is_ok(), "chỉ dòng trống");
        for (why, truncated) in [
            (
                "chi co edge",
                good.split("#codes").next().unwrap().to_string(),
            ),
            (
                "thieu config-version",
                good.split("#config-version").next().unwrap().to_string(),
            ),
            (
                "thieu so phien ban",
                "#codes\n#config-version\n".to_string(),
            ),
            ("chi co codes", "#codes\n".to_string()),
        ] {
            assert!(
                Registry::parse(&truncated, "x.tsv").is_err(),
                "sổ cụt phải từ chối: {why}"
            );
        }
    }

    #[test]
    fn enroll_rejects_identity_owned_by_another_edge() {
        let mut reg = Registry::empty("x.tsv");
        let fp1 = "ab".repeat(32);
        let fp2 = "cd".repeat(32);
        let (ip, _, is_new) = reg
            .enroll(
                "hub",
                "edge-1",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                None,
                Some(fp1.clone()),
            )
            .unwrap();
        assert_eq!(ip, "10.77.0.1");
        assert!(is_new);
        // Edge khác dùng lại khoá hoặc vân tay của edge-1: từ chối.
        assert!(reg
            .enroll(
                "branch",
                "edge-2",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                None,
                Some(fp2.clone()),
            )
            .is_err());
        assert!(reg
            .enroll(
                "branch",
                "edge-2",
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                None,
                Some(fp1),
            )
            .is_err());
        // Đăng ký lại chính edge-1 đổi khoá: báo identity_changed.
        let (_, changed, is_new) = reg
            .enroll(
                "hub",
                "edge-1",
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                None,
                Some(fp2),
            )
            .unwrap();
        assert!(changed && !is_new);
    }

    #[test]
    fn poisoned_mutex_fails_closed() {
        let mutex = Arc::new(Mutex::new(1u32));
        let clone = Arc::clone(&mutex);
        let _ = std::thread::spawn(move || {
            let _guard = clone.lock().unwrap();
            panic!("cố ý poison mutex cho test");
        })
        .join();
        assert!(lock_mutex(&mutex).is_none(), "poison phải fail-closed");
    }

    /// Property/fuzz mức lab cho parser phần đầu HTTP console: đột biến xác
    /// định, bất biến không panic và header nhạy cảm trùng luôn bị từ chối.
    #[test]
    fn console_head_fuzz_mutations_never_panic() {
        let seed = b"POST /api/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".to_vec();
        let mut state: u64 = 0xBEEF_2026_1226;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..3000 {
            let mut bytes = seed.clone();
            for _ in 0..(next() % 6) {
                if bytes.is_empty() {
                    break;
                }
                let i = (next() as usize) % bytes.len();
                match next() % 3 {
                    0 => bytes[i] = (next() % 256) as u8,
                    1 => {
                        bytes.remove(i);
                    }
                    _ => bytes.insert(i, b'\n'),
                }
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut set_timeout = |_| {};
            let _ = read_console_head(&mut &bytes[..], deadline, &mut set_timeout);
            let _ = Registry::parse(&String::from_utf8_lossy(&bytes), "x.tsv");
        }
        // Header nhạy cảm trùng lặp luôn 400.
        let dup = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.example\r\n\r\n";
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut set_timeout = |_| {};
        assert_eq!(
            read_console_head(&mut &dup[..], deadline, &mut set_timeout).err(),
            Some(400)
        );
    }

    #[test]
    fn site_networks_registry_parse_save_and_overlap_rules() {
        // Sổ cũ không có mục mạng site vẫn nạp được (tương thích ngược).
        let old = "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t-\t-\n#codes\n#config-version\n3\n";
        let reg = Registry::parse(old, "x.tsv").unwrap();
        assert!(reg.site_networks.is_empty());
        // Sổ có mạng site: nạp, dòng SITE phát hành đúng, lưu khứ hồi.
        let with_sites = "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t-\t-\n#site-networks\nhub\t192.168.50.0/24\t1420\t192.168.50.10\nbranch\t192.168.60.0/24\t-\t-\n#codes\n#config-version\n3\n";
        let reg = Registry::parse(with_sites, "x.tsv").unwrap();
        assert_eq!(reg.site_networks.len(), 2);
        assert_eq!(
            reg.site_networks["hub"].site_line("hub"),
            "SITE hub 192.168.50.0/24 1420 192.168.50.10"
        );
        assert_eq!(
            reg.site_networks["branch"].site_line("branch"),
            "SITE branch 192.168.60.0/24 - -"
        );
        assert_eq!(reg.site_networks["branch"].network().mtu, DEFAULT_WG_MTU);
        // LAN chồng nhau/trùng site/CIDR hỏng/mục sai thứ tự: fail-closed.
        for (why, bad) in [
            (
                "chong LAN",
                with_sites.replace("192.168.60.0/24", "192.168.50.128/25"),
            ),
            (
                "trung site",
                with_sites.replace("branch\t192.168.60.0/24", "hub\t192.168.60.0/24"),
            ),
            (
                "cidr hong",
                with_sites.replace("192.168.50.0/24", "192.168.50.1/24"),
            ),
            (
                "chong overlay",
                with_sites.replace("192.168.50.0/24", "10.77.5.0/24"),
            ),
            ("mtu hong", with_sites.replace("\t1420\t", "\t100\t")),
            ("sai thu tu", with_sites.replace("#site-networks", "#codes")),
        ] {
            assert!(
                Registry::parse(&bad, "x.tsv").is_err(),
                "phải từ chối: {why}"
            );
        }
        // Khai qua API: chồng LAN site khác bị từ chối, cập nhật chính
        // site mình được, xoá rồi khai lại được.
        let mut reg = Registry::parse(with_sites, "x.tsv").unwrap();
        let overlap = SiteNet {
            lan: Cidr::parse("192.168.60.128/25").unwrap(),
            mtu: None,
            dns: Vec::new(),
        };
        assert_eq!(
            reg.set_site_network("hub", overlap),
            Err("ERR site-network-overlap".to_string())
        );
        let updated = SiteNet {
            lan: Cidr::parse("192.168.51.0/24").unwrap(),
            mtu: Some(1400),
            dns: Vec::new(),
        };
        assert!(reg.set_site_network("hub", updated).is_ok());
        assert!(reg.clear_site_network("hub"));
        assert!(!reg.clear_site_network("hub"));
    }

    #[test]
    fn bounded_line_accepts_normal_line() {
        let mut reader = std::io::BufReader::new(&b"PING\n"[..]);
        assert_eq!(
            read_bounded_line(&mut reader, 8192).unwrap().as_deref(),
            Some("PING\n")
        );
    }

    #[test]
    fn history_parse_prune_and_sla_with_denominator() {
        let now = 10_000_000u64;
        let text = format!(
            "{}\thub\tedge-1\twan-main\t40\t25\t2\n{}\thub\tedge-1\twan-main\t200\t-\t5\n{}\thub\tedge-1\twan-backup\t30\t10\t0\n{}\tbranch-a\tedge-2\t-\t20\t-\t30\n",
            now - 3600,
            now - 1800,
            now - 900,
            now - 60
        );
        let entries = parse_history(&text).unwrap();
        assert_eq!(entries.len(), 4);
        // File cũ 7 trường: nguồn mặc định edge tự báo, ghi lại thành 8 trường.
        assert!(entries.iter().all(|e| e.source == "edge"));
        assert_eq!(render_history(&entries), text.replace("\n", "\tedge\n"));
        // Nguồn đo tách nhóm SLA: mẫu controller không trộn mẫu edge.
        let mixed = format!("{}\thub\tedge-1\tcontrol\t5\t10\t0\tcontroller\n", now - 30) + &text;
        let mixed_json = sla_json(Some(&mixed), now);
        assert!(
            mixed_json.contains("\"source\":\"controller-measured\""),
            "{mixed_json}"
        );
        assert!(
            mixed_json.contains("\"source\":\"edge-reported\""),
            "{mixed_json}"
        );
        assert!(parse_history("1\thub\tedge-1\twan\t40\t-\t0\tla\n").is_err());
        let json = sla_json(Some(&text), now);
        // wan-main: 1/2 đạt = 50.0%, mẫu số hiện rõ; jitter chỉ tính mẫu có số.
        assert!(
            json.contains("\"samples\":2,\"ok_samples\":1,\"sla_percent\":50.0"),
            "{json}"
        );
        assert!(json.contains("\"avg_rtt_ms\":120.0"), "{json}");
        assert!(json.contains("\"avg_jitter_ms\":2.5"), "{json}");
        assert!(json.contains("\"window_days\":7"), "{json}");
        assert!(json.contains("\"history_unreadable\":false"), "{json}");
        // Trống trung thực + hỏng không bịa số.
        assert!(sla_json(None, now).contains("\"paths\":[]"));
        let bad = sla_json(Some("hong\n"), now);
        assert!(bad.contains("\"history_unreadable\":true"), "{bad}");
        assert!(bad.contains("\"paths\":[]"), "{bad}");
        // Dạng lạ/vượt trần bị từ chối.
        for bad_text in [
            "1\thub\tedge-1\twan\t040\t-\t0\n",
            "1\thub\tedge-1\twan\t10001\t-\t0\n",
            "1\thub\tedge-1\t../x\t40\t-\t0\n",
            "1\thub\tedge-1\twan\t40\t-\t1001\n",
        ] {
            assert!(parse_history(bad_text).is_err(), "{bad_text}");
        }
        // Retention 30 ngày, tương lai xa bị loại, gộp mẫu dồn dập <10s.
        let mk = |unix: u64, rtt: u32| HistoryEntry {
            unix,
            site: "hub".into(),
            edge: "edge-1".into(),
            path: "wan-main".into(),
            rtt_ms: rtt,
            jitter_x10: None,
            loss_x10: 0,
            source: "edge",
        };
        let pruned = prune_history(
            vec![
                mk(now - HISTORY_RETENTION_S - 1, 10),
                mk(now + 301, 10),
                mk(now - 100, 10),
                mk(now - 95, 99),
                mk(now - 50, 20),
            ],
            now,
        );
        assert_eq!(pruned.len(), 2);
        assert_eq!(pruned[0].rtt_ms, 99, "mẫu mới nhất trong 10s thắng");
    }

    #[test]
    fn history_path_cap_per_edge() {
        let dir = std::env::temp_dir().join(format!("sdwan-history-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("reg.tsv").to_string_lossy().to_string();
        for i in 0..32 {
            record_history(
                &store,
                "hub",
                "edge-1",
                &format!("wan-{i}"),
                40,
                None,
                0,
                "edge",
            )
            .unwrap();
        }
        assert!(
            record_history(&store, "hub", "edge-1", "wan-32", 40, None, 0, "edge").is_err(),
            "đường thứ 33 phải bị từ chối"
        );
        // Đường đã có và edge khác vẫn báo được.
        assert!(record_history(&store, "hub", "edge-1", "wan-0", 41, None, 0, "edge").is_ok());
        assert!(record_history(&store, "hub", "edge-2", "wan-32", 40, None, 0, "edge").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn measure_stats_rtt_jitter_loss_and_all_lost() {
        // 4 mẫu: 10ms, 12ms, mất, 11ms -> rtt trung bình 11ms,
        // jitter chỉ cặp kề (10,12) = 2,0ms = 20 phần mười, mất 25%.
        let samples = [Some(10_000), Some(12_000), None, Some(11_000)];
        assert_eq!(measure_stats(&samples), Some((11, Some(20), 250)));
        // Một mẫu: không jitter, không mất gói; loopback dưới 0,5ms = 0.
        assert_eq!(measure_stats(&[Some(200)]), Some((0, None, 0)));
        // Mất toàn bộ/trống: không bịa số.
        assert_eq!(measure_stats(&[None, None]), None);
        assert_eq!(measure_stats(&[]), None);
        // Trần lịch sử: RTT/jitter khổng lồ bị kẹp trong trần parse.
        let (rtt, jitter, loss) = measure_stats(&[Some(60_000_000), Some(0)]).unwrap();
        assert!(rtt <= 10_000 && jitter.unwrap() <= 10_000 && loss == 0);
    }

    #[test]
    fn backup_roundtrip_tamper_and_whitelist() {
        let dir = std::env::temp_dir().join(format!("sdwan-backup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("reg.tsv").to_string_lossy().to_string();
        std::fs::write(
            &store,
            "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t-\t-\n#codes\n#config-version\n3\n",
        )
        .unwrap();
        std::fs::write(
            format!("{store}.history.tsv"),
            "100\thub\tedge-1\twan\t40\t25\t2\n",
        )
        .unwrap();
        std::fs::write(
            format!("{store}.signing.key"),
            format!("{}\n", "ab".repeat(32)),
        )
        .unwrap();
        // DER nhị phân chứa byte không phải UTF-8 và cả dãy giả "\nEND ".
        std::fs::write(format!("{store}.cert.der"), [0x30, 0x82, 0xff, 0xfe, b'\n']).unwrap();
        std::fs::write(
            format!("{store}.key.der"),
            b"\xff\xfe\nEND khong-phai-dong-ket\n\x00\x01",
        )
        .unwrap();
        let bytes = build_backup(&store).unwrap();
        let members = parse_backup(&bytes).unwrap();
        assert_eq!(members.len(), 5);
        assert!(members.iter().any(|(n, _)| n == "signing-key"));
        // Sửa một byte nội dung: checksum toàn gói bắt.
        let mut tampered = bytes.clone();
        let pos = tampered.windows(4).position(|w| w == b"hub\t").unwrap();
        tampered[pos] = b'x';
        assert!(parse_backup(&tampered).is_err());
        // Tên ngoài danh sách trắng (đường dẫn traversal) bị từ chối dù
        // checksum tự nhất quán.
        let mut evil = b"SDWANLITE-BACKUP 1\ncreated 1\nversion 0.0.0\n".to_vec();
        let content = b"registry-x";
        evil.extend_from_slice(
            format!("FILE ../evil {} {}\n", content.len(), sha256_hex(content)).as_bytes(),
        );
        evil.extend_from_slice(content);
        evil.push(b'\n');
        let sum = sha256_hex(&evil);
        evil.extend_from_slice(format!("END {sum}\n").as_bytes());
        assert!(parse_backup(&evil).is_err());
        // Thiếu sổ đăng ký bị từ chối.
        let mut no_reg = b"SDWANLITE-BACKUP 1\ncreated 1\nversion 0.0.0\n".to_vec();
        let sum = sha256_hex(&no_reg);
        no_reg.extend_from_slice(format!("END {sum}\n").as_bytes());
        assert!(parse_backup(&no_reg).is_err());
        // Mã hoá bản 2 (tham số KDF nhẹ cho test, trong trần parse):
        // roundtrip, sai mật khẩu, sửa ciphertext/header, cụt gói đều
        // fail-closed; gói rõ cũ vẫn đọc được với nhãn plain-legacy.
        let pw = "mat-khau-sao-luu-lab-123";
        let sealed = encrypt_backup_with_params(&bytes, pw, 8 * 1024, 1, 1).unwrap();
        assert!(sealed.starts_with(format!("{BACKUP_ENC_MAGIC}\n").as_bytes()));
        assert!(
            !sealed.windows(4).any(|w| w == b"hub\t"),
            "ciphertext còn lộ nội dung rõ"
        );
        let (opened, kind) = decode_backup(&sealed, Some(pw)).unwrap();
        assert_eq!(kind, BackupKind::Encrypted);
        assert_eq!(opened.len(), members.len());
        assert!(decode_backup(&sealed, None).is_err(), "thiếu mật khẩu");
        assert!(decode_backup(&sealed, Some("sai-mat-khau-dai-123")).is_err());
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(
            decode_backup(&tampered, Some(pw)).is_err(),
            "sửa ciphertext"
        );
        let mut tampered = sealed.clone();
        let pos = tampered.windows(5).position(|w| w == b"salt ").unwrap() + 5;
        tampered[pos] = if tampered[pos] == b'a' { b'b' } else { b'a' };
        assert!(decode_backup(&tampered, Some(pw)).is_err(), "sửa salt/AAD");
        let mut tampered = sealed.clone();
        let pos = tampered.windows(2).position(|w| w == b"m=").unwrap() + 2;
        tampered[pos] = b'9';
        assert!(
            decode_backup(&tampered, Some(pw)).is_err(),
            "sửa tham số KDF/AAD"
        );
        assert!(
            decode_backup(&sealed[..sealed.len() - 8], Some(pw)).is_err(),
            "cụt gói"
        );
        assert!(
            decode_backup(&sealed[..40], Some(pw)).is_err(),
            "cụt header"
        );
        // Hai lần mã hoá cùng nội dung: salt/nonce ngẫu nhiên nên khác nhau.
        let sealed2 = encrypt_backup_with_params(&bytes, pw, 8 * 1024, 1, 1).unwrap();
        assert_ne!(sealed, sealed2);
        let (_, kind) = decode_backup(&bytes, None).unwrap();
        assert_eq!(kind, BackupKind::PlainLegacy);
        assert!(!valid_backup_password("ngan"));
        assert!(valid_backup_password(pw));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registry_parse_fuzz_mutations_never_panic_and_roundtrip() {
        // Fuzz xác định cho parser sổ đăng ký (edge/mạng site/mã chờ/
        // phiên bản): không panic; sổ nhận được ghi lại rồi nạp lại
        // phải cho đúng cùng một dạng chuẩn từng byte.
        let seed = concat!(
            "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t203.0.113.10:51820\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
            "branch\tedge-2\tAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\t10.77.0.2\t-\t-\n",
            "#site-networks\n",
            "hub\t192.168.50.0/24\t1420\t192.168.50.10\n",
            "branch\t192.168.60.0/24\t-\t-\n",
            "#codes\n",
            "branch\tedge-3\tbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\t9999999999\n",
            "#config-version\n7\n"
        );
        assert!(Registry::parse(seed, "").is_ok(), "seed sổ phải parse được");
        let dir =
            std::env::temp_dir().join(format!("sdwan-registry-fuzz-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path_a = dir.join("a.tsv").to_string_lossy().to_string();
        let path_b = dir.join("b.tsv").to_string_lossy().to_string();
        let mut state: u64 = 0x9e61_2026_1227;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..6000 {
            let mut bytes = seed.as_bytes().to_vec();
            for _ in 0..(next() % 5) {
                if bytes.is_empty() {
                    break;
                }
                let i = (next() as usize) % bytes.len();
                match next() % 4 {
                    0 => bytes[i] = b'!' + (next() % 90) as u8,
                    1 => {
                        bytes.remove(i);
                    }
                    2 => bytes.insert(i, b'\t'),
                    _ => bytes.insert(i, b'\n'),
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            if let Ok(mut reg) = Registry::parse(&text, &path_a) {
                reg.store_path = path_a.clone();
                reg.save().unwrap();
                let saved_a = std::fs::read(&path_a).unwrap();
                let text_a = String::from_utf8(saved_a.clone()).unwrap();
                let mut again =
                    Registry::parse(&text_a, &path_b).expect("sổ vừa ghi phải nạp lại được");
                again.store_path = path_b.clone();
                again.save().unwrap();
                assert_eq!(
                    std::fs::read(&path_b).unwrap(),
                    saved_a,
                    "dạng chuẩn sổ không ổn định"
                );
            }
        }
    }

    #[test]
    fn console_login_busy_when_password_work_full() {
        // Trần việc Argon2id đầy: đăng nhập bị từ chối 429 busy ngay,
        // không chạy kiểm mật khẩu, không ghi audit login_fail và không
        // tính vào khoá dò mật khẩu (thử lại sau khi nhả chỗ vẫn 401
        // lỗi chung như thường).
        let dir =
            std::env::temp_dir().join(format!("sdwan-dispatch-busy-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("reg.tsv").to_string_lossy().to_string();
        let (state, _) = auth::AuthState::new(true, 3600, 5, 300);
        let ctx = ConsoleCtx {
            store: store.clone(),
            auth: Mutex::new(state),
            password_work: auth::PasswordWorkLimit::new(auth::PASSWORD_WORK_MAX_CONCURRENT),
            tls: false,
            secure_cookie_env: false,
            trust_proxy: false,
        };
        let head = ConsoleHead {
            method: "POST".to_string(),
            path: "/api/login".to_string(),
            host: Some("127.0.0.1".to_string()),
            headers: std::collections::HashMap::new(),
        };
        let body = br#"{"username":"admin","password":"sai-mat-khau-dai"}"#;
        let guards: Vec<_> = (0..auth::PASSWORD_WORK_MAX_CONCURRENT)
            .map(|_| ctx.password_work.try_acquire().expect("đặt chỗ"))
            .collect();
        let (status, _, reply, _) = console_dispatch(&ctx, &head, body, "127.0.0.1");
        assert_eq!(status, 429);
        assert!(String::from_utf8_lossy(&reply).contains("busy"));
        assert!(
            !std::path::Path::new(&auth::audit_path(&store)).exists(),
            "429 busy không được ghi audit login_fail"
        );
        drop(guards);
        let (status, _, reply, _) = console_dispatch(&ctx, &head, body, "127.0.0.1");
        assert_eq!(status, 401);
        assert!(String::from_utf8_lossy(&reply).contains("invalid-credentials"));
    }

    #[test]
    fn backup_package_carries_audit_prev_generation() {
        // Thế hệ audit đã xoay nằm trong gói sao lưu như thành phần
        // audit-prev; gói cũ không có thành phần này vẫn parse được
        // (khôi phục sẽ xoá .1 cũ để về đúng trạng thái đã sao lưu).
        let names: Vec<&str> = backup_members("").iter().map(|(n, _)| *n).collect();
        assert!(names.contains(&"audit"));
        assert!(names.contains(&"audit-prev"));
        let reg = b"hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t-\t-\n#codes\n#config-version\n7\n";
        let build = |members: &[(&str, &[u8])]| {
            let mut pack = b"SDWANLITE-BACKUP 1\ncreated 1767225600\nversion 0.11.0\n".to_vec();
            for (name, bytes) in members {
                pack.extend_from_slice(
                    format!("FILE {name} {} {}\n", bytes.len(), sha256_hex(bytes)).as_bytes(),
                );
                pack.extend_from_slice(bytes);
                pack.push(b'\n');
            }
            let end = format!("END {}\n", sha256_hex(&pack));
            pack.extend_from_slice(end.as_bytes());
            pack
        };
        let with_prev = build(&[
            ("registry", reg),
            ("audit", b"1\tlogin_ok\tadmin\t-\tok\n"),
            ("audit-prev", b"0\tlogin_fail\tadmin\t-\trejected\n"),
        ]);
        let members = parse_backup(&with_prev).expect("gói có audit-prev phải parse được");
        assert!(members.iter().any(|(n, _)| n == "audit-prev"));
        let without_prev = build(&[("registry", reg)]);
        assert!(parse_backup(&without_prev).is_ok(), "gói cũ vẫn đọc được");
        // audit-prev không phải UTF-8 bị từ chối ở validate ngữ nghĩa.
        let bad_prev = build(&[("registry", reg), ("audit-prev", b"\xff\xfe")]);
        assert!(parse_backup(&bad_prev).is_err());
    }
}
