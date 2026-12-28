//! Tự host cho người không chuyên: sinh khoá WireGuard tại máy edge,
//! hướng dẫn `--help`, và áp `wg0.conf` đã qua health-check lên interface
//! WireGuard thật (generic netlink + lệnh `ip`, không qua shell).
//!
//! Ranh giới an toàn: khoá riêng chỉ sinh/giữ tại máy edge (0600, không
//! ghi đè), cấu hình áp lên interface phải parse nghiêm ngặt toàn phần
//! trước khi chạm kernel, mọi giá trị đưa vào lệnh `ip` đều đã kiểm tra
//! dạng chuẩn nên không có đường chèn tham số. `--check` không chạm mạng.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};

use sdwan_core::{valid_interface_name, valid_wireguard_public_key, Cidr};

use crate::{
    b64_decode, b64_encode, derive_public_key, health_render, read_bounded_text, state_lock,
    verified_bundle, write_atomic,
};

pub fn edge_help() -> String {
    format!(
        r#"SDWANLITE edge {version} — agent tại chi nhánh (bản lab tự host)

Tự host, làm theo thứ tự này:
  1. Sinh khoá riêng tại máy chi nhánh (chỉ làm một lần):
       sdwan-edge wg-keygen /var/lib/sdwanlite/edge/wg.key
     Lệnh in khoá công khai; khoá riêng ở lại máy này, không gửi đi đâu.
  2. Đăng ký với controller bằng mã một lần quản trị viên cấp:
       SDWAN_ENROLL_CODE=<mã một lần> sdwan-edge enroll <controller> \
         <cert-sha256> <site> <edge> <khoá công khai> <identity.cert> <identity.key>
  3. Kéo + áp gói cấu hình ký số (sinh wg0.conf trong thư mục state):
       sdwan-edge apply-config <controller> <cert-sha256> <site> <edge> \
         <identity.cert> <identity.key> <config-pubkey> <state_dir> <wg.key>
  4. Kiểm tra rồi áp lên interface WireGuard thật của máy (cần quyền root):
       sdwan-edge apply-interface <state_dir> wg0 --check
       sudo sdwan-edge apply-interface <state_dir> wg0

Lệnh khác:
  wg-pubkey <wg.key>              in khoá công khai từ khoá riêng đã có
  fetch-config ...                in gói cấu hình ký số, không áp
  apply-config-file <file> ...    áp gói cấu hình từ file
  render-config-file <file> ...   kiểm gói rồi in cấu hình, không đổi trạng thái
  rollback <state_dir> ...        quay về gói cấu hình trước
  trust-anchor|trust-status|trust-rotate|trust-revoke ...
                                  quản lý neo tin cậy khoá ký cấu hình
  report ...                      báo số đo đường cho controller
  measure ...                     để controller tự đo kênh điều khiển
  echo [addr]                     máy chủ echo UDP để đầu kia đo đường
  probe <addr> [count]            đo độ trễ/mất gói tới máy echo
  simulate                        mô phỏng chọn đường khi một đường hỏng
  qos-script <iface> <mbit>       in script ưu tiên thoại để xét duyệt
  classify <udp|tcp> <port>       phân loại ứng dụng 3 lớp
  health <age_s|none> <rx> <tx>   đánh giá sức khoẻ tunnel
  wg-config ...                   sinh cấu hình overlay từ danh sách peer
  --help                          hướng dẫn này

Mã đăng ký một lần chỉ truyền qua biến môi trường SDWAN_ENROLL_CODE,
không ghi vào dòng lệnh hay file cấu hình. Chi tiết tự host:
deploy/selfhost/README.md. Đây là bản lab; pilot mạng thật cần phê
duyệt riêng.
"#,
        version = env!("CARGO_PKG_VERSION")
    )
}

/// Sinh khoá riêng WireGuard tại máy edge: 32 byte ngẫu nhiên hệ điều
/// hành, kẹp scalar đúng dạng WireGuard, ghi base64 quyền 0600 ngay từ
/// lúc tạo, không bao giờ ghi đè khoá đã có. In khoá công khai để đăng ký.
pub fn wg_keygen(key_file: &str) {
    match generate_key_file(key_file) {
        Ok(public) => {
            println!("{public}");
            eprintln!(
                "Đã sinh khoá riêng tại {key_file} (quyền 0600). Dòng trên là khoá công khai để đăng ký với controller; khoá riêng giữ tại máy này, không gửi đi đâu, không sao chép qua chat/email."
            );
        }
        Err(message) => {
            eprintln!("ERR {message}");
            std::process::exit(1);
        }
    }
}

fn generate_key_file(key_file: &str) -> Result<String, String> {
    let mut secret = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut secret))
        .map_err(|e| format!("không đọc được nguồn ngẫu nhiên hệ điều hành: {e}"))?;
    // Kẹp scalar như WireGuard: bội của 8, bit cao nhất tắt, bit 254 bật.
    secret[0] &= 248;
    secret[31] = (secret[31] & 127) | 64;
    let mut encoded = b64_encode(&secret);
    let result = (|| -> Result<String, String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(key_file).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "file khoá {key_file} đã có — giữ nguyên, không ghi đè. Xem khoá công khai bằng: sdwan-edge wg-pubkey {key_file}"
                )
            } else {
                format!(
                    "không tạo được file khoá {key_file}: {e}. Kiểm tra thư mục cha đã tồn tại và ghi được."
                )
            }
        })?;
        if let Err(e) = file
            .write_all(encoded.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
        {
            drop(file);
            let _ = std::fs::remove_file(key_file);
            return Err(format!("ghi file khoá thất bại, đã dọn file cụt: {e}"));
        }
        drop(file);
        if let Some(parent) = std::path::Path::new(key_file)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            std::fs::File::open(parent)
                .and_then(|d| d.sync_all())
                .map_err(|e| format!("đồng bộ thư mục khoá thất bại: {e}"))?;
        }
        derive_public_key(key_file)
            .ok_or_else(|| "khoá vừa sinh không suy được khoá công khai".to_string())
    })();
    for b in secret.iter_mut() {
        // SAFETY: ghi volatile vào bộ nhớ của chính biến cục bộ này.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    // SAFETY: xoá bản mã hoá khoá riêng trong bộ nhớ của chính biến này.
    for b in unsafe { encoded.as_bytes_mut() } {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    result
}

// ---- Áp wg0.conf lên interface thật -------------------------------------

#[derive(Debug)]
struct WgPeer {
    public_key: [u8; 32],
    allowed_ips: Vec<(Ipv4Addr, u8)>,
    endpoint: Option<SocketAddr>,
    keepalive: u16,
}

#[derive(Debug)]
struct WgConfig {
    private_key: [u8; 32],
    address: (Ipv4Addr, u8),
    listen_port: u16,
    mtu: Option<u16>,
    dns: Vec<Ipv4Addr>,
    peers: Vec<WgPeer>,
}

impl Drop for WgConfig {
    fn drop(&mut self) {
        for b in self.private_key.iter_mut() {
            // SAFETY: ghi volatile vào bộ nhớ của chính struct này.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn valid_iface(name: &str) -> bool {
    valid_interface_name(name)
}

fn parse_strict_u16(text: &str) -> Option<u16> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

fn parse_key(text: &str) -> Option<[u8; 32]> {
    if !valid_wireguard_public_key(text) {
        return None;
    }
    b64_decode(text)?.try_into().ok()
}

fn parse_address(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (addr, prefix) = text.split_once('/')?;
    let ip: Ipv4Addr = addr.parse().ok()?;
    if ip.to_string() != addr || prefix.is_empty() || prefix.len() > 2 {
        return None;
    }
    if prefix.len() > 1 && prefix.starts_with('0') {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    (prefix <= 32).then_some((ip, prefix))
}

fn parse_allowed(text: &str) -> Option<Vec<(Ipv4Addr, u8)>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        // AllowedIPs phải là mạng đã chuẩn hoá (bit host bằng 0).
        let cidr = Cidr::parse(part)?;
        let (ip, prefix) = parse_address(part)?;
        let _ = cidr;
        if out.contains(&(ip, prefix)) {
            return None;
        }
        out.push((ip, prefix));
    }
    (!out.is_empty() && out.len() <= 64).then_some(out)
}

fn parse_endpoint(text: &str) -> Option<SocketAddr> {
    // Chỉ IPv4 literal: không phân giải DNS (kể cả --check), không
    // rebinding. Endpoint hostname phải đổi sang địa chỉ IP khi khai.
    let (host, port) = text.rsplit_once(':')?;
    let ip: Ipv4Addr = host.parse().ok()?;
    if ip.to_string() != host {
        return None;
    }
    let port = parse_strict_u16(port)?;
    (port > 0).then_some(SocketAddr::from((ip, port)))
}

/// Parse nghiêm ngặt toàn phần wg0.conf do edge sinh: mục/khoá lạ, trùng
/// trường, thiếu trường bắt buộc, khoá/địa chỉ/endpoint sai dạng đều bị
/// từ chối trước khi chạm kernel.
fn parse_wg_conf(text: &str) -> Result<WgConfig, String> {
    #[derive(PartialEq)]
    enum Section {
        None,
        Interface,
        Peer,
    }
    let mut section = Section::None;
    let mut private_key = None;
    let mut address = None;
    let mut listen_port = None;
    let mut mtu = None;
    let mut dns = Vec::new();
    let mut peers: Vec<WgPeer> = Vec::new();
    // Trường của peer đang đọc.
    let mut p_key: Option<[u8; 32]> = None;
    let mut p_allowed: Option<Vec<(Ipv4Addr, u8)>> = None;
    let mut p_endpoint: Option<Option<SocketAddr>> = None;
    let mut p_keepalive: Option<u16> = None;

    let finish_peer = |peers: &mut Vec<WgPeer>,
                       key: &mut Option<[u8; 32]>,
                       allowed: &mut Option<Vec<(Ipv4Addr, u8)>>,
                       endpoint: &mut Option<Option<SocketAddr>>,
                       keepalive: &mut Option<u16>|
     -> Result<(), String> {
        if key.is_none() && allowed.is_none() && endpoint.is_none() && keepalive.is_none() {
            return Ok(());
        }
        let public_key = key.take().ok_or("peer thiếu PublicKey")?;
        let allowed_ips = allowed.take().ok_or("peer thiếu AllowedIPs")?;
        if peers.iter().any(|p: &WgPeer| p.public_key == public_key) {
            return Err("hai peer trùng khoá công khai".into());
        }
        peers.push(WgPeer {
            public_key,
            allowed_ips,
            endpoint: endpoint.take().flatten(),
            keepalive: keepalive.take().unwrap_or(0),
        });
        Ok(())
    };

    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line {
            "[Interface]" => {
                if section != Section::None {
                    return Err(format!("dòng {}: [Interface] lặp/sai vị trí", lineno + 1));
                }
                section = Section::Interface;
                continue;
            }
            "[Peer]" => {
                if section == Section::None {
                    return Err(format!("dòng {}: [Peer] trước [Interface]", lineno + 1));
                }
                finish_peer(
                    &mut peers,
                    &mut p_key,
                    &mut p_allowed,
                    &mut p_endpoint,
                    &mut p_keepalive,
                )?;
                section = Section::Peer;
                continue;
            }
            _ => {}
        }
        let (key, value) = line
            .split_once('=')
            .map(|(k, v)| (k.trim(), v.trim()))
            .ok_or_else(|| format!("dòng {}: không phải dạng Khoá = Giá trị", lineno + 1))?;
        match (&section, key) {
            (Section::Interface, "PrivateKey") => {
                if private_key.is_some() {
                    return Err("PrivateKey trùng".into());
                }
                private_key = Some(parse_key(value).ok_or("PrivateKey không hợp lệ")?);
            }
            (Section::Interface, "Address") => {
                if address.is_some() {
                    return Err("Address trùng".into());
                }
                address = Some(parse_address(value).ok_or("Address không hợp lệ")?);
            }
            (Section::Interface, "ListenPort") => {
                if listen_port.is_some() {
                    return Err("ListenPort trùng".into());
                }
                let port = parse_strict_u16(value).ok_or("ListenPort không hợp lệ")?;
                if port == 0 {
                    return Err("ListenPort phải từ 1..=65535".into());
                }
                listen_port = Some(port);
            }
            (Section::Interface, "MTU") => {
                if mtu.is_some() {
                    return Err("MTU trùng".into());
                }
                let value = parse_strict_u16(value).ok_or("MTU không hợp lệ")?;
                if !(576..=9000).contains(&value) {
                    return Err("MTU phải trong 576..=9000".into());
                }
                mtu = Some(value);
            }
            (Section::Interface, "DNS") => {
                if !dns.is_empty() {
                    return Err("DNS trùng".into());
                }
                for part in value.split(',') {
                    let ip: Ipv4Addr = part
                        .trim()
                        .parse()
                        .map_err(|_| "DNS không phải địa chỉ IPv4")?;
                    dns.push(ip);
                }
                if dns.is_empty() || dns.len() > 8 {
                    return Err("DNS phải có 1..=8 địa chỉ".into());
                }
            }
            (Section::Peer, "PublicKey") => {
                if p_key.is_some() {
                    return Err("PublicKey trùng trong một peer".into());
                }
                p_key = Some(parse_key(value).ok_or("PublicKey peer không hợp lệ")?);
            }
            (Section::Peer, "AllowedIPs") => {
                if p_allowed.is_some() {
                    return Err("AllowedIPs trùng trong một peer".into());
                }
                p_allowed = Some(parse_allowed(value).ok_or("AllowedIPs không hợp lệ/trùng")?);
            }
            (Section::Peer, "Endpoint") => {
                if p_endpoint.is_some() {
                    return Err("Endpoint trùng trong một peer".into());
                }
                p_endpoint = Some(Some(
                    parse_endpoint(value)
                        .ok_or("Endpoint phải là IPv4:cổng dạng chuẩn (không hostname/DNS)")?,
                ));
            }
            (Section::Peer, "PersistentKeepalive") => {
                if p_keepalive.is_some() {
                    return Err("PersistentKeepalive trùng trong một peer".into());
                }
                p_keepalive =
                    Some(parse_strict_u16(value).ok_or("PersistentKeepalive không hợp lệ")?);
            }
            _ => {
                return Err(format!(
                    "dòng {}: khoá lạ {key} trong mục hiện tại",
                    lineno + 1
                ))
            }
        }
    }
    finish_peer(
        &mut peers,
        &mut p_key,
        &mut p_allowed,
        &mut p_endpoint,
        &mut p_keepalive,
    )?;
    if peers.is_empty() || peers.len() > 256 {
        return Err("cấu hình phải có 1..=256 peer".into());
    }
    let own_address = address.ok_or("thiếu Address")?;
    let mut all_allowed: Vec<(Ipv4Addr, u8)> = Vec::new();
    for peer in &peers {
        for &(ip, prefix) in &peer.allowed_ips {
            if prefix == 0 {
                return Err("AllowedIPs 0.0.0.0/0 bị từ chối (chiếm toàn bộ định tuyến)".into());
            }
            let network = Cidr::parse(&format!("{ip}/{prefix}")).ok_or("AllowedIPs sai")?;
            if network.contains(own_address.0) {
                return Err("AllowedIPs chứa địa chỉ của chính interface".into());
            }
            for &(other_ip, other_prefix) in &all_allowed {
                let other =
                    Cidr::parse(&format!("{other_ip}/{other_prefix}")).ok_or("AllowedIPs sai")?;
                if network.overlaps(&other) {
                    return Err("AllowedIPs chồng nhau giữa các peer".into());
                }
            }
            all_allowed.push((ip, prefix));
        }
    }
    Ok(WgConfig {
        private_key: private_key.ok_or("thiếu PrivateKey")?,
        address: own_address,
        listen_port: listen_port.unwrap_or(51820),
        mtu,
        dns,
        peers,
    })
}

fn run_ip(args: &[&str]) -> Result<String, String> {
    // Đường dẫn tuyệt đối: chạy root không tra PATH của người gọi.
    let ip_bin = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]
        .into_iter()
        .find(|path| std::path::Path::new(path).exists())
        .ok_or("không tìm thấy lệnh ip tại /usr/sbin/ip (cần gói iproute2)")?;
    let output = std::process::Command::new(ip_bin)
        .args(args)
        .output()
        .map_err(|e| format!("không chạy được lệnh ip (cần gói iproute2): {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "ip {} thất bại: {}",
            args.join(" "),
            err.trim().lines().next().unwrap_or("không rõ")
        ))
    }
}

pub type VerifyBundle = (String, String, String, String);

pub fn apply_interface(
    state_dir: &str,
    iface: &str,
    check_only: bool,
    verify: Option<&VerifyBundle>,
) {
    if let Err(message) = apply_interface_inner(state_dir, iface, check_only, verify) {
        eprintln!("ERR {message}");
        std::process::exit(1);
    }
}

#[derive(Default)]
struct Ledger {
    owner_pubkey: Option<String>,
    config_hash: Option<String>,
    address: Option<String>,
    routes: Vec<String>,
}

fn read_ledger(path: &std::path::Path, iface: &str) -> Ledger {
    let mut ledger = Ledger::default();
    if let Ok(previous) = read_bounded_text(path, 64 * 1024) {
        for line in previous.lines() {
            let mut fields = line.split('\t');
            if fields.next() != Some(iface) {
                continue;
            }
            match (fields.next(), fields.next()) {
                (Some("@owner"), Some(value)) => ledger.owner_pubkey = Some(value.to_string()),
                (Some("@hash"), Some(value)) => ledger.config_hash = Some(value.to_string()),
                (Some("@address"), Some(value)) => ledger.address = Some(value.to_string()),
                (Some(route), None) if parse_allowed(route).is_some() => {
                    ledger.routes.push(route.to_string())
                }
                _ => {}
            }
        }
    }
    ledger
}

fn sha256_hex(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn config_pubkey(config: &WgConfig) -> String {
    let public =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(config.private_key));
    b64_encode(public.as_bytes())
}

/// Kiểm file cấu hình trước khi root tin: không symlink, quyền 0600,
/// thư mục cha không ghi được bởi người khác. Chạy root đọc file của
/// user khác bắt buộc kèm xác thực gói ký số (--verify-bundle).
fn check_conf_file(
    conf_path: &std::path::Path,
    verify: Option<&VerifyBundle>,
) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(conf_path)
        .map_err(|e| format!("không đọc được {}: {e}", conf_path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "{} là symlink/không phải file thường — từ chối",
            conf_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "{} quyền rộng hơn 0600 — từ chối áp",
                conf_path.display()
            ));
        }
        if let Some(parent) = conf_path.parent() {
            if let Ok(parent_meta) = std::fs::symlink_metadata(parent) {
                if parent_meta.file_type().is_symlink() || parent_meta.mode() & 0o022 != 0 {
                    return Err(
                        "thư mục state là symlink hoặc ghi được bởi người khác — từ chối".into(),
                    );
                }
            }
        }
        // SAFETY: geteuid không có điều kiện tiên quyết.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 && meta.uid() != 0 && verify.is_none() {
            return Err(
                "chạy root đọc cấu hình của user khác phải kèm --verify-bundle <config-pubkey> <site> <edge> <wg.key> để xác thực gói ký số"
                    .into(),
            );
        }
    }
    Ok(())
}

/// Đối chiếu wg0.conf với gói ký số current.bundle: chữ ký + health
/// render phải sinh đúng từng byte cấu hình sắp áp.
fn verify_against_bundle(
    state_dir: &str,
    conf_text: &str,
    verify: &VerifyBundle,
) -> Result<(), String> {
    let (pubkey, site, edge, wgkey) = verify;
    let bundle_path = std::path::Path::new(state_dir).join("current.bundle");
    let bundle = read_bounded_text(&bundle_path, 256 * 1024)
        .map_err(|e| format!("không đọc được gói ký số current.bundle: {e}"))?;
    let lines: Vec<String> = bundle.lines().map(str::to_string).collect();
    let cfg = verified_bundle(&lines, site, edge, pubkey)
        .map_err(|e| format!("gói ký số không xác thực được: {e}"))?;
    let rendered = health_render(&cfg, wgkey)
        .ok_or("health-check gói ký số thất bại — từ chối áp interface")?;
    if rendered != conf_text {
        return Err(
            "wg0.conf không khớp bản dựng từ gói ký số current.bundle — từ chối áp (có thể đã bị sửa ngoài apply-config)"
                .into(),
        );
    }
    Ok(())
}

fn apply_kernel(
    iface: &str,
    config: &WgConfig,
    routes: &[String],
    old_address: Option<&str>,
) -> Result<(), String> {
    netlink_set_device(iface, config)?;
    run_ip(&[
        "addr",
        "replace",
        &format!("{}/{}", config.address.0, config.address.1),
        "dev",
        iface,
    ])?;
    if let Some(old) = old_address {
        let new = format!("{}/{}", config.address.0, config.address.1);
        if old != new && parse_address(old).is_some() {
            let _ = run_ip(&["addr", "del", old, "dev", iface]);
        }
    }
    let mtu = config.mtu.unwrap_or(1420).to_string();
    run_ip(&["link", "set", "dev", iface, "mtu", &mtu, "up"])?;
    for route in routes {
        run_ip(&["route", "replace", route, "dev", iface])?;
    }
    Ok(())
}

fn apply_interface_inner(
    state_dir: &str,
    iface: &str,
    check_only: bool,
    verify: Option<&VerifyBundle>,
) -> Result<(), String> {
    if !valid_iface(iface) {
        return Err(format!(
            "tên interface {iface} không hợp lệ (1..=15 ký tự chữ/số/./_/-)"
        ));
    }
    let dir = std::path::Path::new(state_dir);
    // Tuần tự hoá với apply-config/rollback qua cùng khoá state.
    let _lock = if check_only {
        None
    } else {
        Some(state_lock(dir).map_err(|e| format!("khoá state: {e}"))?)
    };
    let conf_path = dir.join("wg0.conf");
    check_conf_file(&conf_path, verify)
        .map_err(|e| format!("{e} Chạy apply-config trước để sinh cấu hình đã kiểm tra."))?;
    let mut text = read_bounded_text(&conf_path, 256 * 1024).map_err(|e| {
        format!(
            "không đọc được {}: {e}. Chạy apply-config trước để sinh cấu hình đã kiểm tra.",
            conf_path.display()
        )
    })?;
    let result = apply_interface_checked(state_dir, iface, check_only, verify, &text);
    // Xoá bản sao cấu hình chứa khoá riêng trong bộ nhớ.
    // SAFETY: ghi volatile vào bộ nhớ của chính biến này.
    for b in unsafe { text.as_bytes_mut() } {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    result
}

fn apply_interface_checked(
    state_dir: &str,
    iface: &str,
    check_only: bool,
    verify: Option<&VerifyBundle>,
    text: &str,
) -> Result<(), String> {
    if let Some(verify) = verify {
        verify_against_bundle(state_dir, text, verify)?;
    }
    let config = parse_wg_conf(text)?;
    let routes: Vec<String> = config
        .peers
        .iter()
        .flat_map(|p| p.allowed_ips.iter())
        .map(|(ip, prefix)| format!("{ip}/{prefix}"))
        .collect();
    if check_only {
        println!(
            "OK kiểm tra đạt: interface {iface}, địa chỉ {}/{}, cổng nghe {}, MTU {}, {} peer, {} route. Chưa chạm mạng (--check).",
            config.address.0,
            config.address.1,
            config.listen_port,
            config
                .mtu
                .map(|m| m.to_string())
                .unwrap_or_else(|| "mặc định".into()),
            config.peers.len(),
            routes.len()
        );
        if !config.dns.is_empty() {
            println!(
                "Lưu ý: DNS {} trong cấu hình không tự áp vào hệ thống; quản trị viên tự cấu hình DNS nếu cần.",
                config
                    .dns
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        return Ok(());
    }

    let dir = std::path::Path::new(state_dir);
    let applied_path = dir.join("applied-interface.tsv");
    let ledger = read_ledger(&applied_path, iface);
    let hash = sha256_hex(text.as_bytes());
    let my_pubkey = config_pubkey(&config);

    // Sở hữu interface: đã tồn tại thì phải là WireGuard do chính sản
    // phẩm tạo (sổ áp dụng ghi khoá công khai chủ sở hữu, đối chiếu
    // khoá kernel đang giữ). Interface lạ không bao giờ bị chiếm.
    let existing = run_ip(&["-o", "link", "show", "dev", iface]);
    let created = match &existing {
        Ok(_) => {
            let kernel_pubkey = netlink_get_pubkey(iface).map_err(|_| {
                format!(
                    "interface {iface} đã tồn tại và không phải WireGuard — không chiếm, hãy chọn tên khác"
                )
            })?;
            match &ledger.owner_pubkey {
                Some(owner) if *owner == kernel_pubkey => {}
                _ => {
                    return Err(format!(
                        "interface {iface} là WireGuard có sẵn không thuộc SDWANLITE (không có dấu sở hữu khớp) — từ chối chiếm. Đổi tên interface trong unit hoặc tự xoá interface cũ nếu chắc chắn không dùng."
                    ))
                }
            }
            // Cấu hình không đổi: không replace-peers, không reset tunnel.
            if ledger.config_hash.as_deref() == Some(hash.as_str()) {
                println!("OK interface {iface} đã đúng cấu hình hiện tại, không đổi, không reset tunnel.");
                return Ok(());
            }
            false
        }
        Err(_) => {
            run_ip(&["link", "add", "dev", iface, "type", "wireguard"]).map_err(|e| {
                format!("{e}. Cần quyền root và kernel hỗ trợ WireGuard (sudo sdwan-edge apply-interface ...).")
            })?;
            true
        }
    };

    // Không chiếm route hệ thống: prefix đã có route qua interface khác
    // (và không phải route chính mình từng áp) thì từ chối trước khi sửa.
    for route in &routes {
        if ledger.routes.iter().any(|r| r == route) {
            continue;
        }
        if let Ok(out) = run_ip(&["route", "show", "exact", route]) {
            if !out.trim().is_empty() && !out.contains(&format!("dev {iface}")) {
                if created {
                    let _ = run_ip(&["link", "del", "dev", iface]);
                }
                return Err(format!(
                    "route {route} đã tồn tại qua interface khác ({}) — từ chối chiếm route hệ thống",
                    out.trim().lines().next().unwrap_or("")
                ));
            }
        }
    }

    // Ảnh chụp cấu hình đã áp lần trước để rollback khi lỗi giữa chừng.
    let snapshot_path = dir.join("applied-wg0.conf");
    let previous_text = read_bounded_text(&snapshot_path, 256 * 1024).ok();

    let apply = apply_kernel(iface, &config, &routes, ledger.address.as_deref());
    let finish = apply.and_then(|()| {
        // Dọn route cũ không còn trong cấu hình mới (chỉ route của mình).
        for old_route in &ledger.routes {
            if !routes.iter().any(|r| r == old_route) {
                let _ = run_ip(&["route", "del", old_route, "dev", iface]);
            }
        }
        write_atomic(&snapshot_path, text)
            .map_err(|e| format!("ghi ảnh chụp cấu hình đã áp thất bại: {e}"))?;
        let mut record = format!(
            "{iface}\t@owner\t{my_pubkey}\n{iface}\t@hash\t{hash}\n{iface}\t@address\t{}/{}\n",
            config.address.0, config.address.1
        );
        for route in &routes {
            record.push_str(&format!("{iface}\t{route}\n"));
        }
        write_atomic(&applied_path, &record).map_err(|e| format!("ghi sổ áp dụng thất bại: {e}"))
    });
    if let Err(message) = finish {
        if created {
            let _ = run_ip(&["link", "del", "dev", iface]);
            return Err(format!(
                "{message} (đã xoá interface vừa tạo, quay về trạng thái trước)"
            ));
        }
        // Rollback về cấu hình đã áp lần trước nếu có ảnh chụp.
        let rolled = previous_text.as_deref().and_then(|prev| {
            let prev_config = parse_wg_conf(prev).ok()?;
            let prev_routes: Vec<String> = prev_config
                .peers
                .iter()
                .flat_map(|p| p.allowed_ips.iter())
                .map(|(ip, prefix)| format!("{ip}/{prefix}"))
                .collect();
            apply_kernel(iface, &prev_config, &prev_routes, None).ok()
        });
        return Err(if rolled.is_some() {
            format!("{message} (đã rollback interface về cấu hình áp lần trước)")
        } else {
            format!(
                "{message} (không rollback được tự động; kiểm tra bằng ip addr show dev {iface})"
            )
        });
    }
    println!(
        "OK đã áp interface {iface}: địa chỉ {}/{}, {} peer, {} route. Kiểm tra: ip addr show dev {iface}",
        config.address.0,
        config.address.1,
        config.peers.len(),
        routes.len()
    );
    if !config.dns.is_empty() {
        println!(
            "Lưu ý: DNS {} không tự áp vào hệ thống; quản trị viên tự cấu hình DNS nếu cần.",
            config
                .dns
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(())
}

// ---- Generic netlink WireGuard (không cần công cụ wg) -------------------

#[cfg(unix)]
fn nl_attr(atype: u16, payload: &[u8]) -> Vec<u8> {
    let len = 4 + payload.len();
    let mut out = Vec::with_capacity((len + 3) & !3);
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&atype.to_ne_bytes());
    out.extend_from_slice(payload);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

#[cfg(unix)]
fn nl_nested(atype: u16, payload: &[u8]) -> Vec<u8> {
    nl_attr(atype | 0x8000, payload)
}

#[cfg(unix)]
struct NlSocket(i32);

#[cfg(unix)]
impl Drop for NlSocket {
    fn drop(&mut self) {
        // SAFETY: fd do chính struct này mở, đóng đúng một lần.
        unsafe { libc::close(self.0) };
    }
}

#[cfg(unix)]
fn nl_open() -> Result<NlSocket, String> {
    // SAFETY: socket netlink generic, kiểm tra fd trả về.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, 16) };
    if fd < 0 {
        return Err(format!(
            "không mở được netlink: {}",
            std::io::Error::last_os_error()
        ));
    }
    let timeout = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    // SAFETY: setsockopt trên fd vừa mở với timeval hợp lệ.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    Ok(NlSocket(fd))
}

/// Gửi một thông điệp generic netlink, chờ ACK hoặc phản hồi cùng seq.
/// Trả về phần thuộc tính của phản hồi (rỗng khi chỉ là ACK thành công).
#[cfg(unix)]
fn nl_transact(
    sock: &NlSocket,
    family: u16,
    cmd: u8,
    flags: u16,
    attrs: &[u8],
    seq: u32,
) -> Result<Vec<u8>, String> {
    let mut msg = Vec::with_capacity(20 + attrs.len());
    msg.extend_from_slice(&((20 + attrs.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&family.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
    msg.extend_from_slice(&[cmd, 1, 0, 0]); // genl header: cmd, version, reserved
    msg.extend_from_slice(attrs);
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: sendto trên fd netlink với địa chỉ kernel (pid 0).
    let sent = unsafe {
        libc::sendto(
            sock.0,
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 || sent as usize != msg.len() {
        return Err(format!(
            "gửi netlink thất bại/thiếu byte: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut buf = vec![0u8; 262_144];
    loop {
        // SAFETY: recv vào bộ đệm đã cấp phát.
        let n = unsafe { libc::recv(sock.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(format!(
                "chờ phản hồi netlink thất bại: {}",
                std::io::Error::last_os_error()
            ));
        }
        let data = &buf[..n as usize];
        let mut off = 0;
        while off + 16 <= data.len() {
            let len = u32::from_ne_bytes(data[off..off + 4].try_into().unwrap()) as usize;
            if len < 20 || off + len > data.len() {
                return Err("phản hồi netlink không hợp lệ".into());
            }
            let mtype = u16::from_ne_bytes(data[off + 4..off + 6].try_into().unwrap());
            let mseq = u32::from_ne_bytes(data[off + 8..off + 12].try_into().unwrap());
            if mseq == seq {
                if mtype == 2 {
                    // NLMSG_ERROR: i32 lỗi ngay sau header.
                    let err = i32::from_ne_bytes(data[off + 16..off + 20].try_into().unwrap());
                    if err != 0 {
                        return Err(format!(
                            "kernel từ chối cấu hình WireGuard: {}",
                            std::io::Error::from_raw_os_error(-err)
                        ));
                    }
                    return Ok(Vec::new());
                }
                // Phản hồi thường: thuộc tính sau header 16 + genl 4.
                return Ok(data[off + 20..off + len].to_vec());
            }
            off += (len + 3) & !3;
        }
    }
}

#[cfg(unix)]
fn nl_family_id(sock: &NlSocket) -> Result<u16, String> {
    // CTRL_CMD_GETFAMILY=3 trên họ điều khiển 16, thuộc tính tên họ = 2.
    let mut name = b"wireguard".to_vec();
    name.push(0);
    let attrs = nl_attr(2, &name);
    let reply = nl_transact(sock, 16, 3, 0x01, &attrs, 1)?;
    let mut off = 0;
    while off + 4 <= reply.len() {
        let len = u16::from_ne_bytes(reply[off..off + 2].try_into().unwrap()) as usize;
        let atype = u16::from_ne_bytes(reply[off + 2..off + 4].try_into().unwrap()) & 0x7fff;
        if len < 4 || off + len > reply.len() {
            break;
        }
        if atype == 1 && len >= 6 {
            return Ok(u16::from_ne_bytes(
                reply[off + 4..off + 6].try_into().unwrap(),
            ));
        }
        off += (len + 3) & !3;
    }
    Err("kernel không có họ netlink WireGuard (thiếu module wireguard?)".into())
}

#[cfg(unix)]
fn peer_attr(index: usize, peer: &WgPeer) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(nl_attr(1, &peer.public_key)); // PUBLIC_KEY
    p.extend(nl_attr(3, &2u32.to_ne_bytes())); // FLAGS: replace allowedips
    if let Some(SocketAddr::V4(endpoint)) = peer.endpoint {
        let mut sockaddr = [0u8; 16];
        sockaddr[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        sockaddr[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
        sockaddr[4..8].copy_from_slice(&endpoint.ip().octets());
        p.extend(nl_attr(4, &sockaddr)); // ENDPOINT
    }
    if peer.keepalive > 0 {
        p.extend(nl_attr(5, &peer.keepalive.to_ne_bytes())); // KEEPALIVE
    }
    let mut allowed = Vec::new();
    for (i, (ip, prefix)) in peer.allowed_ips.iter().enumerate() {
        let mut entry = Vec::new();
        entry.extend(nl_attr(1, &(libc::AF_INET as u16).to_ne_bytes())); // FAMILY
        entry.extend(nl_attr(2, &ip.octets())); // IPADDR
        entry.extend(nl_attr(3, &[*prefix])); // CIDR
        allowed.extend(nl_nested(i as u16, &entry));
    }
    p.extend(nl_nested(9, &allowed)); // ALLOWEDIPS
    nl_nested(index as u16, &p)
}

#[cfg(unix)]
fn netlink_set_device(iface: &str, config: &WgConfig) -> Result<(), String> {
    let sock = nl_open()?;
    let family = nl_family_id(&sock)?;
    // Chia peer thành từng đợt dưới trần thuộc tính netlink 64 KiB:
    // đợt đầu replace toàn bộ peer, các đợt sau bổ sung.
    let peer_attrs: Vec<Vec<u8>> = config
        .peers
        .iter()
        .enumerate()
        .map(|(i, peer)| peer_attr(i, peer))
        .collect();
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    for attr in &peer_attrs {
        if attr.len() > 60_000 {
            return Err("một peer vượt trần netlink (quá nhiều AllowedIPs)".into());
        }
        if current.len() + attr.len() > 60_000 && !current.is_empty() {
            chunks.push(std::mem::take(&mut current));
        }
        current.extend_from_slice(attr);
    }
    chunks.push(current);
    let mut result = Ok(());
    for (chunk_index, chunk) in chunks.iter().enumerate() {
        let mut attrs = Vec::new();
        let mut name = iface.as_bytes().to_vec();
        name.push(0);
        attrs.extend(nl_attr(2, &name)); // IFNAME
        if chunk_index == 0 {
            attrs.extend(nl_attr(3, &config.private_key)); // PRIVATE_KEY
            attrs.extend(nl_attr(5, &1u32.to_ne_bytes())); // FLAGS: replace peers
            attrs.extend(nl_attr(6, &config.listen_port.to_ne_bytes())); // LISTEN_PORT
        }
        attrs.extend(nl_nested(8, chunk)); // PEERS
                                           // WG_CMD_SET_DEVICE=1, NLM_F_REQUEST|NLM_F_ACK.
        result = nl_transact(
            &sock,
            family,
            1,
            0x01 | 0x04,
            &attrs,
            2 + chunk_index as u32,
        )
        .map(|_| ());
        // Xoá bản sao khoá riêng trong bộ đệm thuộc tính.
        for b in attrs.iter_mut() {
            // SAFETY: ghi volatile vào bộ nhớ của chính vec này.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        if result.is_err() {
            break;
        }
    }
    result
}

/// Đọc khoá công khai kernel đang giữ cho interface (WG_CMD_GET_DEVICE);
/// lỗi = interface không phải WireGuard hoặc không tồn tại.
#[cfg(unix)]
fn netlink_get_pubkey(iface: &str) -> Result<String, String> {
    let sock = nl_open()?;
    let family = nl_family_id(&sock)?;
    let mut name = iface.as_bytes().to_vec();
    name.push(0);
    let attrs = nl_attr(2, &name); // IFNAME
    let reply = nl_transact(&sock, family, 0, 0x01 | 0x0300, &attrs, 7)?;
    let mut off = 0;
    while off + 4 <= reply.len() {
        let len = u16::from_ne_bytes(reply[off..off + 2].try_into().unwrap()) as usize;
        let atype = u16::from_ne_bytes(reply[off + 2..off + 4].try_into().unwrap()) & 0x7fff;
        if len < 4 || off + len > reply.len() {
            break;
        }
        if atype == 4 && len >= 36 {
            // PUBLIC_KEY
            return Ok(b64_encode(&reply[off + 4..off + 36]));
        }
        off += (len + 3) & !3;
    }
    Err("kernel không trả khoá công khai WireGuard".into())
}

#[cfg(not(unix))]
fn netlink_set_device(_iface: &str, _config: &WgConfig) -> Result<(), String> {
    Err("apply-interface chỉ hỗ trợ Linux".into())
}

#[cfg(not(unix))]
fn netlink_get_pubkey(_iface: &str) -> Result<String, String> {
    Err("apply-interface chỉ hỗ trợ Linux".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_conf() -> String {
        "# Sinh tu dong\n[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.77.0.2/32\nListenPort = 51820\nMTU = 1420\nDNS = 192.168.50.10\n\n[Peer]\n# hub / edge-1\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 10.77.0.1/32, 192.168.50.0/24\nEndpoint = 172.16.10.1:51820\nPersistentKeepalive = 25\n"
            .to_string()
    }

    #[test]
    fn parse_wg_conf_accepts_rendered_shape() {
        let config = parse_wg_conf(&sample_conf()).unwrap();
        assert_eq!(config.address, (Ipv4Addr::new(10, 77, 0, 2), 32));
        assert_eq!(config.listen_port, 51820);
        assert_eq!(config.mtu, Some(1420));
        assert_eq!(config.peers.len(), 1);
        assert_eq!(config.peers[0].allowed_ips.len(), 2);
        assert!(config.peers[0].endpoint.is_some());
    }

    #[test]
    fn parse_wg_conf_rejects_tampered_or_unknown() {
        for bad in [
            sample_conf().replace("MTU = 1420", "MTU = 100"),
            sample_conf().replace("AllowedIPs = 10.77.0.1/32", "AllowedIPs = 10.77.0.1/24"),
            sample_conf().replace("[Peer]", "[Peer]\nPostUp = rm -rf /"),
            sample_conf().replace("Address = 10.77.0.2/32", "Address = 10.77.0.2/33"),
            sample_conf().replace(
                "PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "PublicKey = khong-phai-khoa",
            ),
            sample_conf() + "\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 10.77.0.3/32\n",
            "[Interface]\nAddress = 10.77.0.2/32\n".to_string(),
        ] {
            assert!(parse_wg_conf(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn keygen_creates_0600_and_refuses_overwrite() {
        let dir = std::env::temp_dir().join(format!(
            "sdwan-edge-keygen-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("wg.key");
        let path = key_file.to_str().unwrap();
        let public = generate_key_file(path).unwrap();
        assert!(valid_wireguard_public_key(&public));
        assert_eq!(derive_public_key(path).as_deref(), Some(public.as_str()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let raw = b64_decode(std::fs::read_to_string(&key_file).unwrap().trim()).unwrap();
        assert_eq!(raw.len(), 32);
        assert_eq!(raw[0] & 7, 0, "scalar phải được kẹp");
        assert_eq!(raw[31] & 0xc0, 0x40, "scalar phải được kẹp");
        let before = std::fs::read(&key_file).unwrap();
        assert!(generate_key_file(path).is_err(), "không được ghi đè");
        assert_eq!(std::fs::read(&key_file).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn help_mentions_selfhost_steps_without_secrets() {
        let help = edge_help();
        for needle in [
            "wg-keygen",
            "enroll",
            "apply-config",
            "apply-interface",
            "--check",
        ] {
            assert!(help.contains(needle), "{needle}");
        }
    }
}
