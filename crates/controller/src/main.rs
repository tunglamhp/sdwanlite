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
//! - `CONFIG <site> <edge>` (mTLS như PEERS) -> gói cấu hình ký Ed25519:
//!   phiên bản tăng đơn điệu bền, chính sách 3 lớp + peer, dòng SIGNATURE, END.
//! - `signing-pubkey <store>` -> in khoá công khai ký cấu hình để ghim ở edge.
//! - `console <store> [addr]` -> console web lab có đăng nhập/phân quyền
//!   admin/viewer (HTTP tối giản tự viết bằng std, trần kích thước request,
//!   timeout). Mặc định nghe localhost qua HTTP cho lab; chưa có TLS tích
//!   hợp, phơi ra mạng cần reverse proxy TLS.
//! - `PING` -> `PONG`
//!
//! Sổ đăng ký và mã chờ lưu chung một file TSV, một lần rename nguyên tử; chứng chỉ/khoá TLS ở
//! `<store>.cert.der` / `<store>.key.der` (khoá riêng đặt quyền 0600).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

mod auth;

use sdwan_core::{
    hex_decode, hex_encode, signing_public_key_hex, valid_name, valid_wireguard_public_key,
    EdgeRecord, OverlayAllocator, SignedConfig,
};

struct PendingCode {
    site: String,
    edge: String,
    code_hash_hex: String,
    expires_unix: u64,
}

struct Registry {
    edges: BTreeMap<(String, String), EdgeRecord>,
    codes: Vec<PendingCode>,
    allocator: OverlayAllocator,
    config_version: u64,
    store_path: String,
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
        let mut reg = Registry {
            edges: BTreeMap::new(),
            codes: Vec::new(),
            allocator: OverlayAllocator::default(),
            config_version: 0,
            store_path: store_path.to_string(),
        };
        // Một file duy nhất: dòng edge, rồi "#codes", rồi dòng mã.
        // Dòng hỏng = dừng ồn ào kèm số dòng, không bỏ qua lặng lẽ
        // (bỏ qua sẽ cấp trùng địa chỉ overlay).
        let text = match std::fs::read_to_string(store_path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return reg,
            Err(e) => panic!("không đọc được sổ đăng ký {store_path}: {e}"),
        };
        let mut in_codes = false;
        let mut in_version = false;
        let mut seen_ips = std::collections::BTreeSet::new();
        for (idx, line) in text.lines().enumerate() {
            let lineno = idx + 1;
            if line.is_empty() {
                continue;
            }
            if line == "#codes" {
                in_codes = true;
                in_version = false;
                continue;
            }
            if line == "#config-version" {
                in_version = true;
                in_codes = false;
                continue;
            }
            if in_version {
                reg.config_version = line.parse::<u64>().unwrap_or_else(|_| {
                    panic!("sổ đăng ký hỏng dòng {lineno}: phiên bản cấu hình không phải số")
                });
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if in_codes {
                if f.len() != 4 {
                    panic!("sổ đăng ký hỏng dòng {lineno}: mã chờ cần 4 trường");
                }
                let exp = f[3].parse::<u64>().unwrap_or_else(|_| {
                    panic!("sổ đăng ký hỏng dòng {lineno}: hạn mã không phải số")
                });
                reg.codes.push(PendingCode {
                    site: f[0].to_string(),
                    edge: f[1].to_string(),
                    code_hash_hex: f[2].to_string(),
                    expires_unix: exp,
                });
            } else {
                if f.len() != 5 && f.len() != 6 {
                    panic!("sổ đăng ký hỏng dòng {lineno}: edge cần 5-6 trường");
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
                    cert_fingerprint: if f.len() == 6 && f[5] != "-" {
                        Some(f[5].to_string())
                    } else {
                        None
                    },
                };
                if !seen_ips.insert(rec.overlay_ip.clone()) {
                    panic!(
                        "sổ đăng ký hỏng dòng {lineno}: trùng địa chỉ overlay {}",
                        rec.overlay_ip
                    );
                }
                reg.allocator.observe(&rec.overlay_ip);
                if reg
                    .edges
                    .insert((rec.site.clone(), rec.edge.clone()), rec)
                    .is_some()
                {
                    panic!("sổ đăng ký hỏng dòng {lineno}: trùng site/edge");
                }
            }
        }
        reg
    }

    fn save(&self) -> std::io::Result<()> {
        // Sổ + mã trong MỘT file, một lần rename nguyên tử, fsync trước
        // rename và sync thư mục sau: không còn khe mã dùng lại được
        // khi lưu thất bại một nửa.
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
        text.push_str("#codes\n");
        for c in &self.codes {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                c.site, c.edge, c.code_hash_hex, c.expires_unix
            ));
        }
        text.push_str(&format!("#config-version\n{}\n", self.config_version));
        let tmp = format!("{}.tmp{}", self.store_path, std::process::id());
        {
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
        }
        std::fs::rename(&tmp, &self.store_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.store_path, std::fs::Permissions::from_mode(0o600));
        }
        let parent = std::path::Path::new(&self.store_path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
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

    fn enroll(
        &mut self,
        site: &str,
        edge: &str,
        public_key: &str,
        endpoint: Option<String>,
        cert_fingerprint: Option<String>,
    ) -> Result<String, String> {
        if !valid_name(site) || !valid_name(edge) {
            return Err("ERR invalid-name".to_string());
        }
        if !valid_wireguard_public_key(public_key) {
            return Err("ERR invalid-public-key".to_string());
        }
        let key = (site.to_string(), edge.to_string());
        if let Some(existing) = self.edges.get_mut(&key) {
            // Đăng ký lại cùng edge: giữ nguyên địa chỉ, cập nhật khoá/endpoint.
            existing.public_key = public_key.to_string();
            if cert_fingerprint.is_some() {
                existing.cert_fingerprint = cert_fingerprint;
            }
            if endpoint.is_some() {
                existing.endpoint = endpoint;
            }
            let ip = existing.overlay_ip.clone();
            return Ok(ip);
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
        Ok(ip)
    }
}

/// Nạp lại sổ từ đĩa dưới khoá file: issue-code (tiến trình riêng) và
/// controller đang chạy không ghi đè lẫn nhau.
fn reload_locked(reg: &mut Registry) {
    let fresh = Registry::load(&reg.store_path.clone());
    reg.edges = fresh.edges;
    reg.codes = fresh.codes;
    reg.allocator = fresh.allocator;
    reg.config_version = fresh.config_version;
}

fn store_lock(store: &str) -> std::io::Result<std::fs::File> {
    use fs2::FileExt;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(format!("{store}.lock"))?;
    file.lock_exclusive()?;
    Ok(file)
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
    signing_seed: Arc<[u8; 32]>,
) {
    let mut reader = BufReader::new(stream);
    loop {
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
                let mut reg = registry.lock().unwrap();
                match store_lock(&reg.store_path.clone()) {
                    Err(_) => "ERR storage\n".to_string(),
                    Ok(_lock) => {
                        reload_locked(&mut reg);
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
                            out.push_str("END\n");
                            out
                        }
                    }
                }
            }
            ["CONFIG", site, edge] => {
                config_reply(&registry, site, edge, &peer_fingerprint, &signing_seed)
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

/// Khoá ký cấu hình: hạt giống 32 byte ở `<store>.signing.key`, tạo với
/// quyền 0600 ngay từ đầu (create_new + mode), không cửa sổ umask.
/// File có sẵn nhưng sai độ dài/hỏng: dừng ồn ào, không tự sinh khoá mới
/// lặng lẽ (edge đang ghim khoá cũ sẽ từ chối mọi gói).
fn load_or_create_signing_seed(store: &str) -> [u8; 32] {
    let path = format!("{store}.signing.key");
    // Khoá riêng cho việc tạo khoá: hai tiến trình khởi động cùng lúc
    // không giẫm nhau; bên thua đọc khoá bên thắng đã tạo.
    let _key_lock = {
        use fs2::FileExt;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(format!("{store}.signing.lock"))
            .expect("open signing lock");
        f.lock_exclusive().expect("lock signing key creation");
        f
    };
    match std::fs::read(&path) {
        Ok(bytes) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // File có sẵn quyền rộng hơn 0600: siết lại ngay khi nạp.
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            let text = String::from_utf8_lossy(&bytes);
            let raw =
                hex_decode(text.trim()).unwrap_or_else(|| panic!("khoá ký cấu hình hỏng: {path}"));
            raw.try_into()
                .unwrap_or_else(|_| panic!("khoá ký cấu hình sai độ dài: {path}"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut seed))
                .expect("read /dev/urandom for signing seed");
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&path).expect("create signing key file");
            file.write_all(format!("{}\n", hex_encode(&seed)).as_bytes())
                .expect("write signing seed");
            file.sync_all().expect("sync signing seed");
            drop(file);
            let parent = std::path::Path::new(&path)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            std::fs::File::open(parent)
                .and_then(|d| d.sync_all())
                .expect("sync signing key directory");
            seed
        }
        Err(e) => panic!("không đọc được khoá ký cấu hình {path}: {e}"),
    }
}

fn config_reply(
    registry: &Arc<Mutex<Registry>>,
    site: &str,
    edge: &str,
    peer_fingerprint: &Option<String>,
    signing_seed: &[u8; 32],
) -> String {
    let mut reg = registry.lock().unwrap();
    let _lock = match store_lock(&reg.store_path.clone()) {
        Ok(lock) => lock,
        Err(_) => return "ERR storage\n".to_string(),
    };
    reload_locked(&mut reg);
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
        reload_locked(&mut reg);
        return "ERR storage\n".to_string();
    }
    let mut lines = vec![
        "CLASS realtime max_latency_ms=150 max_jitter_ms=30 max_loss=0.01".to_string(),
        "CLASS business max_latency_ms=250 max_jitter_ms=50 max_loss=0.02".to_string(),
        "CLASS bulk max_latency_ms=500 max_jitter_ms=100 max_loss=0.05".to_string(),
    ];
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
        let valid_ep = ep
            .rsplit_once(':')
            .map(|(host, port)| {
                !host.is_empty() && port.parse::<u16>().map(|v| v > 0).unwrap_or(false)
            })
            .unwrap_or(false);
        if !valid_ep {
            return "ERR invalid-endpoint\n".to_string();
        }
    }
    let mut reg = registry.lock().unwrap();
    let _lock = match store_lock(&reg.store_path.clone()) {
        Ok(lock) => lock,
        Err(_) => return "ERR storage\n".to_string(),
    };
    reload_locked(&mut reg);
    // Kiểm tra mã tồn tại trước, chỉ tiêu huỷ sau khi enroll thành công
    // trong bộ nhớ và ghi bền được; thất bại ở bất kỳ bước nào mã còn nguyên.
    let hash = sha256_hex(code.as_bytes());
    let code_ok = reg.codes.iter().any(|c| {
        c.site == site
            && c.edge == edge
            && c.expires_unix >= now_unix()
            && constant_time_eq(&c.code_hash_hex, &hash)
    });
    if !code_ok {
        return "ERR invalid-or-expired-code\n".to_string();
    }
    match reg.enroll(site, edge, public_key, endpoint, cert_fingerprint) {
        Ok(ip) => {
            reg.consume_code(site, edge, code);
            match reg.save() {
                Ok(()) => format!("OK {ip}\n"),
                Err(_) => {
                    reload_locked(&mut reg);
                    "ERR storage\n".to_string()
                }
            }
        }
        Err(e) => {
            reload_locked(&mut reg);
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
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    #[allow(deprecated)]
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn load_or_create_cert(store: &str) -> (Vec<u8>, Vec<u8>) {
    let cert_path = format!("{store}.cert.der");
    let key_path = format!("{store}.key.der");
    match (std::fs::read(&cert_path), std::fs::read(&key_path)) {
        (Ok(cert), Ok(key)) => return (cert, key),
        (Err(_), Err(_)) => {}
        _ => panic!(
            "chỉ còn một nửa cặp chứng chỉ/khoá controller — dừng để tránh đổi danh tính lặng lẽ"
        ),
    }
    let certified = rcgen::generate_simple_self_signed(vec!["sdwan-controller".to_string()])
        .expect("generate controller certificate");
    let cert_der = certified.cert.der().to_vec();
    let key_der = certified.key_pair.serialize_der();
    std::fs::write(&cert_path, &cert_der).expect("write cert");
    std::fs::write(&key_path, &key_der).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    (cert_der, key_der)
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

// ---- Console lab có đăng nhập/phân quyền --------------------------------
// HTTP tối giản bằng std, không thêm dependency HTTP. Mọi API dữ liệu yêu
// cầu phiên đăng nhập; thao tác ghi yêu cầu thêm CSRF token và quyền phù
// hợp kiểm tra phía máy chủ (xem auth.rs). Console nghe HTTP trên
// localhost cho lab: chưa có TLS tích hợp, muốn phơi ra mạng phải đặt sau
// reverse proxy TLS (cookie khi đó mang thêm Secure) — không tuyên bố an
// toàn khi mở thẳng ra Internet.

const CONSOLE_HTML: &str = include_str!("console.html");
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
fn console_status_json(store_text: Option<&str>) -> Result<String, String> {
    let mut edges = Vec::new();
    let mut config_version: u64 = 0;
    if let Some(text) = store_text {
        let mut section = "edges";
        for (idx, line) in text.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            match line {
                "#codes" => section = "codes",
                "#config-version" => section = "version",
                _ => match section {
                    "edges" => {
                        let f: Vec<&str> = line.split('\t').collect();
                        if f.len() != 5 && f.len() != 6 {
                            return Err(format!("sổ đăng ký hỏng dòng {}", idx + 1));
                        }
                        edges.push(format!(
                            "{{\"site\":\"{}\",\"edge\":\"{}\",\"overlay_ip\":\"{}\"}}",
                            json_escape(f[0]),
                            json_escape(f[1]),
                            json_escape(f[3])
                        ));
                    }
                    "version" => {
                        config_version = line
                            .parse::<u64>()
                            .map_err(|_| format!("sổ đăng ký hỏng dòng {}", idx + 1))?;
                    }
                    _ => {}
                },
            }
        }
    }
    Ok(format!(
        "{{\"version\":\"{}\",\"config_version\":{},\"edges\":[{}]}}",
        env!("CARGO_PKG_VERSION"),
        config_version,
        edges.join(",")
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
fn write_console_response(
    stream: &mut TcpStream,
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
    /// Ép cookie Secure (khi đặt console sau reverse proxy TLS).
    secure_cookie_env: bool,
}

impl ConsoleCtx {
    fn secure_cookie(&self, head: &ConsoleHead) -> bool {
        self.secure_cookie_env
            || head
                .header("x-forwarded-proto")
                .map(|v| v.eq_ignore_ascii_case("https"))
                .unwrap_or(false)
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
            let mut state = self.auth.lock().unwrap();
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
                let state = self.auth.lock().unwrap();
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
        let (tok, csrf) = {
            let mut state = self.auth.lock().unwrap();
            state.create_session(&account.username)
        };
        let ttl = self.auth.lock().unwrap().session_ttl_secs;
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
                        let mut state = ctx.auth.lock().unwrap();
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
            match console_status_json(store_text.as_deref()) {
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
                let state = ctx.auth.lock().unwrap();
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
                let mut state = ctx.auth.lock().unwrap();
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
                let state = ctx.auth.lock().unwrap();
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
                None => ctx.auth.lock().unwrap().dummy_phc.clone(),
            };
            let password_ok = auth::verify_password(&pw, &phc);
            match account {
                Some(account) if password_ok => {
                    {
                        let mut state = ctx.auth.lock().unwrap();
                        state.clear_failures(&username, source_ip);
                    }
                    auth::append_audit(&ctx.store, "login_ok", &account.username, "-", "ok");
                    ctx.start_session_reply(head, &account)
                }
                _ => {
                    let locked_now = {
                        let mut state = ctx.auth.lock().unwrap();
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
                let mut state = ctx.auth.lock().unwrap();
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
                let state = ctx.auth.lock().unwrap();
                if state.is_locked(&account.username, source_ip) {
                    return error_reply(
                        429,
                        "locked",
                        "Thử quá nhiều lần. Vui lòng chờ một lúc rồi thử lại.",
                    );
                }
            }
            if !auth::verify_password(&current_pw, &account.phc) {
                {
                    let mut state = ctx.auth.lock().unwrap();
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
                let mut state = ctx.auth.lock().unwrap();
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
                let mut state = ctx.auth.lock().unwrap();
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
                let mut state = ctx.auth.lock().unwrap();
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

fn handle_console(mut stream: TcpStream, ctx: Arc<ConsoleCtx>, bind_loopback: bool) {
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    let source_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "-".to_string());
    // Deadline tổng 5 giây cho toàn bộ việc đọc phần đầu + thân request.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut reader = match stream.try_clone() {
        Ok(clone) => clone,
        Err(_) => return,
    };
    let timeout_handle = match stream.try_clone() {
        Ok(clone) => clone,
        Err(_) => return,
    };
    let mut set_timeout = |remaining: std::time::Duration| {
        let _ = timeout_handle.set_read_timeout(Some(remaining));
    };
    let (head, rest) = match read_console_head(&mut reader, deadline, &mut set_timeout) {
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
    let body = match read_console_body(&mut reader, rest, content_len, deadline, &mut set_timeout) {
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

fn run_console(store: &str, addr: &str) {
    let accounts = auth::load_accounts(store)
        .unwrap_or_else(|e| panic!("không nạp được tài khoản console: {e}"));
    // Tuỳ chọn vận hành (lab có thể rút ngắn để kiểm chứng hết hạn/khoá):
    // SDWAN_SESSION_TTL_SECS, SDWAN_LOCK_THRESHOLD, SDWAN_LOCK_SECS,
    // SDWAN_CONSOLE_SECURE_COOKIE=1 khi đặt sau reverse proxy TLS.
    let (state, setup_code) = auth::AuthState::new(
        !accounts.is_empty(),
        env_u64("SDWAN_SESSION_TTL_SECS", auth::DEFAULT_SESSION_TTL_SECS),
        env_u64("SDWAN_LOCK_THRESHOLD", auth::DEFAULT_LOCK_THRESHOLD as u64) as u32,
        env_u64("SDWAN_LOCK_SECS", auth::DEFAULT_LOCK_SECS),
    );
    let listener = TcpListener::bind(addr).expect("bind console");
    let loopback = listener
        .local_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);
    println!(
        "SDWANLITE console {} (co dang nhap/phan quyen, lab) http://{addr}/",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(code) = setup_code {
        println!("CHUA CO TAI KHOAN QUAN TRI.");
        println!("Ma thiet lap mot lan (het han sau 60 phut): {code}");
        println!("Mo console, nhap ma nay de tao tai khoan quan tri dau tien. Khong chia se ma.");
    }
    if !loopback {
        eprintln!(
            "CANH BAO: console dang nghe ngoai localhost ({addr}) qua HTTP chua ma hoa — chi dung lab, hoac dat sau reverse proxy TLS"
        );
    }
    let ctx = Arc::new(ConsoleCtx {
        store: store.to_string(),
        auth: Mutex::new(state),
        secure_cookie_env: std::env::var("SDWAN_CONSOLE_SECURE_COOKIE")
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
                std::thread::spawn(move || {
                    handle_console(tcp, ctx, loopback);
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
            signing_public_key_hex(&load_or_create_signing_seed(store))
        );
        return;
    }
    if args.get(1).map(String::as_str) == Some("console") {
        // console <store> [addr] — console lab có đăng nhập, mặc định localhost.
        let Some(store) = args.get(2) else {
            eprintln!("dùng: console <store> [addr]");
            std::process::exit(2);
        };
        let addr = args.get(3).map(String::as_str).unwrap_or("127.0.0.1:51823");
        run_console(store, addr);
        return;
    }
    let addr = args.get(1).map(String::as_str).unwrap_or("127.0.0.1:51822");
    let store = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("controller-registry.tsv");
    let (cert_der, key_der) = load_or_create_cert(store);
    println!("cert-sha256 {}", sha256_hex(&cert_der));
    let signing_seed = Arc::new(load_or_create_signing_seed(store));
    println!("config-pubkey {}", signing_public_key_hex(&signing_seed));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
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
            "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t-\t-\nbranch\tedge-2\tBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\t10.77.0.1\t-\t-\n",
        )
        .unwrap();
        let _ = Registry::load(path.to_str().unwrap());
    }

    #[test]
    fn console_status_empty_registry_is_honest() {
        let json = console_status_json(None).unwrap();
        assert!(json.contains("\"edges\":[]"), "{json}");
        assert!(json.contains("\"config_version\":0"), "{json}");
    }

    #[test]
    fn console_status_never_leaks_keys_or_codes() {
        let store = "hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t203.0.113.10:51820\tabc123\n#codes\nhub\tedge-2\tdeadbeef\t9999999999\n#config-version\n7\n";
        let json = console_status_json(Some(store)).unwrap();
        assert!(json.contains("\"site\":\"hub\""), "{json}");
        assert!(json.contains("\"overlay_ip\":\"10.77.0.1\""), "{json}");
        assert!(json.contains("\"config_version\":7"), "{json}");
        assert!(!json.contains("AAAAAAAA"), "khoá công khai bị lộ: {json}");
        assert!(!json.contains("deadbeef"), "băm mã bị lộ: {json}");
        assert!(!json.contains("abc123"), "vân tay bị lộ: {json}");
        assert!(!json.contains("203.0.113.10"), "endpoint bị lộ: {json}");
    }

    #[test]
    fn console_html_has_login_demo_and_no_secrets() {
        let html = CONSOLE_HTML;
        assert!(html.contains("DEMO"), "thiếu nhãn DEMO");
        assert!(html.contains("Đăng nhập"), "thiếu màn đăng nhập");
        assert!(
            html.contains("Chưa có site thật"),
            "thiếu trạng thái trống thật"
        );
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
            secure_cookie_env: false,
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
    fn bounded_line_accepts_normal_line() {
        let mut reader = std::io::BufReader::new(&b"PING\n"[..]);
        assert_eq!(
            read_bounded_line(&mut reader, 8192).unwrap().as_deref(),
            Some("PING\n")
        );
    }
}
