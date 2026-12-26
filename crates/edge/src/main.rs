//! Edge agent tại chi nhánh.
//!
//! Lệnh hiện có (giai đoạn 1 — đo và chọn đường trong lab):
//! - `sdwan-edge echo <addr>` — máy chủ echo UDP để đầu kia đo đường.
//! - `sdwan-edge probe <addr> [count]` — gửi gói đo, in latency/jitter/loss.
//! - `sdwan-edge simulate` — mô phỏng hai đường, một đường chết giữa chừng,
//!   in quyết định chọn đường của sdwan-core theo từng nhịp đo.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use sdwan_core::{
    accepts_version, render_wireguard_config, EdgeRecord, MetricsSmoother, Path, PathMetrics,
    PathSelector, SignedConfig, SlaProfile,
};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("echo") => echo(args.get(2).map(String::as_str).unwrap_or("0.0.0.0:51821")),
        Some("probe") => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:51821");
            let count: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(20);
            probe(addr, count);
        }
        Some("simulate") => simulate(),
        Some("enroll") => {
            // enroll <controller> <cert-sha256> <site> <edge> <public_key> <identity_cert> <identity_key> [endpoint]
            // Mã một lần đọc từ biến môi trường SDWAN_ENROLL_CODE, không qua argv.
            let (Some(ctrl), Some(pin), Some(site), Some(edge), Some(key), Some(cert), Some(ikey)) = (
                args.get(2),
                args.get(3),
                args.get(4),
                args.get(5),
                args.get(6),
                args.get(7),
                args.get(8),
            ) else {
                eprintln!("dùng: SDWAN_ENROLL_CODE=... enroll <controller> <cert-sha256> <site> <edge> <public_key> <identity_cert> <identity_key> [endpoint]");
                std::process::exit(2);
            };
            let code = std::env::var("SDWAN_ENROLL_CODE").unwrap_or_else(|_| {
                eprintln!("thiếu SDWAN_ENROLL_CODE");
                std::process::exit(2);
            });
            let endpoint = args.get(9).map(String::as_str);
            enroll(ctrl, pin, site, edge, key, &code, cert, ikey, endpoint);
        }
        Some("wg-config") => {
            // wg-config <controller> <cert-sha256> <site> <edge> <private_key_file> <identity_cert> <identity_key>
            // Khoá riêng đọc từ file tại máy edge, không gửi đi đâu.
            let (
                Some(ctrl),
                Some(pin),
                Some(site),
                Some(edge),
                Some(key_file),
                Some(cert),
                Some(ikey),
            ) = (
                args.get(2),
                args.get(3),
                args.get(4),
                args.get(5),
                args.get(6),
                args.get(7),
                args.get(8),
            )
            else {
                eprintln!(
                    "dùng: wg-config <controller> <cert-sha256> <site> <edge> <private_key_file> <identity_cert> <identity_key>"
                );
                std::process::exit(2);
            };
            wg_config(ctrl, pin, site, edge, key_file, cert, ikey);
        }
        Some("wg-pubkey") => {
            let Some(key_file) = args.get(2) else {
                eprintln!("dùng: wg-pubkey <private_key_file>");
                std::process::exit(2);
            };
            match derive_public_key(key_file) {
                Some(pubkey) => println!("{pubkey}"),
                None => {
                    eprintln!("ERR khoá riêng không hợp lệ");
                    std::process::exit(1);
                }
            }
        }
        Some("fetch-config") => {
            // fetch-config <controller> <pin> <site> <edge> <identity_cert> <identity_key>
            let (Some(ctrl), Some(pin), Some(site), Some(edge), Some(cert), Some(ikey)) = (
                args.get(2),
                args.get(3),
                args.get(4),
                args.get(5),
                args.get(6),
                args.get(7),
            ) else {
                eprintln!("dùng: fetch-config <controller> <cert-sha256> <site> <edge> <identity_cert> <identity_key>");
                std::process::exit(2);
            };
            for line in controller_command(ctrl, pin, cert, ikey, &format!("CONFIG {site} {edge}"))
            {
                println!("{line}");
            }
        }
        Some("apply-config") => {
            // apply-config <controller> <pin> <site> <edge> <cert> <key> <config_pubkey_hex> <state_dir> <wg_private_key_file>
            let a: Vec<Option<&String>> = (2..=10).map(|i| args.get(i)).collect();
            let [Some(ctrl), Some(pin), Some(site), Some(edge), Some(cert), Some(ikey), Some(pubkey), Some(state), Some(wgkey)] =
                a[..]
            else {
                eprintln!("dùng: apply-config <controller> <cert-sha256> <site> <edge> <identity_cert> <identity_key> <config_pubkey_hex> <state_dir> <wg_private_key_file>");
                std::process::exit(2);
            };
            let lines = controller_command(ctrl, pin, cert, ikey, &format!("CONFIG {site} {edge}"));
            apply_bundle(&lines, site, edge, pubkey, state, wgkey);
        }
        Some("apply-config-file") => {
            // apply-config-file <file> <site> <edge> <config_pubkey_hex> <state_dir> <wg_private_key_file>
            let a: Vec<Option<&String>> = (2..=7).map(|i| args.get(i)).collect();
            let [Some(file), Some(site), Some(edge), Some(pubkey), Some(state), Some(wgkey)] =
                a[..]
            else {
                eprintln!("dùng: apply-config-file <file> <site> <edge> <config_pubkey_hex> <state_dir> <wg_private_key_file>");
                std::process::exit(2);
            };
            let text = std::fs::read_to_string(file).unwrap_or_else(|e| {
                eprintln!("ERR không đọc được gói cấu hình: {e}");
                std::process::exit(1);
            });
            let lines: Vec<String> = text.lines().map(str::to_string).collect();
            apply_bundle(&lines, site, edge, pubkey, state, wgkey);
        }
        Some("rollback") => {
            // rollback ... <site> <edge> <config_pubkey_hex> <wg_private_key_file>
            // Khôi phục bản trước sau khi kiểm chữ ký + health-check; mốc
            // chống hạ cấp không đổi.
            let a: Vec<Option<&String>> = (2..=6).map(|i| args.get(i)).collect();
            let [Some(state), Some(site), Some(edge), Some(pubkey), Some(wgkey)] = a[..] else {
                eprintln!(
                    "dùng: rollback ... <site> <edge> <config_pubkey_hex> <wg_private_key_file>"
                );
                std::process::exit(2);
            };
            rollback(state, site, edge, pubkey, wgkey);
        }
        _ => {
            eprintln!("sdwan-edge {} — lệnh: echo <addr> | probe <addr> [count] | simulate | enroll ... | wg-config ... | fetch-config ... | apply-config ... | apply-config-file ... | rollback ...", env!("CARGO_PKG_VERSION"));
            std::process::exit(2);
        }
    }
}

fn echo(addr: &str) {
    let socket = UdpSocket::bind(addr).expect("bind echo");
    println!("echo listening on {addr}");
    let mut buf = [0u8; 2048];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let _ = socket.send_to(&buf[..n], peer);
            }
            Err(e) => eprintln!("echo recv error: {e}"),
        }
    }
}

/// Đo một đường bằng gói echo UDP có số thứ tự; trả số đo đã làm mượt.
fn probe(addr: &str, count: u32) {
    let socket = UdpSocket::bind("0.0.0.0:0").expect("bind probe");
    socket.connect(addr).expect("connect probe");
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("timeout");

    let mut rtts: Vec<f64> = Vec::new();
    let mut sent = 0u32;
    for seq in 0..count {
        let payload = seq.to_be_bytes();
        let start = Instant::now();
        if socket.send(&payload).is_err() {
            continue;
        }
        sent += 1;
        let mut buf = [0u8; 64];
        if let Ok(n) = socket.recv(&mut buf) {
            if n >= 4 && buf[..4] == payload {
                rtts.push(start.elapsed().as_secs_f64() * 1000.0);
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let received = rtts.len() as u32;
    let loss = if sent == 0 {
        1.0
    } else {
        1.0 - f64::from(received) / f64::from(sent)
    };
    let mean = if rtts.is_empty() {
        f64::NAN
    } else {
        rtts.iter().sum::<f64>() / rtts.len() as f64
    };
    let jitter = if rtts.len() < 2 {
        0.0
    } else {
        rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (rtts.len() - 1) as f64
    };
    println!(
        "probe {addr}: sent={sent} received={received} loss={:.1}% rtt_mean={mean:.2}ms jitter={jitter:.2}ms",
        loss * 100.0
    );
}

/// Mô phỏng xác định: đường A tốt rồi chết ở nhịp 6, đường B ổn định.
/// In đường được chọn từng nhịp để kiểm chứng failover bằng mắt và test.
fn simulate() {
    let mut selector = PathSelector::default();
    let mut smooth_a = MetricsSmoother::new(0.4);
    let mut smooth_b = MetricsSmoother::new(0.4);
    for tick in 0..12 {
        let a_raw = PathMetrics {
            latency_ms: 30.0 + f64::from(tick % 3) * 4.0,
            jitter_ms: 5.0,
            loss_ratio: 0.0,
            available_mbps: 80.0,
            up: tick < 6,
        };
        let b_raw = PathMetrics {
            latency_ms: 85.0,
            jitter_ms: 12.0,
            loss_ratio: 0.002,
            available_mbps: 40.0,
            up: true,
        };
        let paths = vec![
            Path {
                id: "wan-a".to_string(),
                metrics: smooth_a.update(a_raw),
                cost_weight: 0.0,
            },
            Path {
                id: "wan-b".to_string(),
                metrics: smooth_b.update(b_raw),
                cost_weight: 1.0,
            },
        ];
        let chosen = selector
            .update(&paths, &SlaProfile::REALTIME)
            .unwrap_or_else(|| "none".to_string());
        println!("tick {tick:2}: wan-a up={} -> chọn {chosen}", a_raw.up);
    }
}

/// Bộ xác minh ghim vân tay SHA-256 của chứng chỉ controller.
/// Vân tay nhận qua kênh tin cậy (quản trị viên đọc từ controller),
/// không tin chứng chỉ tự ký nào khác.
#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256_hex: String,
}

#[allow(deprecated)] // ring provider: chưa dùng hậu lượng tử ở giai đoạn lab
impl rustls::client::danger::ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(end_entity.as_ref());
        let actual: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if actual.eq_ignore_ascii_case(&self.expected_sha256_hex) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "cert fingerprint mismatch — refusing controller".to_string(),
            ))
        }
    }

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

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn load_or_create_identity(cert_path: &str, key_path: &str) -> (Vec<u8>, Vec<u8>) {
    match (std::fs::read(cert_path), std::fs::read(key_path)) {
        (Ok(cert), Ok(key)) => return (cert, key),
        (Err(_), Err(_)) => {}
        _ => panic!("chỉ còn một nửa cặp danh tính edge — dừng để tránh mất danh tính đã đăng ký"),
    }
    let certified = rcgen::generate_simple_self_signed(vec!["sdwan-edge".to_string()])
        .expect("generate edge identity");
    let cert_der = certified.cert.der().to_vec();
    let key_der = certified.key_pair.serialize_der();
    std::fs::write(cert_path, &cert_der).expect("write identity cert");
    std::fs::write(key_path, &key_der).expect("write identity key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
    }
    (cert_der, key_der)
}

#[allow(deprecated)]
fn controller_command(
    ctrl: &str,
    pin_sha256_hex: &str,
    identity_cert: &str,
    identity_key: &str,
    command: &str,
) -> Vec<String> {
    let tcp = TcpStream::connect(ctrl).expect("connect controller");
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));
    let (cert_der, key_der) = load_or_create_identity(identity_cert, identity_key);
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .dangerous()
    .with_custom_certificate_verifier(std::sync::Arc::new(PinnedCertVerifier {
        expected_sha256_hex: pin_sha256_hex.to_string(),
    }))
    .with_client_auth_cert(
        vec![rustls::pki_types::CertificateDer::from(cert_der)],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
    )
    .expect("client auth cert");
    let server_name =
        rustls::pki_types::ServerName::try_from("sdwan-controller").expect("server name");
    let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
        .expect("tls client");
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    stream
        .write_all(format!("{command}\n").as_bytes())
        .expect("send command");
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
        if lines.len() > 10_000 {
            break;
        }
        let mut buf = Vec::new();
        match reader.by_ref().take(8193).read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) if buf.len() > 8192 => break,
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf).into_owned();
        match Ok::<usize, std::io::Error>(line.len()) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let line = line.trim_end().to_string();
                let done = line == "END" || line.starts_with("OK ") || line.starts_with("ERR");
                lines.push(line);
                if done {
                    break;
                }
            }
        }
    }
    lines
}

#[allow(clippy::too_many_arguments)]
fn enroll(
    ctrl: &str,
    pin: &str,
    site: &str,
    edge: &str,
    public_key: &str,
    code: &str,
    identity_cert: &str,
    identity_key: &str,
    endpoint: Option<&str>,
) {
    let cmd = match endpoint {
        Some(ep) => format!("ENROLL {site} {edge} {public_key} {code} {ep}"),
        None => format!("ENROLL {site} {edge} {public_key} {code}"),
    };
    let lines = controller_command(ctrl, pin, identity_cert, identity_key, &cmd);
    for line in &lines {
        println!("{line}");
    }
    if !lines.iter().any(|l| l.starts_with("OK ")) {
        std::process::exit(1);
    }
}

fn wg_config(
    ctrl: &str,
    pin: &str,
    site: &str,
    edge: &str,
    private_key_file: &str,
    identity_cert: &str,
    identity_key: &str,
) {
    let private_key = std::fs::read_to_string(private_key_file)
        .expect("read private key file")
        .trim()
        .to_string();
    let mut peers: Vec<EdgeRecord> = Vec::new();
    for line in controller_command(
        ctrl,
        pin,
        identity_cert,
        identity_key,
        &format!("PEERS {site} {edge}"),
    ) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() == 6 && f[0] == "PEER" {
            peers.push(EdgeRecord {
                site: f[1].to_string(),
                edge: f[2].to_string(),
                public_key: f[3].to_string(),
                overlay_ip: f[4].to_string(),
                endpoint: if f[5] == "-" {
                    None
                } else {
                    Some(f[5].to_string())
                },
                cert_fingerprint: None,
            });
        }
    }
    let Some(me) = peers
        .iter()
        .find(|p| p.site == site && p.edge == edge)
        .cloned()
    else {
        eprintln!("ERR edge chưa đăng ký hoặc không xác thực được với controller");
        std::process::exit(1);
    };
    print!(
        "{}",
        render_wireguard_config(&me, &peers, &private_key, 51820)
    );
}

/// Ghi nguyên tử một file: tmp duy nhất (pid) tạo mới quyền 0600, không đi
/// theo symlink có sẵn, fsync + rename + sync thư mục.
fn write_atomic(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Khoá độc quyền giao dịch state: áp/rollback đồng thời bị tuần tự hoá.
fn state_lock(dir: &std::path::Path) -> std::io::Result<std::fs::File> {
    use fs2::FileExt;
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(".lock"))?;
    file.lock_exclusive()?;
    Ok(file)
}

/// Phân tích + kiểm chữ ký một gói thô. Đúng một SIGNATURE ngay trước END
/// ở cuối, không nội dung sau END.
fn verified_bundle(
    lines: &[String],
    site: &str,
    edge: &str,
    pinned_pubkey_hex: &str,
) -> Result<SignedConfig, String> {
    let Some(end_pos) = lines.iter().position(|l| l == "END") else {
        return Err("gói cấu hình thiếu END".to_string());
    };
    if end_pos != lines.len() - 1 {
        return Err("nội dung thừa sau END".to_string());
    }
    if end_pos == 0 {
        return Err("gói cấu hình rỗng".to_string());
    }
    let sig_line = &lines[end_pos - 1];
    let Some(signature) = sig_line.strip_prefix("SIGNATURE ") else {
        return Err("gói cấu hình thiếu chữ ký".to_string());
    };
    if lines[..end_pos - 1]
        .iter()
        .any(|l| l.starts_with("SIGNATURE ") || l == "END")
    {
        return Err("gói cấu hình có dòng thừa".to_string());
    }
    let cfg = SignedConfig::parse(&lines[..end_pos - 1])
        .ok_or_else(|| "gói cấu hình không parse được".to_string())?;
    if cfg.site != site || cfg.edge != edge {
        return Err("gói cấu hình không dành cho edge này".to_string());
    }
    if !cfg.verify(pinned_pubkey_hex, signature.trim()) {
        return Err("chữ ký cấu hình không khớp khoá đã ghim".to_string());
    }
    Ok(cfg)
}

/// Kiểm tra sức khoẻ mức file (móc rõ ràng): toàn bộ PEER/CLASS hợp lệ,
/// không trùng peer/IP, có chính edge này, khoá riêng đúng định dạng và
/// sinh được cấu hình overlay. Chưa phải đo lưu lượng thật.
/// SDWAN_HEALTH_FAIL=1 mô phỏng thất bại cho lab.
fn health_check(cfg: &SignedConfig, wg_private_key_file: &str) -> bool {
    if std::env::var("SDWAN_HEALTH_FAIL").as_deref() == Ok("1") {
        return false;
    }
    let mut peers: Vec<EdgeRecord> = Vec::new();
    let mut classes: Vec<&str> = Vec::new();
    for line in &cfg.lines {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["CLASS", name, ..] => classes.push(name),
            ["PEER", s, e, key, ip, ep] => {
                if peers.iter().any(|p: &EdgeRecord| {
                    (&p.site, &p.edge) == (&s.to_string(), &e.to_string()) || p.overlay_ip == *ip
                }) {
                    return false;
                }
                peers.push(EdgeRecord {
                    site: s.to_string(),
                    edge: e.to_string(),
                    public_key: key.to_string(),
                    overlay_ip: ip.to_string(),
                    endpoint: if *ep == "-" {
                        None
                    } else {
                        Some(ep.to_string())
                    },
                    cert_fingerprint: None,
                });
            }
            _ => return false,
        }
    }
    classes.sort_unstable();
    if classes != ["bulk", "business", "realtime"] {
        return false;
    }
    let Some(me) = peers
        .iter()
        .find(|p| p.site == cfg.site && p.edge == cfg.edge)
    else {
        return false;
    };
    let Ok(private_key) = std::fs::read_to_string(wg_private_key_file) else {
        return false;
    };
    if !sdwan_core::valid_wireguard_public_key(private_key.trim()) {
        return false;
    }
    // Khoá riêng phải khớp public key của chính edge trong gói.
    if derive_public_key(wg_private_key_file).as_deref() != Some(me.public_key.as_str()) {
        return false;
    }
    let rendered = render_wireguard_config(me, &peers, private_key.trim(), 51820);
    rendered.contains("[Interface]")
}

/// Mốc chống hạ cấp fail-closed: thư mục trống hẳn = 0; đã có bundle mà
/// mốc thiếu/hỏng = từ chối, không reset về 0.
fn read_highest(dir: &std::path::Path) -> Result<u64, String> {
    let highest_path = dir.join("highest.version");
    match std::fs::read_to_string(&highest_path) {
        Ok(text) => text
            .trim()
            .parse::<u64>()
            .map_err(|_| "mốc phiên bản hỏng — từ chối áp (fail-closed)".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if dir.join("current.bundle").exists() || dir.join("previous.bundle").exists() {
                Err("thiếu mốc phiên bản nhưng đã có cấu hình — từ chối áp".to_string())
            } else {
                Ok(0)
            }
        }
        Err(e) => Err(format!("đọc mốc phiên bản: {e}")),
    }
}

/// Áp gói cấu hình đã ký theo giao dịch hai pha:
/// pending.bundle (journal) -> health-check -> commit current+highest.
/// Crash để lại pending chưa xác nhận: lần áp/rollback sau tự gỡ pending,
/// bản đang chạy không đổi. Mốc cao nhất không bao giờ hạ.
fn apply_bundle(
    lines: &[String],
    site: &str,
    edge: &str,
    pinned_pubkey_hex: &str,
    state_dir: &str,
    wg_private_key_file: &str,
) {
    let fail = |msg: &str| -> ! {
        eprintln!("ERR {msg}");
        std::process::exit(1);
    };
    let cfg = verified_bundle(lines, site, edge, pinned_pubkey_hex).unwrap_or_else(|e| fail(&e));
    let dir = std::path::Path::new(state_dir);
    let _lock = state_lock(dir).unwrap_or_else(|e| fail(&format!("khoá state: {e}")));
    // Recovery: pending dở dang từ lần crash trước bị gỡ, không commit.
    let pending_path = dir.join("pending.bundle");
    if pending_path.exists() {
        let _ = std::fs::remove_file(&pending_path);
        eprintln!("WARN đã gỡ gói pending chưa xác nhận từ lần áp dở dang");
    }
    // Đối chiếu bất biến sau crash giữa commit: mốc không thấp hơn bản
    // đang chạy/bản trước, và ghi bền mốc đã sửa trước mọi việc khác.
    let highest = reconcile_highest(dir).unwrap_or_else(|e| fail(&e));
    if !accepts_version(cfg.version, highest) {
        fail(&format!(
            "hạ cấp bị từ chối: phiên bản {} <= mốc {}",
            cfg.version, highest
        ));
    }
    // Lưu dạng chuẩn hoá đã verify + chữ ký, không lưu gói thô.
    let signature = lines[lines.len() - 2]
        .trim_start_matches("SIGNATURE ")
        .trim();
    let bundle_text = format!(
        "{}SIGNATURE {signature}\nEND\n",
        cfg.canonical()
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    );
    write_atomic(&pending_path, &bundle_text)
        .unwrap_or_else(|e| fail(&format!("ghi pending: {e}")));
    if !health_check(&cfg, wg_private_key_file) {
        // Ghi mốc TRƯỚC khi gỡ pending, lỗi phải báo ra: gói xấu không
        // được phát lại kể cả khi crash đúng khe này.
        if let Err(e) = write_atomic(&dir.join("highest.version"), &format!("{}\n", cfg.version)) {
            fail(&format!("ghi mốc sau health-check thất bại: {e}"));
        }
        let _ = std::fs::remove_file(&pending_path);
        eprintln!("ERR health-check thất bại: giữ nguyên bản đang chạy, đã rollback giao dịch");
        std::process::exit(1);
    }
    let current_path = dir.join("current.bundle");
    let previous_path = dir.join("previous.bundle");
    match std::fs::read_to_string(&current_path) {
        Ok(old) => write_atomic(&previous_path, &old)
            .unwrap_or_else(|e| fail(&format!("lưu bản trước: {e}"))),
        Err(_) => {
            let _ = std::fs::remove_file(&previous_path);
        }
    }
    // Mốc ghi trước current (fail-closed): crash giữa chừng kẹt bản cũ
    // nhưng không bao giờ hạ cấp được; fetch phiên bản mới là thoát.
    write_atomic(&dir.join("highest.version"), &format!("{}\n", cfg.version))
        .unwrap_or_else(|e| fail(&format!("ghi mốc phiên bản: {e}")));
    write_atomic(&current_path, &bundle_text)
        .unwrap_or_else(|e| fail(&format!("áp cấu hình: {e}")));
    let _ = std::fs::remove_file(&pending_path);
    println!("OK applied version {}", cfg.version);
}

/// Rollback thủ công: kiểm chữ ký + người nhận + health-check bản trước
/// như một lần áp bình thường, trừ việc mốc chống hạ cấp không đổi.
fn rollback(
    state_dir: &str,
    site: &str,
    edge: &str,
    pinned_pubkey_hex: &str,
    wg_private_key_file: &str,
) {
    let dir = std::path::Path::new(state_dir);
    let _lock = match state_lock(dir) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("ERR khoá state: {e}");
            std::process::exit(1);
        }
    };
    let pending_path = dir.join("pending.bundle");
    if pending_path.exists() {
        let _ = std::fs::remove_file(&pending_path);
    }
    let highest = match reconcile_highest(dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERR {e}");
            std::process::exit(1);
        }
    };
    let previous_path = dir.join("previous.bundle");
    let Ok(prev) = std::fs::read_to_string(&previous_path) else {
        eprintln!("ERR không có bản trước để rollback");
        std::process::exit(1);
    };
    let lines: Vec<String> = prev.lines().map(str::to_string).collect();
    let cfg = match verified_bundle(&lines, site, edge, pinned_pubkey_hex) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("ERR rollback bị từ chối: {e}");
            std::process::exit(1);
        }
    };
    let current_version = std::fs::read_to_string(dir.join("current.bundle"))
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|l| l.strip_prefix("version "))
                .and_then(|v| v.trim().parse::<u64>().ok())
        });
    if cfg.version > highest
        || current_version
            .map(|cur| cfg.version >= cur)
            .unwrap_or(false)
    {
        eprintln!(
            "ERR rollback bị từ chối: phiên bản bản trước không hợp lệ so với mốc/bản đang chạy"
        );
        std::process::exit(1);
    }
    if !health_check(&cfg, wg_private_key_file) {
        eprintln!("ERR rollback bị từ chối: health-check bản trước thất bại");
        std::process::exit(1);
    }
    if let Err(e) = write_atomic(&dir.join("current.bundle"), &prev) {
        eprintln!("ERR rollback: {e}");
        std::process::exit(1);
    }
    println!("OK rolled-back version {}", cfg.version);
}

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let mut acc: u32 = 0;
        for &c in chunk {
            acc = (acc << 6) | if c == b'=' { 0 } else { val(c)? };
        }
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

fn b64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut acc: u32 = 0;
        for &b in chunk {
            acc = (acc << 8) | u32::from(b);
        }
        acc <<= 8 * (3 - chunk.len());
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((acc >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Suy khoá công khai overlay từ file khoá riêng (X25519 chuẩn).
fn derive_public_key(private_key_file: &str) -> Option<String> {
    let text = std::fs::read_to_string(private_key_file).ok()?;
    let raw = b64_decode(text.trim())?;
    let secret: [u8; 32] = raw.try_into().ok()?;
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret));
    Some(b64_encode(public.as_bytes()))
}

/// Mốc hiệu dụng = max(mốc đã ghi, phiên bản current, phiên bản previous);
/// nếu phải nâng thì ghi bền ngay. Đóng cửa sổ crash giữa commit.
fn reconcile_highest(dir: &std::path::Path) -> Result<u64, String> {
    let recorded = read_highest(dir)?;
    let mut effective = recorded;
    for name in ["current.bundle", "previous.bundle"] {
        if let Ok(text) = std::fs::read_to_string(dir.join(name)) {
            if let Some(v) = text
                .lines()
                .find_map(|l| l.strip_prefix("version "))
                .and_then(|v| v.trim().parse::<u64>().ok())
            {
                effective = effective.max(v);
            }
        }
    }
    if effective > recorded {
        write_atomic(&dir.join("highest.version"), &format!("{effective}\n"))
            .map_err(|e| format!("sửa mốc phiên bản: {e}"))?;
    }
    Ok(effective)
}
