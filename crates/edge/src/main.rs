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
    render_wireguard_config, EdgeRecord, MetricsSmoother, Path, PathMetrics, PathSelector,
    SlaProfile,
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
        _ => {
            eprintln!("sdwan-edge {} — lệnh: echo <addr> | probe <addr> [count] | simulate | enroll ... | wg-config ...", env!("CARGO_PKG_VERSION"));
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
