//! Edge agent tại chi nhánh.
//!
//! Lệnh hiện có (giai đoạn 1 — đo và chọn đường trong lab):
//! - `sdwan-edge echo <addr>` — máy chủ echo UDP để đầu kia đo đường.
//! - `sdwan-edge probe <addr> [count]` — gửi gói đo, in latency/jitter/loss.
//! - `sdwan-edge simulate` — mô phỏng hai đường, một đường chết giữa chừng,
//!   in quyết định chọn đường của sdwan-core theo từng nhịp đo.
//! - `sdwan-edge qos-script <iface> <mbit>` — in script tc HTB 3 lớp để
//!   xét duyệt (không tự chạy, không chạm mạng thật).
//! - `sdwan-edge classify <udp|tcp> <port>` — phân loại ứng dụng 3 lớp.
//! - `sdwan-edge health <age_s|none> <rx_delta> <tx_delta>` — sức khoẻ
//!   tunnel; exit 0 khi healthy, khác 0 khi degraded/down.
//! - `apply-config`/`apply-config-file`/`rollback`: gói ký số có thể chứa
//!   mạng site (dòng SITE: LAN/MTU/DNS từng site); health-check ngữ nghĩa
//!   (subnet/chồng lấn/AllowedIPs/peer khớp) qua trước khi commit, bản
//!   dựng WireGuard đầy đủ ghi ở `<state_dir>/wg0.conf` (0600). Gói cũ
//!   không SITE vẫn áp dạng overlay. Health fail = giữ nguyên bản đang
//!   chạy lẫn wg0.conf.
//! - `report ...` — edge tự báo số đo đường (REPORT, nguồn edge-reported).
//! - `measure <controller> <cert-sha256> <site> <edge> <identity_cert>
//!   <identity_key>` — controller tự đo kênh điều khiển: edge chỉ trả
//!   lời thử thách ECHO nonce trên kết nối mTLS đã ghim chứng chỉ mà
//!   chính nó mở (tối đa 20 thử thách, nonce cố định 32 hex, không
//!   phản xạ payload tuỳ ý), controller bấm giờ và ghi nguồn
//!   controller-measured.
//! - `render-config-file <file> <site> <edge> <pubkey> <wgkey>` — kiểm chữ
//!   ký + health ngữ nghĩa rồi in cấu hình WireGuard, không đổi trạng thái.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use sdwan_core::{
    accepts_version, classify_app, evaluate_tunnel_health, parse_site_line, render_qos_tc_script,
    render_wireguard_with_site_networks, rotation_statement, valid_signing_public_key_hex,
    verify_bytes_strict, AppProtocol, EdgeRecord, MetricsSmoother, Path, PathMetrics, PathSelector,
    SignedConfig, SiteNetwork, SlaProfile, TrafficClass, TrustAnchor, TunnelHealth,
};

/// Trần kích thước gói cấu hình đọc từ file/state (chống cạn bộ nhớ).
const MAX_BUNDLE_BYTES: u64 = 256 * 1024;

/// Đọc file văn bản có trần kích thước; vượt trần là lỗi rõ ràng.
fn read_bounded_bytes(path: &std::path::Path, max: u64) -> std::io::Result<Vec<u8>> {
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

fn read_bounded_text(path: &std::path::Path, max: u64) -> std::io::Result<String> {
    String::from_utf8(read_bounded_bytes(path, max)?)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("echo") => echo(args.get(2).map(String::as_str).unwrap_or("0.0.0.0:51821")),
        Some("probe") => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:51821");
            let count: u32 = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .unwrap_or(20)
                .min(10_000);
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
        Some("report") => {
            // report <controller> <cert-sha256> <site> <edge> <identity_cert>
            //   <identity_key> <rtt_ms> <loss_x10> [jitter_x10|-] [path]
            // Báo số đo đường để console cảnh báo + lịch sử SLA.
            let (
                Some(ctrl),
                Some(pin),
                Some(site),
                Some(edge),
                Some(cert),
                Some(ikey),
                Some(rtt),
                Some(loss),
            ) = (
                args.get(2),
                args.get(3),
                args.get(4),
                args.get(5),
                args.get(6),
                args.get(7),
                args.get(8),
                args.get(9),
            )
            else {
                eprintln!("dùng: report <controller> <cert-sha256> <site> <edge> <identity_cert> <identity_key> <rtt_ms> <loss_x10> [jitter_x10|-] [path]");
                std::process::exit(2);
            };
            let valid = |v: &str, max: u64| parse_strict_u64(v).is_some_and(|n| n <= max);
            let jitter = args.get(10).map(String::as_str).unwrap_or("-");
            let path = args.get(11).map(String::as_str).unwrap_or("-");
            if !valid(rtt, 10_000)
                || !valid(loss, 1_000)
                || !(jitter == "-" || valid(jitter, 10_000))
                || !(path == "-" || sdwan_core::valid_name(path))
            {
                eprintln!(
                    "ERR rtt_ms 0..=10000, loss_x10 0..=1000, jitter_x10 0..=10000 hoặc -, path là tên đường, dạng số chuẩn"
                );
                std::process::exit(2);
            }
            let lines = controller_command(
                ctrl,
                pin,
                cert,
                ikey,
                &format!("REPORT {site} {edge} {rtt} {loss} {jitter} {path}"),
            );
            for line in &lines {
                println!("{line}");
            }
            if !lines.iter().any(|l| l == "OK reported") {
                std::process::exit(1);
            }
        }
        Some("measure") => {
            // measure <controller> <cert-sha256> <site> <edge> <identity_cert> <identity_key>
            let (Some(ctrl), Some(pin), Some(site), Some(edge), Some(cert), Some(ikey)) = (
                args.get(2),
                args.get(3),
                args.get(4),
                args.get(5),
                args.get(6),
                args.get(7),
            ) else {
                eprintln!("dùng: measure <controller> <cert-sha256> <site> <edge> <identity_cert> <identity_key>");
                std::process::exit(2);
            };
            measure(ctrl, pin, site, edge, cert, ikey);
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
            let text = read_bounded_text(std::path::Path::new(file), MAX_BUNDLE_BYTES)
                .unwrap_or_else(|e| {
                    eprintln!("ERR không đọc được gói cấu hình (trần 256 KiB): {e}");
                    std::process::exit(1);
                });
            let lines: Vec<String> = text.lines().map(str::to_string).collect();
            apply_bundle(&lines, site, edge, pubkey, state, wgkey);
        }
        Some("render-config-file") => {
            // render-config-file <file> <site> <edge> <config_pubkey_hex> <wg_private_key_file>
            let a: Vec<Option<&String>> = (2..=6).map(|i| args.get(i)).collect();
            let [Some(file), Some(site), Some(edge), Some(pubkey), Some(wgkey)] = a[..] else {
                eprintln!("dùng: render-config-file <file> <site> <edge> <config_pubkey_hex> <wg_private_key_file>");
                std::process::exit(2);
            };
            let text = read_bounded_text(std::path::Path::new(file), MAX_BUNDLE_BYTES)
                .unwrap_or_else(|e| {
                    eprintln!("ERR không đọc được gói cấu hình (trần 256 KiB): {e}");
                    std::process::exit(1);
                });
            let lines: Vec<String> = text.lines().map(str::to_string).collect();
            render_config_file(&lines, site, edge, pubkey, wgkey);
        }
        Some("trust-anchor") => {
            // trust-anchor <state_dir> <config_pubkey_hex> — ghim neo tin
            // cậy ban đầu (chỉ khi chưa có; đã có thì in trạng thái).
            let (Some(state), Some(pubkey)) = (args.get(2), args.get(3)) else {
                eprintln!("dùng: trust-anchor <state_dir> <config_pubkey_hex>");
                std::process::exit(2);
            };
            trust_anchor_pin(state, pubkey);
        }
        Some("trust-status") => {
            let Some(state) = args.get(2) else {
                eprintln!("dùng: trust-status <state_dir>");
                std::process::exit(2);
            };
            trust_status(state);
        }
        Some("trust-rotate") => {
            // trust-rotate <state_dir> <rotation_file> — nhận khoá ký mới
            // theo tuyên bố do khoá cũ đang active ký.
            let (Some(state), Some(file)) = (args.get(2), args.get(3)) else {
                eprintln!("dùng: trust-rotate <state_dir> <rotation_file>");
                std::process::exit(2);
            };
            trust_rotate(state, file);
        }
        Some("trust-revoke") => {
            // trust-revoke <state_dir> <config_pubkey_hex> — thu hồi khoá
            // qua truy cập file cục bộ (quản trị viên tại thiết bị).
            let (Some(state), Some(pubkey)) = (args.get(2), args.get(3)) else {
                eprintln!("dùng: trust-revoke <state_dir> <config_pubkey_hex>");
                std::process::exit(2);
            };
            trust_revoke(state, pubkey);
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
        Some("qos-script") => {
            // qos-script <iface> <mbit> — chỉ in script, không tự chạy tc.
            let (Some(iface), Some(mbit)) = (args.get(2), args.get(3)) else {
                eprintln!("dùng: qos-script <iface> <mbit>");
                std::process::exit(2);
            };
            if args.len() != 4 {
                eprintln!("dùng: qos-script <iface> <mbit>");
                std::process::exit(2);
            }
            qos_script(iface, mbit);
        }
        Some("classify") => {
            let (Some(proto), Some(port)) = (args.get(2), args.get(3)) else {
                eprintln!("dùng: classify <udp|tcp> <port>");
                std::process::exit(2);
            };
            if args.len() != 4 {
                eprintln!("dùng: classify <udp|tcp> <port>");
                std::process::exit(2);
            }
            classify(proto, port);
        }
        Some("health") => {
            let (Some(age), Some(rx), Some(tx)) = (args.get(2), args.get(3), args.get(4)) else {
                eprintln!("dùng: health <age_s|none> <rx_delta> <tx_delta>");
                std::process::exit(2);
            };
            if args.len() != 5 {
                eprintln!("dùng: health <age_s|none> <rx_delta> <tx_delta>");
                std::process::exit(2);
            }
            health(age, rx, tx);
        }
        _ => {
            eprintln!("sdwan-edge {} — lệnh: echo <addr> | probe <addr> [count] | simulate | qos-script <iface> <mbit> | classify <udp|tcp> <port> | health <age_s|none> <rx_delta> <tx_delta> | enroll ... | report ... | measure ... | wg-config ... | fetch-config ... | apply-config ... | apply-config-file ... | render-config-file ... | rollback ... | trust-anchor ... | trust-rotate ... | trust-revoke ... | trust-status ...", env!("CARGO_PKG_VERSION"));
            std::process::exit(2);
        }
    }
}

fn echo(addr: &str) {
    let socket = UdpSocket::bind(addr).unwrap_or_else(|e| {
        eprintln!("ERR không nghe echo tại {addr}: {e}");
        std::process::exit(1);
    });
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
    socket.connect(addr).unwrap_or_else(|e| {
        eprintln!("ERR không kết nối probe tới {addr}: {e}");
        std::process::exit(1);
    });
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
        let actual: String = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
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
        rustls::crypto::verify_tls12_signature(message, cert, dss, &sdwan_core::TLS_SIG_ALGS)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &sdwan_core::TLS_SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// Ghi file mới quyền cho trước ngay từ lúc tạo (create_new + mode,
/// không cửa sổ umask, không đi theo symlink có sẵn), fsync + sync thư mục.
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
    if let Some(parent) = std::path::Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[allow(deprecated)]
fn load_or_create_identity(cert_path: &str, key_path: &str) -> (Vec<u8>, Vec<u8>) {
    match (
        read_bounded_bytes(std::path::Path::new(cert_path), 64 * 1024),
        read_bounded_bytes(std::path::Path::new(key_path), 64 * 1024),
    ) {
        (Ok(cert), Ok(key)) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Khoá có sẵn quyền rộng hơn 0600: siết lại ngay khi nạp.
                let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
            }
            return (cert, key);
        }
        (Err(e1), Err(e2))
            if e1.kind() == std::io::ErrorKind::NotFound
                && e2.kind() == std::io::ErrorKind::NotFound => {}
        _ => panic!("chỉ còn một nửa cặp danh tính edge — dừng để tránh mất danh tính đã đăng ký"),
    }
    let certified = rcgen::generate_simple_self_signed(vec!["sdwan-edge".to_string()])
        .expect("generate edge identity");
    let cert_der = certified.cert.der().to_vec();
    let key_der = certified.key_pair.serialize_der();
    // Khoá riêng 0600 ngay từ lúc tạo, trước chứng chỉ: crash giữa chừng
    // để lại nửa cặp và lần sau dừng ồn ào.
    write_new_file(key_path, &key_der, 0o600).expect("write identity key 0600");
    write_new_file(cert_path, &cert_der, 0o644).expect("write identity cert");
    (cert_der, key_der)
}

#[allow(deprecated)]
fn connect_controller(
    ctrl: &str,
    pin_sha256_hex: &str,
    identity_cert: &str,
    identity_key: &str,
) -> BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    if !valid_signing_public_key_hex(&pin_sha256_hex.to_ascii_lowercase()) {
        eprintln!("ERR vân tay chứng chỉ controller phải là hex 64 ký tự");
        std::process::exit(2);
    }
    let tcp = TcpStream::connect(ctrl).unwrap_or_else(|e| {
        eprintln!("ERR không kết nối controller {ctrl}: {e}");
        std::process::exit(1);
    });
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));
    let (cert_der, key_der) = load_or_create_identity(identity_cert, identity_key);
    let config = rustls::ClientConfig::builder_with_provider(sdwan_core::tls_provider())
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
    BufReader::new(rustls::StreamOwned::new(conn, tcp))
}

fn controller_command(
    ctrl: &str,
    pin_sha256_hex: &str,
    identity_cert: &str,
    identity_key: &str,
    command: &str,
) -> Vec<String> {
    let mut reader = connect_controller(ctrl, pin_sha256_hex, identity_cert, identity_key);
    reader
        .get_mut()
        .write_all(format!("{command}\n").as_bytes())
        .expect("send command");
    let mut lines = Vec::new();
    let mut total_bytes = 0usize;
    loop {
        // Trần tổng phản hồi: tối đa 4096 dòng / 1 MiB.
        if lines.len() > 4096 || total_bytes > 1024 * 1024 {
            eprintln!("ERR phản hồi controller vượt trần kích thước");
            std::process::exit(1);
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
                total_bytes += line.len();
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

/// Đo độc lập từ controller: gửi MEASURE trên mTLS đã ghim chứng chỉ,
/// rồi chỉ trả lời thử thách `ECHO <seq> <nonce>` đúng dạng chuẩn
/// (seq tăng dần, nonce đúng 32 hex thường, tối đa 20 thử thách) bằng
/// `ECHO-REPLY <seq> <nonce>` cùng kích thước. Không phản xạ nội dung
/// tuỳ ý, không nhận lệnh đo từ nguồn nào khác ngoài kết nối này.
fn measure(ctrl: &str, pin: &str, site: &str, edge: &str, cert: &str, ikey: &str) {
    let mut reader = connect_controller(ctrl, pin, cert, ikey);
    reader
        .get_mut()
        .write_all(format!("MEASURE {site} {edge}\n").as_bytes())
        .expect("send MEASURE");
    let mut challenges = 0u32;
    let mut last_seq: Option<u32> = None;
    loop {
        let mut buf = Vec::new();
        match reader.by_ref().take(1025).read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => {
                eprintln!("ERR controller đóng kết nối khi đang đo");
                std::process::exit(1);
            }
            Ok(_) if buf.len() > 1024 => {
                eprintln!("ERR dòng đo vượt trần kích thước");
                std::process::exit(1);
            }
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf).trim_end().to_string();
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["ECHO", seq, nonce] => {
                challenges += 1;
                let seq_ok = parse_strict_u64(seq).is_some_and(|n| n <= 999);
                let nonce_ok = nonce.len() == 32
                    && nonce
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                let seq_num: u32 = seq.parse().unwrap_or(u32::MAX);
                if challenges > 20
                    || !seq_ok
                    || !nonce_ok
                    || last_seq.is_some_and(|last| seq_num <= last)
                {
                    eprintln!("ERR thử thách đo không hợp lệ");
                    std::process::exit(1);
                }
                last_seq = Some(seq_num);
                reader
                    .get_mut()
                    .write_all(format!("ECHO-REPLY {seq} {nonce}\n").as_bytes())
                    .expect("send ECHO-REPLY");
                let _ = reader.get_mut().flush();
            }
            _ if line.starts_with("OK measured") => {
                println!("{line}");
                return;
            }
            _ if line.starts_with("ERR") => {
                println!("{line}");
                std::process::exit(1);
            }
            _ => {
                eprintln!("ERR phản hồi đo không nhận dạng được");
                std::process::exit(1);
            }
        }
    }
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
    let private_key = read_bounded_text(std::path::Path::new(private_key_file), 4096)
        .expect("read private key file")
        .trim()
        .to_string();
    tighten_key_file(private_key_file);
    let mut peers: Vec<EdgeRecord> = Vec::new();
    let mut networks: Vec<(String, SiteNetwork)> = Vec::new();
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
        } else if f.first() == Some(&"SITE") {
            match parse_site_line(&line) {
                Some(entry) => networks.push(entry),
                None => {
                    eprintln!("ERR mạng site từ controller không hợp lệ: {line}");
                    std::process::exit(1);
                }
            }
        }
    }
    if !peers.iter().any(|p| p.site == site && p.edge == edge) {
        eprintln!("ERR edge chưa đăng ký hoặc không xác thực được với controller");
        std::process::exit(1);
    }
    // Chưa khai mạng site: overlay như cũ. Đã khai: bản dựng site-to-site
    // đầy đủ, thiếu/thừa/chồng LAN bị từ chối thay vì in cấu hình nửa vời.
    match render_wireguard_with_site_networks(site, edge, &peers, &networks, &private_key, 51820) {
        Some(rendered) => print!("{rendered}"),
        None => {
            eprintln!(
                "ERR không dựng được cấu hình: mạng site thiếu/thừa/chồng LAN hoặc peer không khớp"
            );
            std::process::exit(1);
        }
    }
}

/// Ghi nguyên tử một file: tmp duy nhất (pid + nano + đếm) tạo mới quyền
/// 0600, không đi theo symlink có sẵn, fsync + rename + sync thư mục.
/// Tmp sót từ crash không chặn lần ghi sau; lỗi thì dọn tmp.
fn write_atomic(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("tmp{}-{nanos}-{n}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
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
        drop(file);
        std::fs::rename(&tmp, path)?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Siết file khoá riêng overlay về 0600 nếu đang rộng hơn, kèm cảnh báo.
fn tighten_key_file(path: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.permissions().mode() & 0o077 != 0 {
                eprintln!("WARN file khoá riêng {path} quyền rộng hơn 0600, đã siết lại");
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

// ---- Neo tin cậy bền (trust anchor) -------------------------------------
// Sổ khoá công khai ký cấu hình ở <state_dir>/trust-anchor.tsv (0600).
// Lần áp đầu tiên ghim khoá được truyền vào; sau đó khoá truyền vào phải
// khớp trạng thái trong sổ: gói mới chỉ từ khoá active, rollback từ khoá
// active/superseded, khoá revoked bị từ chối mọi trường hợp. Đổi khoá
// phải qua tuyên bố xoay khoá do khoá cũ ký (trust-rotate) hoặc thu hồi
// cục bộ qua truy cập file (trust-revoke) — không đổi lặng lẽ bằng argv.

fn anchor_path(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("trust-anchor.tsv")
}

fn load_anchor(dir: &std::path::Path) -> Result<Option<TrustAnchor>, String> {
    match read_bounded_text(&anchor_path(dir), 64 * 1024) {
        Ok(text) => TrustAnchor::parse(&text)
            .map(Some)
            .ok_or_else(|| "sổ neo tin cậy hỏng — từ chối (fail-closed)".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("đọc sổ neo tin cậy: {e}")),
    }
}

fn save_anchor(dir: &std::path::Path, anchor: &TrustAnchor) -> Result<(), String> {
    write_atomic(&anchor_path(dir), &anchor.render())
        .map_err(|e| format!("ghi sổ neo tin cậy: {e}"))
}

/// Kiểm khoá sắp dùng với sổ neo; chưa có sổ thì ghim khoá này làm neo
/// ban đầu (lần đầu phải nhận khoá qua kênh tin cậy, ghi rõ trong docs).
fn check_anchor(dir: &std::path::Path, pubkey_hex: &str, for_rollback: bool) -> Result<(), String> {
    let pubkey = pubkey_hex.to_ascii_lowercase();
    if !valid_signing_public_key_hex(&pubkey) {
        return Err("khoá công khai ký cấu hình phải là hex 64 ký tự".to_string());
    }
    match load_anchor(dir)? {
        Some(anchor) => {
            let ok = if for_rollback {
                anchor.trusts_for_rollback(&pubkey)
            } else {
                anchor.trusts_for_new(&pubkey)
            };
            if ok {
                Ok(())
            } else {
                Err(format!(
                    "khoá ký {} không được tin cho thao tác này (trạng thái: {}); dùng trust-rotate/trust-status",
                    &pubkey[..16],
                    anchor
                        .status_of(&pubkey)
                        .map(|s| s.as_str())
                        .unwrap_or("không có trong sổ")
                ))
            }
        }
        None => {
            let anchor = TrustAnchor::new_active(&pubkey)
                .ok_or_else(|| "khoá công khai không hợp lệ".to_string())?;
            save_anchor(dir, &anchor)?;
            eprintln!(
                "WARN đã ghim neo tin cậy ban đầu {}…; khoá đầu tiên phải đến từ kênh tin cậy",
                &pubkey[..16]
            );
            Ok(())
        }
    }
}

fn trust_anchor_pin(state_dir: &str, pubkey_hex: &str) {
    let dir = std::path::Path::new(state_dir);
    let _lock = state_lock(dir).unwrap_or_else(|e| {
        eprintln!("ERR khoá state: {e}");
        std::process::exit(1);
    });
    let pubkey = pubkey_hex.to_ascii_lowercase();
    match load_anchor(dir) {
        Ok(Some(anchor)) => {
            if anchor.trusts_for_new(&pubkey) {
                println!("OK neo tin cậy đã ghim khoá này (active)");
            } else {
                eprintln!(
                    "ERR sổ neo đã có khoá khác; đổi khoá phải qua trust-rotate, không ghi đè"
                );
                std::process::exit(1);
            }
        }
        Ok(None) => {
            let Some(anchor) = TrustAnchor::new_active(&pubkey) else {
                eprintln!("ERR khoá công khai phải là hex 64 ký tự");
                std::process::exit(2);
            };
            if let Err(e) = save_anchor(dir, &anchor) {
                eprintln!("ERR {e}");
                std::process::exit(1);
            }
            println!("OK đã ghim neo tin cậy ban đầu {pubkey}");
        }
        Err(e) => {
            eprintln!("ERR {e}");
            std::process::exit(1);
        }
    }
}

fn trust_status(state_dir: &str) {
    let dir = std::path::Path::new(state_dir);
    match load_anchor(dir) {
        Ok(Some(anchor)) => {
            for (key, status) in &anchor.entries {
                println!("{key} {}", status.as_str());
            }
        }
        Ok(None) => println!("chưa ghim neo tin cậy"),
        Err(e) => {
            eprintln!("ERR {e}");
            std::process::exit(1);
        }
    }
}

fn trust_rotate(state_dir: &str, rotation_file: &str) {
    let dir = std::path::Path::new(state_dir);
    let _lock = state_lock(dir).unwrap_or_else(|e| {
        eprintln!("ERR khoá state: {e}");
        std::process::exit(1);
    });
    let fail = |msg: &str| -> ! {
        eprintln!("ERR {msg}");
        std::process::exit(1);
    };
    let text = read_bounded_text(std::path::Path::new(rotation_file), 16 * 1024)
        .unwrap_or_else(|e| fail(&format!("đọc tuyên bố xoay khoá: {e}")));
    let mut old = None;
    let mut new = None;
    let mut kind = None;
    let mut signature = None;
    for line in text.lines() {
        match line.split_once(' ') {
            Some(("old", v)) if old.is_none() => old = Some(v.to_string()),
            Some(("new", v)) if new.is_none() => new = Some(v.to_string()),
            Some(("kind", v)) if kind.is_none() => kind = Some(v.to_string()),
            Some(("SIGNATURE", v)) if signature.is_none() => signature = Some(v.to_string()),
            _ if line == "sdwanlite-signing-rotation-v1" => {}
            _ => fail("tuyên bố xoay khoá có dòng lạ/trùng"),
        }
    }
    let (Some(old), Some(new), Some(kind), Some(signature)) = (old, new, kind, signature) else {
        fail("tuyên bố xoay khoá thiếu trường");
    };
    if kind != "rotate" && kind != "revoke-old" {
        fail("loại xoay khoá không hợp lệ");
    }
    let mut anchor = match load_anchor(dir) {
        Ok(Some(anchor)) => anchor,
        Ok(None) => fail("chưa ghim neo tin cậy; ghim khoá cũ trước bằng trust-anchor"),
        Err(e) => fail(&e),
    };
    if !anchor.trusts_for_new(&old) {
        fail("khoá cũ trong tuyên bố không phải khoá active của sổ neo");
    }
    let statement = rotation_statement(&old, &new, &kind);
    if !verify_bytes_strict(&old, statement.as_bytes(), &signature) {
        fail("chữ ký tuyên bố xoay khoá không khớp khoá cũ");
    }
    if !anchor.apply_rotation(&old, &new) {
        fail("không áp được xoay khoá (khoá mới đã có trong sổ?)");
    }
    if kind == "revoke-old" && !anchor.revoke(&old) {
        fail("không thu hồi được khoá cũ sau xoay");
    }
    if let Err(e) = save_anchor(dir, &anchor) {
        fail(&e);
    }
    println!(
        "OK đã xoay khoá ký: cũ {}… -> mới {}… ({kind})",
        &old[..16],
        &new[..16]
    );
}

fn trust_revoke(state_dir: &str, pubkey_hex: &str) {
    let dir = std::path::Path::new(state_dir);
    let _lock = state_lock(dir).unwrap_or_else(|e| {
        eprintln!("ERR khoá state: {e}");
        std::process::exit(1);
    });
    let pubkey = pubkey_hex.to_ascii_lowercase();
    let mut anchor = match load_anchor(dir) {
        Ok(Some(anchor)) => anchor,
        Ok(None) => {
            eprintln!("ERR chưa ghim neo tin cậy");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("ERR {e}");
            std::process::exit(1);
        }
    };
    if !anchor.revoke(&pubkey) {
        eprintln!(
            "ERR không thu hồi được (khoá không có trong sổ, hoặc là khoá active cuối cùng — xoay sang khoá mới trước)"
        );
        std::process::exit(1);
    }
    if let Err(e) = save_anchor(dir, &anchor) {
        eprintln!("ERR {e}");
        std::process::exit(1);
    }
    println!("OK đã thu hồi khoá ký {}…", &pubkey[..16.min(pubkey.len())]);
}

/// Khoá độc quyền giao dịch state: áp/rollback đồng thời bị tuần tự hoá.
fn state_lock(dir: &std::path::Path) -> std::io::Result<std::fs::File> {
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
    file.lock()?;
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
    if lines.len() > 4101 || lines.iter().any(|l| l.len() > 512) {
        return Err("gói cấu hình vượt trần số dòng/độ dài dòng".to_string());
    }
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

/// Health-check ngữ nghĩa mức file + sinh cấu hình WireGuard đầy đủ:
/// đúng 3 lớp CLASS, peer khớp người nhận, khoá riêng khớp public key
/// của chính edge trong gói, và `SignedConfig::render_wireguard` qua
/// (subnet hợp lệ, LAN không chồng nhau/chồng overlay, SITE đủ/không
/// thừa, AllowedIPs/endpoint/MTU/DNS trong bản dựng đúng gói). Gói cũ
/// không SITE dựng overlay như trước. None = health fail: nơi gọi giữ
/// nguyên bản đang chạy lẫn wg0.conf (rollback giao dịch).
/// Chưa phải đo lưu lượng thật. SDWAN_HEALTH_FAIL=1 mô phỏng thất bại.
fn health_render(cfg: &SignedConfig, wg_private_key_file: &str) -> Option<String> {
    if std::env::var("SDWAN_HEALTH_FAIL").as_deref() == Ok("1") {
        return None;
    }
    let mut classes: Vec<&str> = Vec::new();
    for line in &cfg.lines {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            ["CLASS", name, ..] => classes.push(name),
            ["PEER", ..] | ["SITE", ..] => {}
            _ => return None,
        }
    }
    classes.sort_unstable();
    if classes != ["bulk", "business", "realtime"] {
        return None;
    }
    let peers = cfg.peer_records()?;
    let me = peers
        .iter()
        .find(|p| p.site == cfg.site && p.edge == cfg.edge)?;
    let private_key = read_bounded_text(std::path::Path::new(wg_private_key_file), 4096).ok()?;
    if !sdwan_core::valid_wireguard_public_key(private_key.trim()) {
        return None;
    }
    // Khoá riêng phải khớp public key của chính edge trong gói.
    if derive_public_key(wg_private_key_file).as_deref() != Some(me.public_key.as_str()) {
        return None;
    }
    cfg.render_wireguard(private_key.trim(), 51820)
}

/// Kiểm chữ ký + health ngữ nghĩa một gói trong file rồi in cấu hình
/// WireGuard đầy đủ; không chạm trạng thái đang chạy.
fn render_config_file(
    lines: &[String],
    site: &str,
    edge: &str,
    pinned_pubkey_hex: &str,
    wg_private_key_file: &str,
) {
    let cfg = verified_bundle(lines, site, edge, pinned_pubkey_hex).unwrap_or_else(|e| {
        eprintln!("ERR {e}");
        std::process::exit(1);
    });
    match health_render(&cfg, wg_private_key_file) {
        Some(rendered) => print!("{rendered}"),
        None => {
            eprintln!("ERR health-check ngữ nghĩa thất bại: mạng site/peer không khớp, không sinh cấu hình");
            std::process::exit(1);
        }
    }
}

/// Mốc chống hạ cấp fail-closed: thư mục trống hẳn = 0; đã có bundle mà
/// mốc thiếu/hỏng = từ chối, không reset về 0.
fn read_highest(dir: &std::path::Path) -> Result<u64, String> {
    let highest_path = dir.join("highest.version");
    match read_bounded_text(&highest_path, 64) {
        Ok(text) => {
            let raw = text.trim();
            if raw.is_empty()
                || !raw.bytes().all(|b| b.is_ascii_digit())
                || (raw.len() > 1 && raw.starts_with('0'))
            {
                return Err("mốc phiên bản hỏng — từ chối áp (fail-closed)".to_string());
            }
            raw.parse::<u64>()
                .map_err(|_| "mốc phiên bản hỏng — từ chối áp (fail-closed)".to_string())
        }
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
    let dir = std::path::Path::new(state_dir);
    let _lock = state_lock(dir).unwrap_or_else(|e| fail(&format!("khoá state: {e}")));
    // Neo tin cậy bền: khoá ký gói mới phải đang active trong sổ neo.
    check_anchor(dir, pinned_pubkey_hex, false).unwrap_or_else(|e| fail(&e));
    let cfg = verified_bundle(lines, site, edge, pinned_pubkey_hex).unwrap_or_else(|e| fail(&e));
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
    let rendered = health_render(&cfg, wg_private_key_file);
    if rendered.is_none() {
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
    match read_bounded_text(&current_path, MAX_BUNDLE_BYTES) {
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
    // Bản dựng WireGuard đầy đủ (chứa khoá riêng: state dir 0700, file
    // 0600 qua write_atomic) ghi trước current: lỗi ghi thì bản đang
    // chạy vẫn là current cũ, mốc đã lên nên fetch bản mới để thoát.
    let rendered = rendered.expect("health_render đã qua ở trên");
    write_atomic(&dir.join("wg0.conf"), &rendered)
        .unwrap_or_else(|e| fail(&format!("ghi wg0.conf: {e}")));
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
    // Rollback chỉ kiểm bằng khoá active/superseded; khoá revoked bị chặn.
    if let Err(e) = check_anchor(dir, pinned_pubkey_hex, true) {
        eprintln!("ERR rollback bị từ chối: {e}");
        std::process::exit(1);
    }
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
    let Ok(prev) = read_bounded_text(&previous_path, MAX_BUNDLE_BYTES) else {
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
    let current_version = read_bounded_text(&dir.join("current.bundle"), MAX_BUNDLE_BYTES)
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
    let Some(rendered) = health_render(&cfg, wg_private_key_file) else {
        eprintln!("ERR rollback bị từ chối: health-check bản trước thất bại");
        std::process::exit(1);
    };
    // wg0.conf quay về bản dựng của gói trước cùng lúc với current.
    if let Err(e) = write_atomic(&dir.join("wg0.conf"), &rendered) {
        eprintln!("ERR rollback: ghi wg0.conf: {e}");
        std::process::exit(1);
    }
    if let Err(e) = write_atomic(&dir.join("current.bundle"), &prev) {
        eprintln!("ERR rollback: {e}");
        std::process::exit(1);
    }
    println!("OK rolled-back version {}", cfg.version);
}

/// Giải mã base64 dạng chuẩn duy nhất: padding `=` chỉ ở cuối cụm
/// cuối (0, 1 hoặc 2 dấu), không `=` giữa chuỗi, bit thừa ở ký tự
/// cuối trước padding phải bằng 0. Dạng không chuẩn của khoá riêng
/// WireGuard bị từ chối thay vì lặng lẽ suy ra cùng khoá công khai
/// từ một cách viết khác.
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
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let pad = bytes.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 || bytes[..bytes.len() - pad].contains(&b'=') {
        return None;
    }
    let mut out = Vec::new();
    let chunks: Vec<&[u8]> = bytes.chunks(4).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let chunk_pad = if idx + 1 == chunks.len() { pad } else { 0 };
        let mut acc: u32 = 0;
        for &c in chunk.iter() {
            acc = (acc << 6) | if c == b'=' { 0 } else { val(c)? };
        }
        // Bit không mang dữ liệu ở ký tự cuối trước padding phải bằng 0
        // (1 padding: 2 bit thừa; 2 padding: 4 bit thừa).
        let spare_bits = match chunk_pad {
            1 => (acc >> 6) & 0b11,
            2 => (acc >> 12) & 0b1111,
            _ => 0,
        };
        if spare_bits != 0 {
            return None;
        }
        out.push((acc >> 16) as u8);
        if chunk_pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk_pad < 1 {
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
    tighten_key_file(private_key_file);
    let text = read_bounded_text(std::path::Path::new(private_key_file), 4096).ok()?;
    let raw = b64_decode(text.trim())?;
    let mut secret: [u8; 32] = raw.try_into().ok()?;
    // StaticSecret tự zeroize khi drop; bản sao mảng cũng bị xoá ngay.
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret));
    for b in secret.iter_mut() {
        // SAFETY: ghi volatile vào bộ nhớ của chính biến cục bộ này.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    Some(b64_encode(public.as_bytes()))
}

/// Mốc hiệu dụng = max(mốc đã ghi, phiên bản current, phiên bản previous);
/// nếu phải nâng thì ghi bền ngay. Đóng cửa sổ crash giữa commit.
fn reconcile_highest(dir: &std::path::Path) -> Result<u64, String> {
    let recorded = read_highest(dir)?;
    let mut effective = recorded;
    for name in ["current.bundle", "previous.bundle"] {
        if let Ok(text) = read_bounded_text(&dir.join(name), MAX_BUNDLE_BYTES) {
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

// ---- Phase 4: QoS / phân loại ứng dụng / sức khoẻ tunnel ----------------
// Ba lệnh thuần tính toán trên sdwan-core: in kết quả dễ hiểu, không tự
// chạy tc và không chạm mạng thật.

/// Số thập phân chuẩn không dấu: chỉ chữ số, không số 0 dẫn đầu.
fn parse_strict_u64(text: &str) -> Option<u64> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

fn parse_classify_args(proto: &str, port: &str) -> Option<(AppProtocol, u16)> {
    let port = u16::try_from(parse_strict_u64(port)?).ok()?;
    Some((AppProtocol::parse(proto)?, port))
}

fn parse_health_args(age: &str, rx_delta: &str, tx_delta: &str) -> Option<(Option<u64>, u64, u64)> {
    let age = if age == "none" {
        None
    } else {
        Some(parse_strict_u64(age)?)
    };
    Some((
        age,
        parse_strict_u64(rx_delta)?,
        parse_strict_u64(tx_delta)?,
    ))
}

fn qos_script(iface: &str, mbit: &str) {
    let parsed = parse_strict_u64(mbit).and_then(|v| u32::try_from(v).ok());
    match parsed.and_then(|total| render_qos_tc_script(iface, total)) {
        Some(script) => print!("{script}"),
        None => {
            eprintln!(
                "ERR qos-script: tên giao diện phải hợp lệ (tối đa 15 ký tự chữ/số/./_/-) và mbit trong 1..=100000"
            );
            std::process::exit(2);
        }
    }
}

fn classify(proto: &str, port: &str) {
    let Some((proto, port)) = parse_classify_args(proto, port) else {
        eprintln!("ERR classify: giao thức phải là udp hoặc tcp, cổng 0..=65535");
        std::process::exit(2);
    };
    let result = classify_app(proto, port);
    let label = match result.class {
        TrafficClass::Realtime => "thời gian thực (thoại/video)",
        TrafficClass::Business => "nghiệp vụ (ERP/RDP/SMB)",
        TrafficClass::Bulk => "thường (tải/tổng hợp)",
    };
    println!(
        "{}/{} -> lớp {} — {}, fwmark={}, SLA: latency ≤ {} ms, jitter ≤ {} ms, loss ≤ {:.1}%, băng thông ≥ {} Mbps",
        proto.name(),
        port,
        result.class.name(),
        label,
        result.fwmark,
        result.sla.max_latency_ms,
        result.sla.max_jitter_ms,
        result.sla.max_loss_ratio * 100.0,
        result.sla.min_available_mbps
    );
}

fn health(age: &str, rx_delta: &str, tx_delta: &str) {
    let Some((age, rx_delta, tx_delta)) = parse_health_args(age, rx_delta, tx_delta) else {
        eprintln!("ERR health: age_s là số giây hoặc none, rx_delta/tx_delta là số byte ≥ 0");
        std::process::exit(2);
    };
    let verdict = evaluate_tunnel_health(age, rx_delta, tx_delta);
    match (verdict, age) {
        (TunnelHealth::Down, None) => {
            println!("down: chưa có handshake nào — tunnel chưa lên")
        }
        (TunnelHealth::Down, Some(age)) => {
            println!("down: handshake đã {age}s (> 180s) — coi như mất tunnel")
        }
        (TunnelHealth::Degraded, Some(age)) => println!(
            "degraded: handshake {age}s trước nhưng rx_delta=0 trong khi tx_delta={tx_delta} — nghi đường một chiều"
        ),
        (TunnelHealth::Healthy, Some(age)) => println!(
            "healthy: handshake {age}s trước, rx_delta={rx_delta}, tx_delta={tx_delta} — tunnel tốt"
        ),
        // evaluate_tunnel_health không trả Healthy/Degraded khi age=None.
        (_, None) => println!("down: chưa có handshake nào — tunnel chưa lên"),
    }
    if !verdict.is_healthy() {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod phase4_cli_tests {
    use super::*;

    #[test]
    fn classify_args_strict() {
        assert_eq!(
            parse_classify_args("udp", "5060"),
            Some((AppProtocol::Udp, 5060))
        );
        assert_eq!(
            parse_classify_args("tcp", "65535"),
            Some((AppProtocol::Tcp, 65535))
        );
        for (proto, port) in [
            ("UDP", "5060"),
            ("icmp", "8"),
            ("udp", "65536"),
            ("udp", "-1"),
            ("udp", "+5060"),
            ("udp", "05060"),
            ("udp", "abc"),
            ("udp", ""),
        ] {
            assert_eq!(parse_classify_args(proto, port), None, "{proto} {port}");
        }
    }

    #[test]
    fn health_args_strict() {
        assert_eq!(parse_health_args("none", "0", "0"), Some((None, 0, 0)));
        assert_eq!(
            parse_health_args("180", "100", "200"),
            Some((Some(180), 100, 200))
        );
        for (age, rx, tx) in [
            ("None", "0", "0"),
            ("-5", "0", "0"),
            ("05", "0", "0"),
            ("5", "-1", "0"),
            ("5", "0", "1.5"),
            ("", "0", "0"),
            ("5", "", "0"),
        ] {
            assert_eq!(parse_health_args(age, rx, tx), None, "{age} {rx} {tx}");
        }
    }

    #[test]
    fn strict_u64_rejects_noncanonical() {
        assert_eq!(parse_strict_u64("0"), Some(0));
        assert_eq!(parse_strict_u64("100000"), Some(100000));
        for bad in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1e3",
            "99999999999999999999999",
        ] {
            assert_eq!(parse_strict_u64(bad), None, "{bad}");
        }
    }

    #[test]
    fn cli_arg_parsers_fuzz_never_panic_and_stay_canonical() {
        // Fuzz xác định theo hạt giống cho parser tham số CLI của edge:
        // không panic, và giá trị nhận được luôn ghi lại đúng dạng chuẩn.
        let seeds = ["udp", "5060", "none", "180", "0", "65535", "tcp", "100000"];
        let mut state: u64 = 0x5eed_2026_1227;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..6000 {
            let mut text = seeds[(next() as usize) % seeds.len()].to_string();
            for _ in 0..(next() % 4) {
                if text.is_empty() {
                    break;
                }
                let i = (next() as usize) % text.len();
                match next() % 3 {
                    0 => text
                        .replace_range(i..=i, &((b'!' + (next() % 90) as u8) as char).to_string()),
                    1 => {
                        text.remove(i);
                    }
                    _ => text.insert(i, (b'0' + (next() % 10) as u8) as char),
                }
            }
            if let Some(n) = parse_strict_u64(&text) {
                assert_eq!(n.to_string(), text);
            }
            let _ = parse_classify_args(&text, &text);
            let _ = parse_health_args(&text, &text, &text);
        }
    }

    #[test]
    fn health_render_site_network_semantics() {
        // Khoá riêng lab cố định; public key suy ra tại chỗ cho peer mình.
        let dir =
            std::env::temp_dir().join(format!("sdwan-edge-health-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("wg.key");
        std::fs::write(&key_file, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").unwrap();
        let key_path = key_file.to_str().unwrap();
        let my_pub = derive_public_key(key_path).unwrap();
        let bundle = |site_lines: &[&str]| {
            let mut lines = vec![
                "CLASS realtime max_latency_ms=150".to_string(),
                "CLASS business max_latency_ms=250".to_string(),
                "CLASS bulk max_latency_ms=500".to_string(),
            ];
            lines.extend(site_lines.iter().map(|l| l.to_string()));
            lines.push(format!("PEER hub edge-1 {my_pub} 10.77.0.1 -"));
            lines.push(
                "PEER branch edge-2 AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= 10.77.0.2 -"
                    .to_string(),
            );
            SignedConfig {
                version: 5,
                site: "hub".to_string(),
                edge: "edge-1".to_string(),
                lines,
            }
        };
        // Gói cũ không SITE: overlay, health qua.
        let rendered = health_render(&bundle(&[]), key_path).unwrap();
        assert!(
            rendered.contains("AllowedIPs = 10.77.0.2/32\n"),
            "{rendered}"
        );
        // Gói site đầy đủ: AllowedIPs kèm LAN peer, MTU/DNS của mình.
        let rendered = health_render(
            &bundle(&[
                "SITE hub 192.168.50.0/24 1420 192.168.50.10",
                "SITE branch 192.168.60.0/24 - -",
            ]),
            key_path,
        )
        .unwrap();
        assert!(
            rendered.contains("AllowedIPs = 10.77.0.2/32, 192.168.60.0/24"),
            "{rendered}"
        );
        assert!(rendered.contains("DNS = 192.168.50.10"), "{rendered}");
        // Chồng LAN / thiếu SITE / SITE thừa: health fail (rollback).
        for bad in [
            vec![
                "SITE hub 192.168.50.0/24 - -",
                "SITE branch 192.168.50.128/25 - -",
            ],
            vec!["SITE hub 192.168.50.0/24 - -"],
            vec![
                "SITE hub 192.168.50.0/24 - -",
                "SITE branch 192.168.60.0/24 - -",
                "SITE ghost 192.168.70.0/24 - -",
            ],
        ] {
            assert!(health_render(&bundle(&bad), key_path).is_none(), "{bad:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b64_decode_canonical_only_and_fuzz_roundtrip() {
        assert_eq!(
            b64_decode("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").map(|v| v.len()),
            Some(32)
        );
        assert_eq!(b64_decode("AA=="), Some(vec![0]));
        assert_eq!(b64_decode("AAA="), Some(vec![0, 0]));
        for bad in [
            "", "A===", "AB==", "AAB=", "AA=A", "A=AA", "AAA", "AAAA====", "####",
        ] {
            assert_eq!(b64_decode(bad), None, "phải từ chối: {bad}");
        }
        let seed = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
        let mut state: u64 = 0xb64d_2026_1227;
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
                match next() % 3 {
                    0 => bytes[i] = b'!' + (next() % 90) as u8,
                    1 => {
                        bytes.remove(i);
                    }
                    _ => bytes.insert(i, b'='),
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            if let Some(raw) = b64_decode(&text) {
                assert_eq!(b64_encode(&raw), text.as_ref());
            }
        }
    }
}
