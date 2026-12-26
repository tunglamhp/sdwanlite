//! Edge agent tại chi nhánh.
//!
//! Lệnh hiện có (giai đoạn 1 — đo và chọn đường trong lab):
//! - `sdwan-edge echo <addr>` — máy chủ echo UDP để đầu kia đo đường.
//! - `sdwan-edge probe <addr> [count]` — gửi gói đo, in latency/jitter/loss.
//! - `sdwan-edge simulate` — mô phỏng hai đường, một đường chết giữa chừng,
//!   in quyết định chọn đường của sdwan-core theo từng nhịp đo.

use std::io::{BufRead, BufReader, Write};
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
            // enroll <controller> <site> <edge> <public_key> [endpoint]
            let (Some(ctrl), Some(site), Some(edge), Some(key)) = (
                args.get(2),
                args.get(3),
                args.get(4),
                args.get(5),
            ) else {
                eprintln!("dùng: enroll <controller> <site> <edge> <public_key> [endpoint]");
                std::process::exit(2);
            };
            let endpoint = args.get(6).map(String::as_str);
            enroll(ctrl, site, edge, key, endpoint);
        }
        Some("wg-config") => {
            // wg-config <controller> <site> <edge> <private_key_file>
            // Khoá riêng đọc từ file tại máy edge, không gửi đi đâu.
            let (Some(ctrl), Some(site), Some(edge), Some(key_file)) = (
                args.get(2),
                args.get(3),
                args.get(4),
                args.get(5),
            ) else {
                eprintln!("dùng: wg-config <controller> <site> <edge> <private_key_file>");
                std::process::exit(2);
            };
            wg_config(ctrl, site, edge, key_file);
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

fn controller_command(ctrl: &str, command: &str) -> Vec<String> {
    let mut stream = TcpStream::connect(ctrl).expect("connect controller");
    stream
        .write_all(format!("{command}\n").as_bytes())
        .expect("send command");
    let mut reader = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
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

fn enroll(ctrl: &str, site: &str, edge: &str, public_key: &str, endpoint: Option<&str>) {
    let cmd = match endpoint {
        Some(ep) => format!("ENROLL {site} {edge} {public_key} {ep}"),
        None => format!("ENROLL {site} {edge} {public_key}"),
    };
    for line in controller_command(ctrl, &cmd) {
        println!("{line}");
    }
}

fn wg_config(ctrl: &str, site: &str, edge: &str, private_key_file: &str) {
    let private_key = std::fs::read_to_string(private_key_file)
        .expect("read private key file")
        .trim()
        .to_string();
    let mut peers: Vec<EdgeRecord> = Vec::new();
    for line in controller_command(ctrl, "PEERS") {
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
            });
        }
    }
    let me = peers
        .iter()
        .find(|p| p.site == site && p.edge == edge)
        .expect("edge chưa đăng ký với controller — chạy enroll trước")
        .clone();
    print!("{}", render_wireguard_config(&me, &peers, &private_key, 51820));
}
