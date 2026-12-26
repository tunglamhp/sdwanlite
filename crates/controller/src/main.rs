//! Controller tối thiểu (giai đoạn 2).
//!
//! Giao thức dòng qua TCP, chỉ dùng trong lab cho tới khi có TLS xác thực
//! hai chiều (xem docs/SECURITY.md — không triển khai thật ở trạng thái này):
//! - `ENROLL <site> <edge> <public_key> [endpoint]` -> `OK <overlay_ip>`
//! - `PEERS` -> mỗi dòng `PEER <site> <edge> <public_key> <overlay_ip> <endpoint|->`, kết thúc `END`
//! - `POLICY` -> chính sách 3 lớp lưu lượng, kết thúc `END`
//! - `PING` -> `PONG`
//!
//! Sổ đăng ký lưu ở file TSV để khởi động lại không cấp trùng địa chỉ.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use sdwan_core::{valid_name, valid_wireguard_public_key, EdgeRecord, OverlayAllocator};

struct Registry {
    edges: BTreeMap<(String, String), EdgeRecord>,
    allocator: OverlayAllocator,
    store_path: String,
}

impl Registry {
    fn load(store_path: &str) -> Self {
        let mut reg = Registry {
            edges: BTreeMap::new(),
            allocator: OverlayAllocator::default(),
            store_path: store_path.to_string(),
        };
        if let Ok(text) = std::fs::read_to_string(store_path) {
            for line in text.lines() {
                let f: Vec<&str> = line.split('\t').collect();
                if f.len() == 5 {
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
                    };
                    reg.allocator.observe(&rec.overlay_ip);
                    reg.edges.insert((rec.site.clone(), rec.edge.clone()), rec);
                }
            }
        }
        reg
    }

    fn save(&self) {
        let mut text = String::new();
        for rec in self.edges.values() {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                rec.site,
                rec.edge,
                rec.public_key,
                rec.overlay_ip,
                rec.endpoint.as_deref().unwrap_or("-")
            ));
        }
        // Ghi nguyên tử: file tạm rồi đổi tên.
        let tmp = format!("{}.tmp", self.store_path);
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &self.store_path);
        }
    }

    fn enroll(
        &mut self,
        site: &str,
        edge: &str,
        public_key: &str,
        endpoint: Option<String>,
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
            if endpoint.is_some() {
                existing.endpoint = endpoint;
            }
            let ip = existing.overlay_ip.clone();
            self.save();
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
            },
        );
        self.save();
        Ok(ip)
    }
}

fn handle(stream: TcpStream, registry: Arc<Mutex<Registry>>) {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut writer = stream;
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let reply = match parts.as_slice() {
            ["PING"] => "PONG\n".to_string(),
            ["ENROLL", site, edge, public_key] => {
                enroll_reply(&registry, site, edge, public_key, None)
            }
            ["ENROLL", site, edge, public_key, endpoint] => {
                enroll_reply(&registry, site, edge, public_key, Some(endpoint.to_string()))
            }
            ["PEERS"] => {
                let reg = registry.lock().unwrap();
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
            ["POLICY"] => concat!(
                "CLASS realtime max_latency_ms=150 max_jitter_ms=30 max_loss=0.01\n",
                "CLASS business max_latency_ms=250 max_jitter_ms=50 max_loss=0.02\n",
                "CLASS bulk max_latency_ms=500 max_jitter_ms=100 max_loss=0.05\n",
                "END\n"
            )
            .to_string(),
            _ => "ERR unknown-command\n".to_string(),
        };
        if writer.write_all(reply.as_bytes()).is_err() {
            return;
        }
        let _ = peer;
    }
}

fn enroll_reply(
    registry: &Arc<Mutex<Registry>>,
    site: &str,
    edge: &str,
    public_key: &str,
    endpoint: Option<String>,
) -> String {
    let mut reg = registry.lock().unwrap();
    match reg.enroll(site, edge, public_key, endpoint) {
        Ok(ip) => format!("OK {ip}\n"),
        Err(e) => format!("{e}\n"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let addr = args.get(1).map(String::as_str).unwrap_or("127.0.0.1:51822");
    let store = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("controller-registry.tsv");
    let registry = Arc::new(Mutex::new(Registry::load(store)));
    let listener = TcpListener::bind(addr).expect("bind controller");
    println!("sdwan-controller {} listening on {addr} (lab protocol, no TLS yet)", env!("CARGO_PKG_VERSION"));
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let reg = Arc::clone(&registry);
                std::thread::spawn(move || handle(s, reg));
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
}
