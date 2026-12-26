//! Đo failover/QoS trong lab cho SDWANLITE (chỉ loopback, không mạng thật).
//!
//! Hai đường giả lập là proxy UDP userspace có suy hao kiểm soát được
//! (delay/jitter/loss/băng thông, seed cố định). Luồng thoại giả lập
//! 50 gói/giây đi qua bộ chọn đường thật của `sdwan-core`; số đo đường lấy
//! từ gói probe echo qua chính proxy đó. Kết quả in dạng dòng `RESULT ...`
//! để script tổng hợp trung vị/min/max.

use sdwan_core::{MetricsSmoother, Path, PathMetrics, PathSelector, SlaProfile};
use std::collections::VecDeque;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Impairment {
    delay_ms: f64,
    jitter_ms: f64,
    loss: f64,
    bw_mbps: f64,
    down: bool,
    priority: bool,
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x >> 11) as f64 / (1u64 << 53) as f64
    }
}

struct Queued {
    release: Instant,
    voice: bool,
    bytes: Vec<u8>,
}

struct Proxy {
    addr: String,
    imp: Arc<Mutex<Impairment>>,
}

fn start_proxy(tag: u8, dest: String, imp: Impairment, seed: u64) -> Proxy {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy");
    let addr = sock.local_addr().unwrap().to_string();
    let imp = Arc::new(Mutex::new(imp));
    let queue: Arc<(Mutex<VecDeque<Queued>>, Condvar)> =
        Arc::new((Mutex::new(VecDeque::new()), Condvar::new()));
    // Worker: tuần tự hoá theo băng thông; ưu tiên thoại nếu bật.
    {
        let queue = queue.clone();
        let imp = imp.clone();
        let out = UdpSocket::bind("127.0.0.1:0").expect("bind proxy out");
        std::thread::spawn(move || {
            let mut next_free = Instant::now();
            loop {
                let item = {
                    let (lock, cv) = &*queue;
                    let mut q = lock.lock().unwrap();
                    loop {
                        if q.is_empty() {
                            q = cv.wait(q).unwrap();
                            continue;
                        }
                        let prio = imp.lock().unwrap().priority;
                        let idx = if prio {
                            q.iter().position(|p| p.voice).unwrap_or(0)
                        } else {
                            0
                        };
                        let release = q[idx].release;
                        let start = release.max(next_free);
                        let now = Instant::now();
                        if start > now {
                            let (g, _) = cv.wait_timeout(q, start - now).unwrap();
                            q = g;
                            continue;
                        }
                        break q.remove(idx).unwrap();
                    }
                };
                let bw = imp.lock().unwrap().bw_mbps.max(0.01);
                let tx_ms = item.bytes.len() as f64 * 8.0 / (bw * 1000.0);
                next_free = Instant::now() + Duration::from_secs_f64(tx_ms / 1000.0);
                let mut framed = vec![tag];
                framed.extend_from_slice(&item.bytes);
                let _ = out.send_to(&framed, &dest);
            }
        });
    }
    {
        let imp = imp.clone();
        std::thread::spawn(move || {
            let mut rng = Rng(seed | 1);
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, _)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let cur = *imp.lock().unwrap();
                if cur.down || rng.next() < cur.loss {
                    continue;
                }
                let jitter = (rng.next() * 2.0 - 1.0) * cur.jitter_ms;
                let delay = (cur.delay_ms + jitter).max(0.0);
                let voice = buf[0] == b'V' || buf[0] == b'P';
                let (lock, cv) = &*queue;
                let mut q = lock.lock().unwrap();
                // Drop-tail như hàng đợi thiết bị thật: trần 200KB cho
                // lưu lượng thường; thoại/probe luôn được vào hàng đợi.
                if !voice && q.iter().map(|p| p.bytes.len()).sum::<usize>() > 200_000 {
                    continue;
                }
                q.push_back(Queued {
                    release: Instant::now() + Duration::from_secs_f64(delay / 1000.0),
                    voice,
                    bytes: buf[..n].to_vec(),
                });
                drop(q);
                cv.notify_one();
            }
        });
    }
    Proxy { addr, imp }
}

#[derive(Clone, Copy)]
struct VoiceRec {
    seq: u32,
    path: u8,
    send_ms: f64,
    recv_ms: f64,
}

struct Receiver {
    addr: String,
    voice: Arc<Mutex<Vec<VoiceRec>>>,
}

fn start_receiver(start: Instant) -> Receiver {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
    let addr = sock.local_addr().unwrap().to_string();
    let voice = Arc::new(Mutex::new(Vec::new()));
    {
        let voice = voice.clone();
        let echo = UdpSocket::bind("127.0.0.1:0").expect("bind echo");
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, _)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                if n < 14 {
                    continue;
                }
                let path = buf[0];
                let kind = buf[1];
                let seq = u32::from_be_bytes(buf[2..6].try_into().unwrap());
                let send_ms = f64::from_be_bytes(buf[6..14].try_into().unwrap());
                if kind == b'V' {
                    voice.lock().unwrap().push(VoiceRec {
                        seq,
                        path,
                        send_ms,
                        recv_ms: start.elapsed().as_secs_f64() * 1000.0,
                    });
                } else if kind == b'P' && n >= 16 {
                    let port = u16::from_be_bytes(buf[14..16].try_into().unwrap());
                    let mut reply = vec![path, b'P'];
                    reply.extend_from_slice(&seq.to_be_bytes());
                    reply.extend_from_slice(&send_ms.to_be_bytes());
                    let _ = echo.send_to(&reply, ("127.0.0.1", port));
                }
            }
        });
    }
    Receiver { addr, voice }
}

fn packet(kind: u8, seq: u32, send_ms: f64, size: usize, reply_port: u16) -> Vec<u8> {
    let mut p = vec![0u8; size.max(16)];
    p[0] = kind;
    p[1..5].copy_from_slice(&seq.to_be_bytes());
    p[5..13].copy_from_slice(&send_ms.to_be_bytes());
    p[13..15].copy_from_slice(&reply_port.to_be_bytes());
    p
}

struct ProbeStats {
    // (path, seq, rtt_ms)
    replies: Arc<Mutex<Vec<(u8, u32, f64)>>>,
    port: u16,
    sock: UdpSocket,
}

fn start_probes(start: Instant) -> ProbeStats {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind probe");
    let port = sock.local_addr().unwrap().port();
    let replies = Arc::new(Mutex::new(Vec::new()));
    {
        let replies = replies.clone();
        let rx = sock.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            loop {
                let Ok((n, _)) = rx.recv_from(&mut buf) else {
                    continue;
                };
                if n < 14 || buf[1] != b'P' {
                    continue;
                }
                let seq = u32::from_be_bytes(buf[2..6].try_into().unwrap());
                let send_ms = f64::from_be_bytes(buf[6..14].try_into().unwrap());
                let rtt = start.elapsed().as_secs_f64() * 1000.0 - send_ms;
                replies.lock().unwrap().push((buf[0], seq, rtt));
            }
        });
    }
    ProbeStats {
        replies,
        port,
        sock,
    }
}

fn path_metrics(probes: &ProbeStats, path: u8, sent_up_to: u32, bw: f64) -> PathMetrics {
    let replies = probes.replies.lock().unwrap();
    // Chỉ tính probe đã đến hạn trả lời: loại 2 seq mới nhất còn đang bay,
    // cửa sổ 5 probe đã đến hạn gần nhất.
    let hi = sent_up_to.saturating_sub(2);
    let lo = hi.saturating_sub(5);
    let window: Vec<f64> = replies
        .iter()
        .filter(|(p, s, _)| *p == path && *s >= lo && *s < hi)
        .map(|(_, _, r)| *r)
        .collect();
    let expected = (hi - lo) as f64;
    let loss = if expected > 0.0 {
        (1.0 - window.len() as f64 / expected).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let latency = if window.is_empty() {
        999.0
    } else {
        window.iter().sum::<f64>() / window.len() as f64
    };
    let jitter = if window.len() > 1 {
        window.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (window.len() - 1) as f64
    } else {
        0.0
    };
    PathMetrics {
        latency_ms: latency,
        jitter_ms: jitter,
        loss_ratio: loss,
        available_mbps: bw,
        up: !window.is_empty(),
    }
}

fn mos(latency_ms: f64, loss_ratio: f64) -> f64 {
    // E-model rút gọn G.711: d = latency một chiều + jitter buffer 40ms.
    let d = latency_ms + 40.0;
    let id = 0.024 * d + if d > 177.3 { 0.11 * (d - 177.3) } else { 0.0 };
    let ppl = loss_ratio * 100.0;
    let ie = 95.0 * ppl / (ppl + 25.1);
    let r = (93.2 - id - ie).clamp(0.0, 100.0);
    if r <= 0.0 {
        1.0
    } else if r >= 100.0 {
        4.5
    } else {
        1.0 + 0.035 * r + 7e-6 * r * (r - 60.0) * (100.0 - r)
    }
}

fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// Một ca failover: đường A chết hẳn hoặc suy thoái vượt SLA tại t=2s.
fn failover_run(degrade: bool, seed: u64) -> (f64, f64, u32) {
    let start = Instant::now();
    let rx = start_receiver(start);
    let base = Impairment {
        delay_ms: 20.0,
        jitter_ms: 3.0,
        loss: 0.0,
        bw_mbps: 50.0,
        down: false,
        priority: false,
    };
    let a = start_proxy(0, rx.addr.clone(), base, seed);
    let b = start_proxy(
        1,
        rx.addr.clone(),
        Impairment {
            delay_ms: 45.0,
            ..base
        },
        seed + 7,
    );
    let probes = start_probes(start);
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut selector = PathSelector::default();
    let mut smooth = [MetricsSmoother::new(0.4), MetricsSmoother::new(0.4)];
    let mut current = "wan-a".to_string();
    // Pha sự cố lệch theo seed để không khóa cứng vào nhịp probe.
    let event_ms = 2000.0 + (seed % 90) as f64;
    let mut event_done = false;
    let mut seq = 0u32;
    let mut sent_log: Vec<(u32, f64)> = Vec::new();
    let mut switch_ms = f64::NAN;
    let mut probe_seq = 0u32;
    let mut next_voice = Instant::now();
    let mut next_tick = Instant::now();
    while start.elapsed().as_secs_f64() < 6.0 {
        let now = Instant::now();
        let t = start.elapsed().as_secs_f64() * 1000.0;
        if !event_done && t >= event_ms {
            let mut imp = a.imp.lock().unwrap();
            if degrade {
                imp.delay_ms = 280.0;
                imp.jitter_ms = 40.0;
                imp.loss = 0.25;
            } else {
                imp.down = true;
            }
            event_done = true;
        }
        if now >= next_tick {
            next_tick = now + Duration::from_millis(100);
            for (i, p) in [&a, &b].iter().enumerate() {
                let pkt = packet(b'P', probe_seq, t, 64, probes.port);
                let _ = probes.sock.send_to(&pkt, &p.addr);
                let _ = i;
            }
            probe_seq += 1;
            let paths: Vec<Path> = ["wan-a", "wan-b"]
                .iter()
                .enumerate()
                .map(|(i, id)| Path {
                    id: id.to_string(),
                    metrics: smooth[i].update(path_metrics(&probes, i as u8, probe_seq, 50.0)),
                    cost_weight: 0.0,
                })
                .collect();
            if let Some(id) = selector.update(&paths, &SlaProfile::REALTIME) {
                if event_done && current == "wan-a" && id == "wan-b" && switch_ms.is_nan() {
                    switch_ms = t - event_ms;
                }
                current = id;
            }
        }
        if now >= next_voice {
            next_voice = now + Duration::from_millis(20);
            let dest = if current == "wan-a" { &a.addr } else { &b.addr };
            let _ = tx.send_to(&packet(b'V', seq, t, 160, 0), dest);
            sent_log.push((seq, t));
            seq += 1;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let recs = rx.voice.lock().unwrap().clone();
    // Hội tụ: gói thoại đầu tiên qua B sau sự cố mà 10 gói kế tiếp đều qua B.
    let mut converge_ms = f64::NAN;
    for i in 0..recs.len() {
        if recs[i].recv_ms >= event_ms
            && recs[i].path == 1
            && recs[i..].iter().take(10).filter(|r| r.path == 1).count() >= 10
        {
            converge_ms = recs[i].recv_ms - event_ms;
            break;
        }
    }
    assert!(
        !recs.is_empty() && converge_ms.is_finite(),
        "lab hỏng: không nhận được thoại hoặc không hội tụ"
    );
    let received: std::collections::HashSet<u32> = recs.iter().map(|r| r.seq).collect();
    let lost = sent_log
        .iter()
        .filter(|(s, t)| {
            *t >= event_ms && *t <= event_ms + converge_ms + 500.0 && !received.contains(s)
        })
        .count() as u32;
    (switch_ms, converge_ms, lost)
}

/// QoS: một đường 2 Mbps bị bulk bão hoà, thoại FIFO vs ưu tiên.
fn qos_run(priority: bool, seed: u64) -> (f64, f64, f64, f64) {
    let start = Instant::now();
    let rx = start_receiver(start);
    let p = start_proxy(
        0,
        rx.addr.clone(),
        Impairment {
            delay_ms: 15.0,
            jitter_ms: 2.0,
            loss: 0.0,
            bw_mbps: 2.0,
            down: false,
            priority,
        },
        seed,
    );
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        let dest = p.addr.clone();
        std::thread::spawn(move || {
            let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut seq = 0u32;
            while !stop.load(Ordering::Relaxed) {
                let _ = tx.send_to(&packet(b'B', seq, 0.0, 1200, 0), &dest);
                seq += 1;
                std::thread::sleep(Duration::from_micros(1900));
            }
        });
    }
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut seq = 0u32;
    let mut sent_window = 0u32;
    while start.elapsed().as_secs_f64() < 6.0 {
        let t = start.elapsed().as_secs_f64() * 1000.0;
        let _ = tx.send_to(&packet(b'V', seq, t, 160, 0), &p.addr);
        if (2000.0..6000.0).contains(&t) {
            sent_window += 1;
        }
        seq += 1;
        std::thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(800));
    assert!(sent_window > 100, "lab hỏng: gửi thoại quá ít");
    let recs: Vec<VoiceRec> = rx
        .voice
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|r| r.send_ms >= 2000.0 && r.send_ms < 6000.0)
        .collect();
    let sent = sent_window as f64;
    let loss = (1.0 - recs.len() as f64 / sent).clamp(0.0, 1.0);
    let lat: Vec<f64> = recs.iter().map(|r| r.recv_ms - r.send_ms).collect();
    let mean_lat = lat.iter().sum::<f64>() / lat.len().max(1) as f64;
    let jitter = if lat.len() > 1 {
        lat.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (lat.len() - 1) as f64
    } else {
        0.0
    };
    (mean_lat, jitter, loss, mos(mean_lat, loss))
}

/// Chống dao động: A chập chờn quanh ngưỡng, B ổn định; đếm lần chuyển.
fn flap_run(seed: u64) -> u32 {
    let start = Instant::now();
    let rx = start_receiver(start);
    let base = Impairment {
        delay_ms: 15.0,
        jitter_ms: 2.0,
        loss: 0.0,
        bw_mbps: 50.0,
        down: false,
        priority: false,
    };
    let a = start_proxy(0, rx.addr.clone(), base, seed);
    let b = start_proxy(
        1,
        rx.addr.clone(),
        Impairment {
            delay_ms: 55.0,
            ..base
        },
        seed + 3,
    );
    let probes = start_probes(start);
    let mut selector = PathSelector::default();
    let mut smooth = [MetricsSmoother::new(0.4), MetricsSmoother::new(0.4)];
    let mut current = String::new();
    let mut switches = 0u32;
    let mut probe_seq = 0u32;
    while start.elapsed().as_secs_f64() < 12.0 {
        let t = start.elapsed().as_secs_f64();
        a.imp.lock().unwrap().delay_ms = if ((t * 2.5) as u64).is_multiple_of(2) {
            15.0
        } else {
            85.0
        };
        for p in [&a, &b] {
            let _ = probes.sock.send_to(
                &packet(b'P', probe_seq, t * 1000.0, 64, probes.port),
                &p.addr,
            );
        }
        probe_seq += 1;
        let paths: Vec<Path> = ["wan-a", "wan-b"]
            .iter()
            .enumerate()
            .map(|(i, id)| Path {
                id: id.to_string(),
                metrics: smooth[i].update(path_metrics(&probes, i as u8, probe_seq, 50.0)),
                cost_weight: 0.0,
            })
            .collect();
        if let Some(id) = selector.update(&paths, &SlaProfile::REALTIME) {
            if t >= 2.0 && !current.is_empty() && id != current {
                switches += 1;
            }
            current = id;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    switches
}

fn main() {
    let quick = std::env::args().any(|a| a == "--quick");
    let reps = if quick { 1 } else { 5 };
    for (name, degrade) in [("failover-down", false), ("failover-degrade", true)] {
        let mut conv = Vec::new();
        let mut lost = Vec::new();
        for i in 0..reps {
            let (sw, c, l) = failover_run(degrade, 1000 + i as u64 * 131);
            println!(
                "RUN {name} rep={} switch_ms={sw:.0} converge_ms={c:.0} lost={l}",
                i + 1
            );
            conv.push(c);
            lost.push(l as f64);
        }
        let (m, lo, hi) = median(conv);
        let (lm, llo, lhi) = median(lost);
        println!("RESULT {name} converge_median_ms={m:.0} min={lo:.0} max={hi:.0} lost_median={lm:.0} lost_min={llo:.0} lost_max={lhi:.0}");
    }
    let qreps = if quick { 1 } else { 3 };
    for (name, prio) in [("qos-fifo", false), ("qos-priority", true)] {
        let (mut lat, mut jit, mut loss, mut m) = (vec![], vec![], vec![], vec![]);
        for i in 0..qreps {
            let (a, b, c, d) = qos_run(prio, 5000 + i as u64 * 17);
            println!(
                "RUN {name} rep={} lat_ms={a:.1} jitter_ms={b:.1} loss={c:.3} mos={d:.2}",
                i + 1
            );
            lat.push(a);
            jit.push(b);
            loss.push(c);
            m.push(d);
        }
        let (lm, llo, lhi) = median(lat);
        let (jm, _, _) = median(jit);
        let (om, _, _) = median(loss);
        let (mm, mlo, mhi) = median(m);
        println!("RESULT {name} lat_median_ms={lm:.1} min={llo:.1} max={lhi:.1} jitter_median_ms={jm:.1} loss_median={om:.3} mos_median={mm:.2} mos_min={mlo:.2} mos_max={mhi:.2}");
    }
    let freps = if quick { 1 } else { 3 };
    let mut flaps = Vec::new();
    for i in 0..freps {
        let s = flap_run(9000 + i as u64 * 29);
        println!("RUN flap rep={} switches={s}", i + 1);
        flaps.push(s as f64);
    }
    let (fm, flo, fhi) = median(flaps);
    println!("RESULT flap switches_median={fm:.0} min={flo:.0} max={fhi:.0}");
}
