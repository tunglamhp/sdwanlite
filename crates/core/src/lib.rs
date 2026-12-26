//! Lõi chọn đường SD-WAN: mô hình đo lường đường truyền, SLA theo ý định
//! nghiệp vụ và thuật toán chọn đường. Thuần logic, không I/O, để kiểm
//! chứng bằng test và dùng chung cho edge lẫn controller.

/// Số đo chất lượng một đường truyền tại một thời điểm.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PathMetrics {
    /// Độ trễ một chiều ước lượng, mili giây.
    pub latency_ms: f64,
    /// Dao động độ trễ, mili giây.
    pub jitter_ms: f64,
    /// Tỷ lệ mất gói, 0.0..=1.0.
    pub loss_ratio: f64,
    /// Băng thông khả dụng ước lượng, Mbps.
    pub available_mbps: f64,
    /// Đường còn sống hay đã mất hẳn.
    pub up: bool,
}

impl PathMetrics {
    /// Số đo hợp lệ: hữu hạn, không âm, loss trong [0,1].
    pub fn is_valid(&self) -> bool {
        self.latency_ms.is_finite()
            && self.jitter_ms.is_finite()
            && self.loss_ratio.is_finite()
            && self.available_mbps.is_finite()
            && self.latency_ms >= 0.0
            && self.jitter_ms >= 0.0
            && (0.0..=1.0).contains(&self.loss_ratio)
            && self.available_mbps >= 0.0
    }
}

/// Ngưỡng SLA của một lớp lưu lượng (ý định nghiệp vụ).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SlaProfile {
    pub max_latency_ms: f64,
    pub max_jitter_ms: f64,
    pub max_loss_ratio: f64,
    pub min_available_mbps: f64,
}

impl SlaProfile {
    /// Thoại/video thời gian thực: nhạy jitter và mất gói nhất.
    pub const REALTIME: Self = Self {
        max_latency_ms: 150.0,
        max_jitter_ms: 30.0,
        max_loss_ratio: 0.01,
        min_available_mbps: 0.1,
    };

    /// Ứng dụng nghiệp vụ (ERP, CRM): ổn định quan trọng hơn tốc độ đỉnh.
    pub const BUSINESS: Self = Self {
        max_latency_ms: 250.0,
        max_jitter_ms: 50.0,
        max_loss_ratio: 0.02,
        min_available_mbps: 1.0,
    };

    /// Lưu lượng thường: ưu tiên băng thông và chi phí.
    pub const BULK: Self = Self {
        max_latency_ms: 500.0,
        max_jitter_ms: 100.0,
        max_loss_ratio: 0.05,
        min_available_mbps: 5.0,
    };
}

/// Một đường truyền ứng viên.
#[derive(Debug, Clone, PartialEq)]
pub struct Path {
    pub id: String,
    pub metrics: PathMetrics,
    /// Chi phí tương đối của đường (LTE đắt hơn cáp quang), >= 0.
    pub cost_weight: f64,
}

/// Đường có đáp ứng SLA hay không.
pub fn meets_sla(m: &PathMetrics, sla: &SlaProfile) -> bool {
    m.up && m.latency_ms <= sla.max_latency_ms
        && m.jitter_ms <= sla.max_jitter_ms
        && m.loss_ratio <= sla.max_loss_ratio
        && m.available_mbps >= sla.min_available_mbps
}

/// Điểm chất lượng: thấp hơn là tốt hơn. Đường chết nhận điểm vô cực.
/// Trọng số phạt mất gói nặng nhất vì mất gói phá thoại và TCP.
pub fn score(m: &PathMetrics, cost_weight: f64) -> f64 {
    if !m.up {
        return f64::INFINITY;
    }
    m.latency_ms + 2.0 * m.jitter_ms + 10_000.0 * m.loss_ratio + 10.0 * cost_weight.max(0.0)
        - m.available_mbps.min(100.0) * 0.1
}

/// Chọn đường tốt nhất cho một lớp lưu lượng: ưu tiên đường đạt SLA,
/// trong nhóm đó lấy điểm thấp nhất; không đường nào đạt SLA thì vẫn
/// chọn đường sống tốt nhất thay vì cắt lưu lượng.
pub fn choose_path<'a>(paths: &'a [Path], sla: &SlaProfile) -> Option<&'a Path> {
    let alive: Vec<&Path> = paths
        .iter()
        .filter(|p| p.metrics.up && p.metrics.is_valid())
        .collect();
    if alive.is_empty() {
        return None;
    }
    let compliant: Vec<&Path> = alive
        .iter()
        .copied()
        .filter(|p| meets_sla(&p.metrics, sla))
        .collect();
    let pool = if compliant.is_empty() {
        &alive
    } else {
        &compliant
    };
    pool.iter().copied().min_by(|a, b| {
        score(&a.metrics, a.cost_weight)
            .partial_cmp(&score(&b.metrics, b.cost_weight))
            .unwrap_or(std::cmp::Ordering::Equal)
    })
}

/// Làm mượt số đo bằng trung bình trượt hàm mũ (EWMA) để một mẫu xấu
/// thoáng qua không làm hệ thống nhảy đường.
#[derive(Debug, Clone, Copy)]
pub struct MetricsSmoother {
    alpha: f64,
    current: Option<PathMetrics>,
}

impl MetricsSmoother {
    /// `alpha` trong (0, 1]: càng lớn càng phản ứng nhanh với mẫu mới.
    pub fn new(alpha: f64) -> Self {
        Self {
            alpha: if alpha.is_finite() {
                alpha.clamp(0.01, 1.0)
            } else {
                0.3
            },
            current: None,
        }
    }

    pub fn update(&mut self, sample: PathMetrics) -> PathMetrics {
        if !sample.is_valid() {
            return self.current.unwrap_or(sample);
        }
        let out = match self.current {
            None => sample,
            Some(prev) => {
                let a = self.alpha;
                PathMetrics {
                    latency_ms: prev.latency_ms + a * (sample.latency_ms - prev.latency_ms),
                    jitter_ms: prev.jitter_ms + a * (sample.jitter_ms - prev.jitter_ms),
                    loss_ratio: prev.loss_ratio + a * (sample.loss_ratio - prev.loss_ratio),
                    available_mbps: prev.available_mbps
                        + a * (sample.available_mbps - prev.available_mbps),
                    // Trạng thái sống/chết không làm mượt: chết là chết ngay.
                    up: sample.up,
                }
            }
        };
        self.current = Some(out);
        out
    }
}

/// Bộ chọn đường có chống dao động (hysteresis): chỉ chuyển đường khi
/// đường hiện tại chết, vi phạm SLA, hoặc đường mới tốt hơn rõ rệt
/// (vượt biên `switch_margin`) trong `confirmations` lần đo liên tiếp.
#[derive(Debug, Clone)]
pub struct PathSelector {
    current_id: Option<String>,
    pending_id: Option<String>,
    pending_count: u32,
    pub switch_margin: f64,
    pub confirmations: u32,
}

impl Default for PathSelector {
    fn default() -> Self {
        Self {
            current_id: None,
            pending_id: None,
            pending_count: 0,
            switch_margin: 15.0,
            confirmations: 3,
        }
    }
}

impl PathSelector {
    pub fn current(&self) -> Option<&str> {
        self.current_id.as_deref()
    }

    /// Đưa số đo mới vào, nhận id đường nên dùng sau lần đo này.
    pub fn update(&mut self, paths: &[Path], sla: &SlaProfile) -> Option<String> {
        let best = choose_path(paths, sla)?;
        let best_id = best.id.clone();

        let Some(current_id) = self.current_id.clone() else {
            self.current_id = Some(best_id.clone());
            return Some(best_id);
        };
        if best_id == current_id {
            self.pending_id = None;
            self.pending_count = 0;
            return Some(current_id);
        }

        let current = paths.iter().find(|p| p.id == current_id);
        let current_broken = match current {
            None => true,
            Some(p) => !p.metrics.up || !meets_sla(&p.metrics, sla),
        };
        if current_broken {
            // Đường đang dùng đã hỏng: chuyển ngay, không chờ xác nhận.
            self.current_id = Some(best_id.clone());
            self.pending_id = None;
            self.pending_count = 0;
            return Some(best_id);
        }

        let current_score = current
            .map(|p| score(&p.metrics, p.cost_weight))
            .unwrap_or(f64::INFINITY);
        let best_score = score(&best.metrics, best.cost_weight);
        if current_score - best_score < self.switch_margin {
            // Tốt hơn chưa đủ rõ: ở yên, tránh nhảy đường vì nhiễu đo.
            self.pending_id = None;
            self.pending_count = 0;
            return Some(current_id);
        }

        if self.pending_id.as_deref() == Some(best_id.as_str()) {
            self.pending_count += 1;
        } else {
            self.pending_id = Some(best_id.clone());
            self.pending_count = 1;
        }
        if self.pending_count >= self.confirmations.max(1) {
            self.current_id = Some(best_id.clone());
            self.pending_id = None;
            self.pending_count = 0;
            Some(best_id)
        } else {
            Some(current_id)
        }
    }
}

/// Một edge đã đăng ký với controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRecord {
    pub site: String,
    pub edge: String,
    /// Khoá công khai WireGuard (base64, 44 ký tự). Khoá riêng không bao
    /// giờ rời thiết bị và không đi qua controller.
    pub public_key: String,
    /// Địa chỉ overlay được cấp, dạng 10.77.x.y.
    pub overlay_ip: String,
    /// Endpoint công khai để peer kết nối, nếu biết (host:port).
    pub endpoint: Option<String>,
    /// Vân tay SHA-256 chứng chỉ TLS của edge (xác thực mTLS), nếu đã đăng ký.
    pub cert_fingerprint: Option<String>,
}

/// Kiểm tra khoá WireGuard: 44 ký tự base64 canonical của 32 byte.
/// Ký tự thứ 43 chỉ mang 4 bit nên chỉ số alphabet phải là bội của 4; khoá
/// không canonical bị WireGuard thật từ chối nên chặn ngay từ enroll.
pub fn valid_wireguard_public_key(key: &str) -> bool {
    key.len() == 44
        && key.ends_with('=')
        && key[..43]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
        && matches!(
            key.as_bytes()[42],
            b'A' | b'E'
                | b'I'
                | b'M'
                | b'Q'
                | b'U'
                | b'Y'
                | b'c'
                | b'g'
                | b'k'
                | b'o'
                | b's'
                | b'w'
        )
}

/// Tên site/edge hợp lệ: chữ thường, số, gạch ngang; không khoảng trắng
/// để giao thức dòng và tên file cấu hình luôn an toàn.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// Endpoint `host:port` hợp lệ: host là tên miền/IPv4 (chữ, số, `.`, `-`),
/// cổng thập phân chuẩn 1..=65535 (không số 0 dẫn đầu). Không khoảng trắng
/// hay ký tự điều khiển để endpoint không phá giao thức dòng/cấu hình.
pub fn valid_endpoint(endpoint: &str) -> bool {
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && (port.len() == 1 || !port.starts_with('0'))
        && port
            .parse::<u32>()
            .map(|v| (1..=65535).contains(&v))
            .unwrap_or(false)
}

/// Vân tay chứng chỉ SHA-256 dạng chuẩn: đúng 64 ký tự hex thường.
pub fn valid_cert_fingerprint(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Khoá công khai ký cấu hình dạng chuẩn: đúng 64 ký tự hex thường.
pub fn valid_signing_public_key_hex(text: &str) -> bool {
    valid_cert_fingerprint(text)
}

/// Địa chỉ overlay dạng chuẩn trong 10.77.0.0/16: viết thập phân không số
/// 0 dẫn đầu, octet cuối 1..=254 (không địa chỉ mạng/broadcast của /24).
/// So sánh dạng chuẩn hoá chặn `10.77.00.1` giả danh `10.77.0.1`.
pub fn canonical_overlay_ip(text: &str) -> bool {
    let Ok(ip) = text.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let o = ip.octets();
    o[0] == 10 && o[1] == 77 && (1..=254).contains(&o[3]) && ip.to_string() == text
}

/// Cấp địa chỉ overlay tuần tự trong 10.77.0.0/16, bỏ qua .0/.255 mỗi /24.
#[derive(Debug, Clone)]
pub struct OverlayAllocator {
    next: u32,
}

impl Default for OverlayAllocator {
    fn default() -> Self {
        Self { next: 1 }
    }
}

impl OverlayAllocator {
    pub fn allocate(&mut self) -> Option<String> {
        loop {
            let n = self.next;
            if n > 0xFFFE {
                return None;
            }
            self.next += 1;
            let third = (n >> 8) & 0xFF;
            let fourth = n & 0xFF;
            if fourth == 0 || fourth == 255 {
                continue;
            }
            return Some(format!("10.77.{third}.{fourth}"));
        }
    }

    /// Khôi phục bộ đếm từ các địa chỉ đã cấp (sau khi controller khởi động lại).
    pub fn observe(&mut self, ip: &str) {
        if !canonical_overlay_ip(ip) {
            return;
        }
        let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() == 4 && parts[0] == "10" && parts[1] == "77" {
            if let (Ok(third), Ok(fourth)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) {
                if third > 255 || fourth == 0 || fourth >= 255 {
                    return;
                }
                let n = (third << 8) | fourth;
                if n >= self.next {
                    self.next = n + 1;
                }
            }
        }
    }
}

/// Dựng nội dung cấu hình WireGuard cho một edge từ danh sách peer.
/// `private_key` do edge tự giữ và truyền vào tại chỗ; hàm này không lưu trữ.
pub fn render_wireguard_config(
    me: &EdgeRecord,
    peers: &[EdgeRecord],
    private_key: &str,
    listen_port: u16,
) -> String {
    let mut out = String::new();
    out.push_str("# Sinh tu dong boi sdwan-controller — khong sua tay\n");
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {private_key}\n"));
    out.push_str(&format!("Address = {}/16\n", me.overlay_ip));
    out.push_str(&format!("ListenPort = {listen_port}\n"));
    for peer in peers {
        if peer.edge == me.edge && peer.site == me.site {
            continue;
        }
        out.push_str("\n[Peer]\n");
        out.push_str(&format!("# {} / {}\n", peer.site, peer.edge));
        out.push_str(&format!("PublicKey = {}\n", peer.public_key));
        out.push_str(&format!("AllowedIPs = {}/32\n", peer.overlay_ip));
        if let Some(endpoint) = &peer.endpoint {
            out.push_str(&format!("Endpoint = {endpoint}\n"));
        }
        out.push_str("PersistentKeepalive = 25\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(id: &str, latency: f64, jitter: f64, loss: f64, mbps: f64, up: bool) -> Path {
        Path {
            id: id.to_string(),
            metrics: PathMetrics {
                latency_ms: latency,
                jitter_ms: jitter,
                loss_ratio: loss,
                available_mbps: mbps,
                up,
            },
            cost_weight: 0.0,
        }
    }

    #[test]
    fn dead_path_never_chosen() {
        let paths = vec![
            path("dead-fast", 5.0, 1.0, 0.0, 100.0, false),
            path("alive-slow", 120.0, 20.0, 0.005, 10.0, true),
        ];
        assert_eq!(
            choose_path(&paths, &SlaProfile::REALTIME).map(|p| p.id.as_str()),
            Some("alive-slow")
        );
    }

    #[test]
    fn all_dead_returns_none() {
        let paths = vec![path("a", 5.0, 1.0, 0.0, 100.0, false)];
        assert!(choose_path(&paths, &SlaProfile::BUSINESS).is_none());
    }

    #[test]
    fn sla_compliant_beats_faster_noncompliant() {
        // Đường nhanh nhưng mất gói 5% phá thoại; đường chậm hơn mà sạch thắng.
        let paths = vec![
            path("fast-lossy", 20.0, 5.0, 0.05, 100.0, true),
            path("slow-clean", 90.0, 10.0, 0.0, 20.0, true),
        ];
        assert_eq!(
            choose_path(&paths, &SlaProfile::REALTIME).map(|p| p.id.as_str()),
            Some("slow-clean")
        );
    }

    #[test]
    fn falls_back_to_best_alive_when_none_meet_sla() {
        let paths = vec![
            path("bad", 400.0, 90.0, 0.04, 2.0, true),
            path("worse", 900.0, 200.0, 0.20, 1.0, true),
        ];
        assert_eq!(
            choose_path(&paths, &SlaProfile::REALTIME).map(|p| p.id.as_str()),
            Some("bad")
        );
    }

    #[test]
    fn cost_weight_breaks_ties_toward_cheaper_path() {
        let mut lte = path("lte", 40.0, 8.0, 0.0, 30.0, true);
        lte.cost_weight = 5.0;
        let fiber = path("fiber", 45.0, 8.0, 0.0, 30.0, true);
        let paths = vec![lte, fiber];
        assert_eq!(
            choose_path(&paths, &SlaProfile::BULK).map(|p| p.id.as_str()),
            Some("fiber")
        );
    }

    #[test]
    fn smoother_damps_single_spike_but_not_death() {
        let mut s = MetricsSmoother::new(0.25);
        let base = PathMetrics {
            latency_ms: 40.0,
            jitter_ms: 5.0,
            loss_ratio: 0.0,
            available_mbps: 50.0,
            up: true,
        };
        s.update(base);
        let spiked = s.update(PathMetrics {
            latency_ms: 400.0,
            ..base
        });
        assert!(
            spiked.latency_ms < 150.0,
            "spike phải bị làm mượt: {spiked:?}"
        );
        let dead = s.update(PathMetrics { up: false, ..base });
        assert!(!dead.up, "chết phải báo ngay, không làm mượt");
    }

    #[test]
    fn selector_holds_against_noise_then_switches_on_sustained_better() {
        let mut sel = PathSelector::default();
        let a = path("a", 60.0, 10.0, 0.0, 50.0, true);
        let b_slightly_better = path("b", 55.0, 10.0, 0.0, 50.0, true);
        assert_eq!(
            sel.update(&[a.clone(), b_slightly_better], &SlaProfile::BUSINESS)
                .as_deref(),
            Some("b"),
            "lần đầu chọn đường tốt nhất"
        );
        // b đang dùng, a nhỉnh hơn chút ít: không nhảy.
        let a_slightly_better = path("a", 50.0, 10.0, 0.0, 50.0, true);
        let b = path("b", 55.0, 10.0, 0.0, 50.0, true);
        for _ in 0..5 {
            assert_eq!(
                sel.update(
                    &[a_slightly_better.clone(), b.clone()],
                    &SlaProfile::BUSINESS
                )
                .as_deref(),
                Some("b")
            );
        }
        // a tốt hơn rõ rệt và bền: sau đủ lần xác nhận mới chuyển.
        let a_much_better = path("a", 10.0, 2.0, 0.0, 50.0, true);
        assert_eq!(
            sel.update(&[a_much_better.clone(), b.clone()], &SlaProfile::BUSINESS)
                .as_deref(),
            Some("b")
        );
        assert_eq!(
            sel.update(&[a_much_better.clone(), b.clone()], &SlaProfile::BUSINESS)
                .as_deref(),
            Some("b")
        );
        assert_eq!(
            sel.update(&[a_much_better, b], &SlaProfile::BUSINESS)
                .as_deref(),
            Some("a")
        );
    }

    #[test]
    fn selector_fails_over_immediately_when_current_dies() {
        let mut sel = PathSelector::default();
        let a = path("a", 30.0, 5.0, 0.0, 50.0, true);
        let b = path("b", 80.0, 10.0, 0.0, 50.0, true);
        assert_eq!(
            sel.update(&[a, b.clone()], &SlaProfile::REALTIME)
                .as_deref(),
            Some("a")
        );
        let a_dead = path("a", 30.0, 5.0, 0.0, 50.0, false);
        assert_eq!(
            sel.update(&[a_dead, b], &SlaProfile::REALTIME).as_deref(),
            Some("b"),
            "đường chết phải failover ngay, không chờ xác nhận"
        );
    }

    #[test]
    fn invalid_metrics_never_selected_or_smoothed() {
        let nan = path("nan", f64::NAN, 0.0, 0.0, 100.0, true);
        let good = path("good", 50.0, 5.0, 0.0, 50.0, true);
        assert_eq!(
            choose_path(&[nan.clone(), good], &SlaProfile::REALTIME).map(|p| p.id.as_str()),
            Some("good")
        );
        let mut smoother = MetricsSmoother::new(0.5);
        let first = smoother.update(path("a", 40.0, 4.0, 0.0, 50.0, true).metrics);
        let after_nan = smoother.update(nan.metrics);
        assert_eq!(first.latency_ms, after_nan.latency_ms);
    }

    #[test]
    fn allocator_ignores_invalid_observed_addresses() {
        let mut alloc = OverlayAllocator::default();
        alloc.observe("10.77.999.1");
        alloc.observe("10.77.0.255");
        assert_eq!(alloc.allocate().as_deref(), Some("10.77.0.1"));
    }

    #[test]
    fn allocator_skips_network_and_broadcast_and_restores() {
        let mut alloc = OverlayAllocator::default();
        assert_eq!(alloc.allocate().as_deref(), Some("10.77.0.1"));
        assert_eq!(alloc.allocate().as_deref(), Some("10.77.0.2"));
        alloc.observe("10.77.0.254");
        assert_eq!(alloc.allocate().as_deref(), Some("10.77.1.1"));
    }

    #[test]
    fn key_and_name_validation() {
        assert!(valid_wireguard_public_key(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));
        assert!(!valid_wireguard_public_key("short="));
        assert!(!valid_wireguard_public_key(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(valid_name("vinh-niem-01"));
        assert!(!valid_name("Vinh Niem"));
        assert!(!valid_name("-bad"));
        assert!(!valid_name(""));
    }

    #[test]
    fn rendered_config_excludes_self_and_includes_peers() {
        let me = EdgeRecord {
            site: "hub".into(),
            edge: "edge-1".into(),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            overlay_ip: "10.77.0.1".into(),
            endpoint: None,
            cert_fingerprint: None,
        };
        let peer = EdgeRecord {
            site: "branch".into(),
            edge: "edge-2".into(),
            public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
            overlay_ip: "10.77.0.2".into(),
            endpoint: Some("203.0.113.10:51820".into()),
            cert_fingerprint: None,
        };
        let cfg = render_wireguard_config(&me, &[me.clone(), peer], "PRIVATE", 51820);
        assert!(cfg.contains("Address = 10.77.0.1/16"));
        assert!(cfg.contains("AllowedIPs = 10.77.0.2/32"));
        assert!(cfg.contains("Endpoint = 203.0.113.10:51820"));
        assert_eq!(cfg.matches("[Peer]").count(), 1);
    }
}

// ---------------------------------------------------------------------------
// Gói cấu hình ký số: nội dung chuẩn hoá (canonical) + chữ ký Ed25519.
// Controller ký bằng khoá riêng; edge chỉ giữ khoá công khai đã ghim và
// từ chối mọi gói sai chữ ký, sai người nhận hoặc hạ cấp phiên bản.
// ---------------------------------------------------------------------------

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Một gói cấu hình cho đúng một edge: chính sách 3 lớp + danh sách peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedConfig {
    pub version: u64,
    pub site: String,
    pub edge: String,
    /// Các dòng CLASS/PEER đã chuẩn hoá (thứ tự cố định do nơi phát hành xếp).
    pub lines: Vec<String>,
}

impl SignedConfig {
    /// Nội dung chuẩn hoá để ký/kiểm: mỗi trường một dòng, kết thúc bằng \n.
    /// Bất kỳ sửa đổi nào sau khi ký đều làm chữ ký không còn khớp.
    pub fn canonical(&self) -> String {
        let mut out = String::from("sdwanlite-config-v1\n");
        out.push_str(&format!("version {}\n", self.version));
        out.push_str(&format!("site {}\n", self.site));
        out.push_str(&format!("edge {}\n", self.edge));
        for line in &self.lines {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    /// Ký bằng hạt giống khoá riêng 32 byte (chỉ controller giữ).
    pub fn sign(&self, seed: &[u8; 32]) -> String {
        sign_bytes(seed, self.canonical().as_bytes())
    }

    /// Kiểm chữ ký bằng khoá công khai đã ghim (hex 64 ký tự).
    pub fn verify(&self, public_key_hex: &str, signature_hex: &str) -> bool {
        let Some(pk) = hex_decode(public_key_hex) else {
            return false;
        };
        let Ok(pk): Result<[u8; 32], _> = pk.try_into() else {
            return false;
        };
        let Some(sig) = hex_decode(signature_hex) else {
            return false;
        };
        let Ok(sig): Result<[u8; 64], _> = sig.try_into() else {
            return false;
        };
        let Ok(key) = VerifyingKey::from_bytes(&pk) else {
            return false;
        };
        // verify_strict: từ chối chữ ký/khoá không chuẩn (small-order,
        // malleability) mà verify thường có thể chấp nhận.
        key.verify_strict(self.canonical().as_bytes(), &Signature::from_bytes(&sig))
            .is_ok()
    }

    /// Phân tích gói nghiêm ngặt: đúng một version/site/edge theo thứ tự,
    /// tên hợp lệ, phiên bản thập phân chuẩn, dòng CLASS/PEER đúng grammar,
    /// không trùng lớp/peer/IP/khoá, IP overlay dạng chuẩn, endpoint chuẩn.
    /// Trần số dòng/độ dài dòng chặn gói phình bộ nhớ trước khi verify.
    pub fn parse(lines: &[String]) -> Option<SignedConfig> {
        if lines.len() < 3 || lines.len() > 4099 {
            return None;
        }
        if lines
            .iter()
            .any(|l| l.len() > 512 || l.trim() != l || l.contains('\t'))
        {
            return None;
        }
        let version_raw = lines[0].strip_prefix("version ")?;
        if version_raw.is_empty()
            || version_raw.len() > 19
            || !version_raw.bytes().all(|b| b.is_ascii_digit())
            || (version_raw.len() > 1 && version_raw.starts_with('0'))
        {
            return None;
        }
        let version: u64 = version_raw.parse().ok()?;
        if version == 0 {
            return None;
        }
        let site = lines[1].strip_prefix("site ")?;
        let edge = lines[2].strip_prefix("edge ")?;
        if !valid_name(site) || !valid_name(edge) {
            return None;
        }
        let mut body = Vec::new();
        let mut classes: Vec<&str> = Vec::new();
        let mut peers: Vec<(&str, &str, &str, &str)> = Vec::new();
        for line in &lines[3..] {
            let f: Vec<&str> = line.split(' ').collect();
            if f.iter().any(|x| x.is_empty()) {
                return None;
            }
            let ok = match f.as_slice() {
                ["CLASS", name, kv @ ..] => {
                    !kv.is_empty()
                        && valid_name(name)
                        && !classes.contains(name)
                        && kv.iter().all(|item| {
                            item.split_once('=').is_some_and(|(k, v)| {
                                !k.is_empty()
                                    && k.chars().all(|c| {
                                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'
                                    })
                                    && v.parse::<f64>()
                                        .map(|n| n.is_finite() && n >= 0.0)
                                        .unwrap_or(false)
                            })
                        })
                        && {
                            classes.push(name);
                            true
                        }
                }
                ["PEER", s, e, key, ip, ep] => {
                    let dup = peers
                        .iter()
                        .any(|(ps, pe, pk, pip)| (ps, pe) == (s, e) || pk == key || pip == ip);
                    let ok = valid_name(s)
                        && valid_name(e)
                        && valid_wireguard_public_key(key)
                        && canonical_overlay_ip(ip)
                        && (*ep == "-" || valid_endpoint(ep))
                        && !dup;
                    if ok {
                        peers.push((s, e, key, ip));
                    }
                    ok
                }
                _ => false,
            };
            if !ok {
                return None;
            }
            body.push(line.clone());
        }
        Some(SignedConfig {
            version,
            site: site.to_string(),
            edge: edge.to_string(),
            lines: body,
        })
    }
}

/// Ký byte tuỳ ý bằng hạt giống; bản sao hạt giống và SigningKey đều bị
/// xoá khỏi bộ nhớ sau khi ký (zeroize), không để khoá riêng nằm lại.
pub fn sign_bytes(seed: &[u8; 32], message: &[u8]) -> String {
    let mut copy = *seed;
    let key = SigningKey::from_bytes(&copy);
    // Xoá bản sao ngay khi SigningKey đã giữ khoá (SigningKey tự zeroize
    // khi drop nhờ feature zeroize của ed25519-dalek).
    for b in copy.iter_mut() {
        // SAFETY: ghi volatile vào bộ nhớ của chính biến cục bộ này.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    let sig = key.sign(message);
    hex_encode(&sig.to_bytes())
}

/// Kiểm chữ ký nghiêm ngặt (verify_strict) cho byte tuỳ ý.
pub fn verify_bytes_strict(public_key_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let Some(pk) = hex_decode(public_key_hex) else {
        return false;
    };
    let Ok(pk): Result<[u8; 32], _> = pk.try_into() else {
        return false;
    };
    let Some(sig) = hex_decode(signature_hex) else {
        return false;
    };
    let Ok(sig): Result<[u8; 64], _> = sig.try_into() else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    key.verify_strict(message, &Signature::from_bytes(&sig))
        .is_ok()
}

/// Trạng thái một khoá ký trong sổ neo tin cậy (trust anchor) của edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStatus {
    /// Khoá đang được tin để ký cấu hình mới.
    Active,
    /// Khoá đã bị thay bằng khoá mới qua tuyên bố xoay khoá ký bởi chính nó.
    /// Gói cũ ký bằng khoá này chỉ còn dùng cho rollback cục bộ đã áp trước.
    Superseded,
    /// Khoá bị thu hồi (nghi lộ): mọi gói ký bằng khoá này đều bị từ chối,
    /// kể cả rollback.
    Revoked,
}

impl TrustStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrustStatus::Active => "active",
            TrustStatus::Superseded => "superseded",
            TrustStatus::Revoked => "revoked",
        }
    }
    pub fn parse(text: &str) -> Option<TrustStatus> {
        match text {
            "active" => Some(TrustStatus::Active),
            "superseded" => Some(TrustStatus::Superseded),
            "revoked" => Some(TrustStatus::Revoked),
            _ => None,
        }
    }
}

/// Sổ neo tin cậy bền của edge: danh sách khoá công khai ký cấu hình kèm
/// trạng thái, lưu dạng TSV `pubkey_hex \t trạng_thái`. Phân tích nghiêm
/// ngặt, fail-closed: dòng hỏng/trùng/không đúng một khoá active = lỗi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    pub entries: Vec<(String, TrustStatus)>,
}

impl TrustAnchor {
    pub fn new_active(public_key_hex: &str) -> Option<TrustAnchor> {
        if !valid_signing_public_key_hex(public_key_hex) {
            return None;
        }
        Some(TrustAnchor {
            entries: vec![(public_key_hex.to_string(), TrustStatus::Active)],
        })
    }

    pub fn parse(text: &str) -> Option<TrustAnchor> {
        if text.len() > 64 * 1024 {
            return None;
        }
        let mut entries: Vec<(String, TrustStatus)> = Vec::new();
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let (key, status) = line.split_once('\t')?;
            if !valid_signing_public_key_hex(key)
                || entries.iter().any(|(k, _)| k == key)
                || entries.len() >= 64
            {
                return None;
            }
            entries.push((key.to_string(), TrustStatus::parse(status)?));
        }
        // Đúng một khoá active: 0 active là mất đường nhận cấu hình, từ 2
        // active trở lên là sổ đã bị sửa/hỏng — cả hai đều fail-closed.
        if entries
            .iter()
            .filter(|(_, s)| *s == TrustStatus::Active)
            .count()
            != 1
        {
            return None;
        }
        Some(TrustAnchor { entries })
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for (key, status) in &self.entries {
            out.push_str(&format!("{key}\t{}\n", status.as_str()));
        }
        out
    }

    pub fn status_of(&self, public_key_hex: &str) -> Option<TrustStatus> {
        self.entries
            .iter()
            .find(|(k, _)| k == public_key_hex)
            .map(|(_, s)| *s)
    }

    /// Khoá có được ký cấu hình MỚI không (chỉ active).
    pub fn trusts_for_new(&self, public_key_hex: &str) -> bool {
        self.status_of(public_key_hex) == Some(TrustStatus::Active)
    }

    /// Khoá có được dùng để kiểm gói ĐÃ áp trước (rollback) không:
    /// active hoặc superseded; revoked thì không bao giờ.
    pub fn trusts_for_rollback(&self, public_key_hex: &str) -> bool {
        matches!(
            self.status_of(public_key_hex),
            Some(TrustStatus::Active) | Some(TrustStatus::Superseded)
        )
    }

    /// Áp tuyên bố xoay khoá: khoá cũ phải đang active, khoá mới chưa có
    /// trong sổ; sau xoay khoá cũ thành superseded, khoá mới thành active.
    pub fn apply_rotation(&mut self, old_hex: &str, new_hex: &str) -> bool {
        if !valid_signing_public_key_hex(new_hex)
            || self.status_of(old_hex) != Some(TrustStatus::Active)
            || self.status_of(new_hex).is_some()
        {
            return false;
        }
        for (key, status) in self.entries.iter_mut() {
            if key == old_hex {
                *status = TrustStatus::Superseded;
            }
        }
        self.entries
            .push((new_hex.to_string(), TrustStatus::Active));
        true
    }

    /// Thu hồi một khoá. Không thu hồi được khoá active cuối cùng (edge sẽ
    /// mất đường nhận cấu hình; phải xoay sang khoá mới trước).
    pub fn revoke(&mut self, public_key_hex: &str) -> bool {
        let active_count = self
            .entries
            .iter()
            .filter(|(_, s)| *s == TrustStatus::Active)
            .count();
        let Some((_, status)) = self.entries.iter_mut().find(|(k, _)| k == public_key_hex) else {
            return false;
        };
        if *status == TrustStatus::Revoked {
            return true;
        }
        if *status == TrustStatus::Active && active_count <= 1 {
            return false;
        }
        *status = TrustStatus::Revoked;
        true
    }
}

/// Nội dung chuẩn hoá của tuyên bố xoay khoá ký, do khoá CŨ ký:
/// edge chỉ chấp nhận khoá mới khi khoá cũ đang active ký tuyên bố này.
pub fn rotation_statement(old_hex: &str, new_hex: &str, kind: &str) -> String {
    format!("sdwanlite-signing-rotation-v1\nold {old_hex}\nnew {new_hex}\nkind {kind}\n")
}

/// Khoá công khai (hex) suy ra từ hạt giống khoá riêng.
pub fn signing_public_key_hex(seed: &[u8; 32]) -> String {
    hex_encode(SigningKey::from_bytes(seed).verifying_key().as_bytes())
}

/// Chống hạ cấp: chỉ áp phiên bản lớn hơn mọi phiên bản từng áp.
/// Rollback cục bộ không hạ mốc này, nên gói cũ phát lại vẫn bị từ chối.
pub fn accepts_version(candidate: u64, highest_applied: u64) -> bool {
    candidate > highest_applied
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod signed_config_tests {
    use super::*;

    fn sample() -> SignedConfig {
        SignedConfig {
            version: 7,
            site: "hub".to_string(),
            edge: "edge-1".to_string(),
            lines: vec![
                "CLASS realtime max_latency_ms=150 max_jitter_ms=30".to_string(),
                "PEER branch-a edge-2 AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= 10.77.0.2 -"
                    .to_string(),
            ],
        }
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let seed = [3u8; 32];
        let cfg = sample();
        let sig = cfg.sign(&seed);
        assert!(cfg.verify(&signing_public_key_hex(&seed), &sig));
    }

    #[test]
    fn tampered_content_is_rejected() {
        let seed = [3u8; 32];
        let sig = sample().sign(&seed);
        let mut forged = sample();
        forged.lines[1] =
            "PEER branch-a edge-2 AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM= 10.77.0.2 -"
                .to_string();
        assert!(!forged.verify(&signing_public_key_hex(&seed), &sig));
        let mut downgraded = sample();
        downgraded.version = 1;
        assert!(!downgraded.verify(&signing_public_key_hex(&seed), &sig));
    }

    #[test]
    fn wrong_pinned_key_is_rejected() {
        let sig = sample().sign(&[3u8; 32]);
        assert!(!sample().verify(&signing_public_key_hex(&[9u8; 32]), &sig));
        assert!(!sample().verify("zz", &sig));
        assert!(!sample().verify(&signing_public_key_hex(&[3u8; 32]), "00"));
    }

    #[test]
    fn canonical_is_deterministic_and_parse_roundtrips() {
        let cfg = sample();
        assert_eq!(cfg.canonical(), cfg.clone().canonical());
        let lines: Vec<String> = cfg
            .canonical()
            .lines()
            .skip(1)
            .map(str::to_string)
            .collect();
        assert_eq!(SignedConfig::parse(&lines), Some(cfg));
        assert!(SignedConfig::parse(&["version x".to_string()]).is_none());
    }

    #[test]
    fn downgrade_and_replay_are_rejected() {
        assert!(accepts_version(8, 7));
        assert!(!accepts_version(7, 7));
        assert!(!accepts_version(6, 7));
        assert!(accepts_version(1, 0));
    }

    #[test]
    fn semantic_validators_reject_noncanonical_forms() {
        assert!(canonical_overlay_ip("10.77.0.1"));
        assert!(canonical_overlay_ip("10.77.255.254"));
        for bad in [
            "10.77.00.1",
            "10.77.0.0",
            "10.77.0.255",
            "10.78.0.1",
            "10.77.0.1 ",
            "010.77.0.1",
            "10.77.0",
            "10.77.0.999",
        ] {
            assert!(!canonical_overlay_ip(bad), "{bad}");
        }
        assert!(valid_endpoint("203.0.113.10:51820"));
        assert!(valid_endpoint("branch.example.com:51820"));
        for bad in [
            "host:0",
            "host:65536",
            "host:051820",
            "host:",
            ":51820",
            "ho st:51820",
            "host:51820:1",
            "-host:51820",
            "a..b:51820",
            "host:abc",
            "host\t:51820",
        ] {
            assert!(!valid_endpoint(bad), "{bad}");
        }
        assert!(valid_cert_fingerprint(&"ab".repeat(32)));
        assert!(!valid_cert_fingerprint(&"AB".repeat(32)));
        assert!(!valid_cert_fingerprint(&"ab".repeat(31)));
        assert!(!valid_cert_fingerprint(&"zz".repeat(32)));
    }

    #[test]
    fn parse_rejects_duplicates_and_noncanonical_peer_ip() {
        let base = vec![
            "version 7".to_string(),
            "site hub".to_string(),
            "edge edge-1".to_string(),
            "CLASS realtime max_latency_ms=150".to_string(),
            "PEER branch-a edge-2 AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= 10.77.0.2 -"
                .to_string(),
        ];
        assert!(SignedConfig::parse(&base).is_some());
        let mut dup_ip = base.clone();
        dup_ip.push(
            "PEER branch-b edge-3 AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM= 10.77.0.2 -".into(),
        );
        assert!(SignedConfig::parse(&dup_ip).is_none(), "trùng IP");
        let mut dup_class = base.clone();
        dup_class.push("CLASS realtime max_latency_ms=1".into());
        assert!(SignedConfig::parse(&dup_class).is_none(), "trùng lớp");
        let mut noncanonical = base.clone();
        noncanonical[4] = noncanonical[4].replace("10.77.0.2", "10.77.00.2");
        assert!(
            SignedConfig::parse(&noncanonical).is_none(),
            "IP không chuẩn"
        );
        let mut outside = base.clone();
        outside[4] = outside[4].replace("10.77.0.2", "192.168.1.2");
        assert!(SignedConfig::parse(&outside).is_none(), "IP ngoài overlay");
        let mut bad_kv = base.clone();
        bad_kv[3] = "CLASS realtime max_latency_ms=abc".into();
        assert!(SignedConfig::parse(&bad_kv).is_none(), "kv không phải số");
        let mut double_space = base.clone();
        double_space[3] = "CLASS  realtime max_latency_ms=150".into();
        assert!(
            SignedConfig::parse(&double_space).is_none(),
            "khoảng trắng kép"
        );
    }

    #[test]
    fn trust_anchor_rotation_and_revocation_rules() {
        let old = signing_public_key_hex(&[3u8; 32]);
        let new = signing_public_key_hex(&[4u8; 32]);
        let mut anchor = TrustAnchor::new_active(&old).unwrap();
        assert!(anchor.trusts_for_new(&old));
        // Tuyên bố xoay khoá do khoá cũ ký kiểm được nghiêm ngặt.
        let stmt = rotation_statement(&old, &new, "rotate");
        let sig = sign_bytes(&[3u8; 32], stmt.as_bytes());
        assert!(verify_bytes_strict(&old, stmt.as_bytes(), &sig));
        assert!(!verify_bytes_strict(&new, stmt.as_bytes(), &sig));
        assert!(anchor.apply_rotation(&old, &new));
        assert!(!anchor.trusts_for_new(&old), "khoá cũ không ký gói mới");
        assert!(
            anchor.trusts_for_rollback(&old),
            "khoá cũ còn kiểm rollback"
        );
        assert!(anchor.trusts_for_new(&new));
        // Xoay lại bằng khoá đã superseded bị từ chối.
        assert!(!anchor.apply_rotation(&old, &signing_public_key_hex(&[5u8; 32])));
        // Thu hồi khoá cũ: rollback bằng khoá đó cũng bị chặn.
        assert!(anchor.revoke(&old));
        assert!(!anchor.trusts_for_rollback(&old));
        // Không thu hồi khoá active cuối cùng.
        assert!(!anchor.revoke(&new));
        // Render/parse khứ hồi, dòng hỏng fail-closed.
        assert_eq!(TrustAnchor::parse(&anchor.render()), Some(anchor.clone()));
        assert!(TrustAnchor::parse("hong\n").is_none());
        assert!(
            TrustAnchor::parse(&format!("{new}\trevoked\n")).is_none(),
            "không còn khoá active phải fail-closed"
        );
        assert!(
            TrustAnchor::parse(&format!("{new}\tactive\n{new}\tactive\n")).is_none(),
            "trùng khoá"
        );
        assert!(
            TrustAnchor::parse(&format!("{old}\tactive\n{new}\tactive\n")).is_none(),
            "hai khoá active phải fail-closed"
        );
    }

    /// Property/fuzz mức lab: bộ sinh giả ngẫu nhiên xác định (LCG) đột biến
    /// đầu vào parse; bất biến: không panic, và mọi gói parse được đều có
    /// dạng chuẩn (parse lại canonical cho cùng kết quả).
    #[test]
    fn parse_fuzz_mutations_never_panic_and_stay_canonical() {
        let seed_lines: Vec<String> = sample()
            .canonical()
            .lines()
            .skip(1)
            .map(str::to_string)
            .collect();
        let mut state: u64 = 0x5d77_2026_1226;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..4000 {
            let mut lines = seed_lines.clone();
            for _ in 0..(next() % 4) {
                match next() % 5 {
                    0 => {
                        if !lines.is_empty() {
                            let i = (next() as usize) % lines.len();
                            lines.remove(i);
                        }
                    }
                    1 => {
                        let i = (next() as usize) % (lines.len() + 1);
                        lines.insert(i, format!("PEER x{} y z 10.77.0.9 -", next() % 100));
                    }
                    2 => {
                        if !lines.is_empty() {
                            let i = (next() as usize) % lines.len();
                            let mut bytes = lines[i].clone().into_bytes();
                            if !bytes.is_empty() {
                                let j = (next() as usize) % bytes.len();
                                bytes[j] = b'!' + (next() % 90) as u8;
                                lines[i] = String::from_utf8_lossy(&bytes).into_owned();
                            }
                        }
                    }
                    3 => lines.push("CLASS realtime max_latency_ms=1".to_string()),
                    _ => {
                        if lines.len() > 1 {
                            let i = (next() as usize) % lines.len();
                            let j = (next() as usize) % lines.len();
                            lines.swap(i, j);
                        }
                    }
                }
            }
            if let Some(cfg) = SignedConfig::parse(&lines) {
                let again: Vec<String> = cfg
                    .canonical()
                    .lines()
                    .skip(1)
                    .map(str::to_string)
                    .collect();
                assert_eq!(SignedConfig::parse(&again), Some(cfg));
            }
            // Validator cũng không panic với chuỗi đột biến.
            let junk = format!("x{}:{}", next(), next() % 100000);
            let _ = valid_endpoint(&junk);
            let _ = canonical_overlay_ip(&junk);
            let _ = TrustAnchor::parse(&junk);
        }
    }
}
