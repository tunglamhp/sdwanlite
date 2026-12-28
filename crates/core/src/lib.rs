//! Lõi chọn đường SD-WAN: mô hình đo lường đường truyền, SLA theo ý định
//! nghiệp vụ và thuật toán chọn đường. Thuần logic, không I/O, để kiểm
//! chứng bằng test và dùng chung cho edge lẫn controller.

//! Provider TLS thu hẹp dùng chung: chứng chỉ của SDWANLITE đều là
//! ECDSA P-256 tự sinh và hai đầu kênh điều khiển đều của SDWANLITE,
//! console phục vụ trình duyệt hiện đại, nên chỉ giữ TLS 1.3 +
//! AES-128-GCM-SHA256 + X25519 + xác minh ECDSA P-256/SHA-256. Bỏ
//! RSA/Ed25519/P-384/ChaCha/AES-256 khỏi binary (nhỏ hơn, ít bề mặt
//! thuật toán); khoá riêng không phải ECDSA sẽ bị từ chối khi nạp.

use std::sync::Arc;

/// Thuật toán xác minh chữ ký TLS duy nhất được chấp nhận.
pub const TLS_SIG_ALGS: rustls::crypto::WebPkiSupportedAlgorithms =
    rustls::crypto::WebPkiSupportedAlgorithms {
        all: &[webpki::ring::ECDSA_P256_SHA256],
        mapping: &[(
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            &[webpki::ring::ECDSA_P256_SHA256],
        )],
    };

#[derive(Debug)]
struct RingRandom;

impl rustls::crypto::SecureRandom for RingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        use ring::rand::SecureRandom as _;
        ring::rand::SystemRandom::new()
            .fill(buf)
            .map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

#[derive(Debug)]
struct RingKeys;

impl rustls::crypto::KeyProvider for RingKeys {
    fn load_private_key(
        &self,
        key_der: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        rustls::crypto::ring::sign::any_ecdsa_type(&key_der)
    }
}

/// Provider TLS của SDWANLITE (thu hẹp như ghi ở đầu file).
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256],
        kx_groups: vec![rustls::crypto::ring::kx_group::X25519],
        signature_verification_algorithms: TLS_SIG_ALGS,
        secure_random: &RingRandom,
        key_provider: &RingKeys,
    })
}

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
                | b'0'
                | b'4'
                | b'8'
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

// ---------------------------------------------------------------------------
// Phase 4: mạng site (LAN/MTU/DNS), chính sách ứng dụng 3 lớp + QoS tc,
// và đánh giá sức khoẻ tunnel. Thuần logic/sinh chuỗi, không I/O, không
// chạm mạng thật: script tc chỉ được in ra để quản trị viên xét duyệt.
// ---------------------------------------------------------------------------

use std::net::Ipv4Addr;

/// Mạng overlay dùng chung của mọi edge; LAN site không được chồng lên nó.
pub const OVERLAY_NETWORK: Cidr = Cidr {
    network: Ipv4Addr::new(10, 77, 0, 0),
    prefix_len: 16,
};

/// Dải IPv4 dạng CIDR với địa chỉ mạng đã chuẩn hoá (bit host bằng 0).
/// Parse nghiêm ngặt: dạng thập phân chuẩn không số 0 dẫn đầu, prefix
/// thập phân chuẩn 0..=32, không khoảng trắng, không bit host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl Cidr {
    /// Tạo từ địa chỉ + prefix; từ chối prefix > 32 hoặc địa chỉ chưa
    /// chuẩn hoá (còn bit host) thay vì lặng lẽ cắt bit.
    pub fn new(network: Ipv4Addr, prefix_len: u8) -> Option<Cidr> {
        if prefix_len > 32 {
            return None;
        }
        let cidr = Cidr {
            network,
            prefix_len,
        };
        (u32::from(network) & cidr.mask() == u32::from(network)).then_some(cidr)
    }

    pub fn parse(text: &str) -> Option<Cidr> {
        let (addr, prefix) = text.split_once('/')?;
        if prefix.is_empty()
            || prefix.len() > 2
            || !prefix.bytes().all(|b| b.is_ascii_digit())
            || (prefix.len() > 1 && prefix.starts_with('0'))
        {
            return None;
        }
        let ip: Ipv4Addr = addr.parse().ok()?;
        // Dạng chuẩn hoá duy nhất: chặn "010.0.0.0/8", khoảng trắng thừa.
        if ip.to_string() != addr {
            return None;
        }
        Cidr::new(ip, prefix.parse().ok()?)
    }

    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    fn mask(&self) -> u32 {
        if self.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix_len)
        }
    }

    /// Địa chỉ cuối của dải (broadcast với prefix < 31).
    pub fn last_address(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !self.mask())
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.network)
    }

    /// Hai dải có giao nhau không (kề nhau thì không chồng).
    pub fn overlaps(&self, other: &Cidr) -> bool {
        u32::from(self.network) <= u32::from(other.last_address())
            && u32::from(other.network) <= u32::from(self.last_address())
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl std::str::FromStr for Cidr {
    type Err = &'static str;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Cidr::parse(text).ok_or("CIDR không hợp lệ")
    }
}

/// Thông số mạng LAN của một site đi kèm edge của site đó.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteNetwork {
    pub lan: Cidr,
    /// MTU giao diện WireGuard, 576..=9000.
    pub mtu: u16,
    /// Máy chủ DNS cho site (tối đa 8, không trùng, không địa chỉ đặc biệt).
    pub dns: Vec<Ipv4Addr>,
}

impl SiteNetwork {
    pub const MIN_MTU: u16 = 576;
    pub const MAX_MTU: u16 = 9000;
    pub const MAX_DNS: usize = 8;

    pub fn validate(&self) -> Result<(), &'static str> {
        if !(Self::MIN_MTU..=Self::MAX_MTU).contains(&self.mtu) {
            return Err("MTU ngoài khoảng 576..=9000");
        }
        if self.lan.overlaps(&OVERLAY_NETWORK) {
            return Err("LAN chồng mạng overlay 10.77.0.0/16");
        }
        // LAN phải là dải dùng được cho máy trạm + gateway + broadcast:
        // /31-/32 không còn địa chỉ cho cả ba vai, và các dải đặc biệt
        // (0.0.0.0/0, "this host" 0.0.0.0/8, loopback, multicast,
        // reserved 240.0.0.0/4 gồm broadcast) không bao giờ là LAN site.
        // Kiểm chồng lấn để cả dải trùm một phần dải đặc biệt cũng bị chặn.
        if self.lan.prefix_len() >= 31 {
            return Err("LAN quá nhỏ: prefix /31-/32 không dùng làm LAN site");
        }
        if self.lan.prefix_len() == 0 {
            return Err("LAN 0.0.0.0/0 không dùng làm LAN site");
        }
        for special in [
            Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8),
            Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8),
            Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 4),
            Cidr::new(Ipv4Addr::new(240, 0, 0, 0), 4),
        ] {
            if special.is_some_and(|range| self.lan.overlaps(&range)) {
                return Err("LAN thuộc dải địa chỉ đặc biệt (loopback/multicast/reserved)");
            }
        }
        if self.dns.len() > Self::MAX_DNS {
            return Err("quá nhiều máy chủ DNS");
        }
        for (i, dns) in self.dns.iter().enumerate() {
            if dns.is_unspecified() || dns.is_broadcast() || dns.is_multicast() {
                return Err("địa chỉ DNS không hợp lệ");
            }
            if self.dns[..i].contains(dns) {
                return Err("địa chỉ DNS bị trùng");
            }
        }
        Ok(())
    }
}

/// Một site trong bản dựng cấu hình: bản ghi edge + mạng LAN của site.
#[derive(Debug, Clone, Copy)]
pub struct SiteConfig<'a> {
    pub edge: &'a EdgeRecord,
    pub network: &'a SiteNetwork,
}

fn valid_edge_record(record: &EdgeRecord) -> bool {
    valid_name(&record.site)
        && valid_name(&record.edge)
        && valid_wireguard_public_key(&record.public_key)
        && canonical_overlay_ip(&record.overlay_ip)
        && record
            .endpoint
            .as_deref()
            .map(valid_endpoint)
            .unwrap_or(true)
}

/// Dựng cấu hình WireGuard mức site: địa chỉ overlay /32, MTU/DNS của
/// site mình, mỗi peer nhận AllowedIPs gồm overlay /32 của peer cộng
/// LAN của site peer (định tuyến site-to-site). Từ chối (None) khi bất
/// kỳ LAN nào chồng nhau hoặc chồng overlay, MTU/DNS sai, bản ghi edge
/// không chuẩn, trùng overlay/khoá giữa các peer, hay cổng nghe bằng 0.
/// Peer trùng chính mình (cùng site+edge) chỉ bị bỏ qua khi trùng khớp
/// mọi dữ liệu (overlay/khoá/LAN/MTU/DNS/endpoint); cùng danh tính mà
/// khác dữ liệu là xung đột sổ đăng ký nên bị từ chối, không lặng lẽ bỏ.
pub fn render_site_wireguard_config(
    me: &SiteConfig,
    peers: &[SiteConfig],
    private_key: &str,
    listen_port: u16,
) -> Option<String> {
    if listen_port == 0
        || !valid_wireguard_public_key(private_key)
        || !valid_edge_record(me.edge)
        || me.network.validate().is_err()
    {
        return None;
    }
    let mut accepted: Vec<&SiteConfig> = Vec::new();
    for peer in peers {
        if peer.edge.site == me.edge.site && peer.edge.edge == me.edge.edge {
            let identical = peer.edge.overlay_ip == me.edge.overlay_ip
                && peer.edge.public_key == me.edge.public_key
                && peer.edge.endpoint == me.edge.endpoint
                && peer.network == me.network;
            if identical {
                continue;
            }
            return None;
        }
        if !valid_edge_record(peer.edge) || peer.network.validate().is_err() {
            return None;
        }
        // LAN peer không chồng LAN của mình hay của peer đã nhận; chồng
        // overlay đã bị validate() của từng site chặn.
        if peer.network.lan.overlaps(&me.network.lan)
            || accepted
                .iter()
                .any(|p| p.network.lan.overlaps(&peer.network.lan))
        {
            return None;
        }
        if peer.edge.overlay_ip == me.edge.overlay_ip
            || peer.edge.public_key == me.edge.public_key
            || accepted.iter().any(|p| {
                p.edge.overlay_ip == peer.edge.overlay_ip
                    || p.edge.public_key == peer.edge.public_key
                    || (p.edge.site == peer.edge.site && p.edge.edge == peer.edge.edge)
            })
        {
            return None;
        }
        accepted.push(peer);
    }

    let mut out = String::new();
    out.push_str("# Sinh tu dong boi sdwan-controller — khong sua tay\n");
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {private_key}\n"));
    out.push_str(&format!("Address = {}/32\n", me.edge.overlay_ip));
    out.push_str(&format!("ListenPort = {listen_port}\n"));
    out.push_str(&format!("MTU = {}\n", me.network.mtu));
    if !me.network.dns.is_empty() {
        let dns: Vec<String> = me.network.dns.iter().map(ToString::to_string).collect();
        out.push_str(&format!("DNS = {}\n", dns.join(", ")));
    }
    for peer in accepted {
        out.push_str("\n[Peer]\n");
        out.push_str(&format!("# {} / {}\n", peer.edge.site, peer.edge.edge));
        out.push_str(&format!("PublicKey = {}\n", peer.edge.public_key));
        out.push_str(&format!(
            "AllowedIPs = {}/32, {}\n",
            peer.edge.overlay_ip, peer.network.lan
        ));
        if let Some(endpoint) = &peer.edge.endpoint {
            out.push_str(&format!("Endpoint = {endpoint}\n"));
        }
        out.push_str("PersistentKeepalive = 25\n");
    }
    Some(out)
}

/// MTU mặc định khi gói cấu hình không ghi MTU cho site (`-`).
pub const DEFAULT_WG_MTU: u16 = 1420;

/// Phân tích một dòng `SITE <site> <lan_cidr> <mtu|-> <dns_csv|->` của gói
/// cấu hình ký số (cùng grammar ở phản hồi PEERS). Nghiêm ngặt dạng chuẩn:
/// CIDR chuẩn, MTU thập phân chuẩn trong khoảng cho phép hoặc `-` (mặc
/// định 1420), DNS là danh sách IPv4 chuẩn cách nhau dấu phẩy không khoảng
/// trắng hoặc `-`. Mạng site phải qua `SiteNetwork::validate` (chặn LAN
/// chồng overlay/dải đặc biệt/prefix quá nhỏ, DNS trùng/đặc biệt).
pub fn parse_site_line(line: &str) -> Option<(String, SiteNetwork)> {
    let f: Vec<&str> = line.split(' ').collect();
    let ["SITE", site, lan, mtu, dns] = f.as_slice() else {
        return None;
    };
    if !valid_name(site) {
        return None;
    }
    let mtu = if *mtu == "-" {
        DEFAULT_WG_MTU
    } else {
        if mtu.is_empty()
            || mtu.len() > 4
            || !mtu.bytes().all(|b| b.is_ascii_digit())
            || (mtu.len() > 1 && mtu.starts_with('0'))
        {
            return None;
        }
        mtu.parse::<u16>().ok()?
    };
    let dns = if *dns == "-" {
        Vec::new()
    } else {
        let mut out = Vec::new();
        for item in dns.split(',') {
            let ip: Ipv4Addr = item.parse().ok()?;
            if ip.to_string() != item {
                return None;
            }
            out.push(ip);
        }
        out
    };
    let network = SiteNetwork {
        lan: Cidr::parse(lan)?,
        mtu,
        dns,
    };
    network.validate().ok()?;
    Some((site.to_string(), network))
}

/// Dòng `SITE ...` chuẩn hoá để controller phát hành: MTU/DNS vắng mặt
/// ghi `-` (edge dùng MTU mặc định, không dòng DNS).
pub fn render_site_line(site: &str, lan: Cidr, mtu: Option<u16>, dns: &[Ipv4Addr]) -> String {
    let mtu = mtu
        .map(|m| m.to_string())
        .unwrap_or_else(|| "-".to_string());
    let dns = if dns.is_empty() {
        "-".to_string()
    } else {
        dns.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    format!("SITE {site} {lan} {mtu} {dns}")
}

/// Kiểm tra bản dựng WireGuard khớp đúng dữ liệu nguồn: địa chỉ/MTU/DNS/
/// cổng nghe của chính mình và từng peer (khoá, AllowedIPs, endpoint,
/// keepalive). Đây là lớp health-check ngữ nghĩa cuối: bản dựng lệch một
/// trường so với gói đã ký đều bị từ chối thay vì áp lên interface.
fn rendered_matches(
    rendered: &str,
    me: &EdgeRecord,
    peers: &[EdgeRecord],
    networks: &[(String, SiteNetwork)],
    listen_port: u16,
) -> bool {
    let site_mode = !networks.is_empty();
    let my_network = networks.iter().find(|(s, _)| s == &me.site);
    let mut interface: Vec<&str> = Vec::new();
    let mut peer_sections: Vec<Vec<&str>> = Vec::new();
    let mut current: Option<&mut Vec<&str>> = None;
    for line in rendered.lines() {
        match line {
            "[Interface]" => current = Some(&mut interface),
            "[Peer]" => {
                peer_sections.push(Vec::new());
                current = peer_sections.last_mut();
            }
            _ => {
                if let Some(section) = current.as_deref_mut() {
                    section.push(line);
                }
            }
        }
    }
    let has = |section: &[&str], want: String| section.iter().any(|l| *l == want);
    let address = if site_mode {
        format!("Address = {}/32", me.overlay_ip)
    } else {
        format!("Address = {}/16", me.overlay_ip)
    };
    if !has(&interface, address) || !has(&interface, format!("ListenPort = {listen_port}")) {
        return false;
    }
    if site_mode {
        let Some((_, network)) = my_network else {
            return false;
        };
        if !has(&interface, format!("MTU = {}", network.mtu)) {
            return false;
        }
        let dns_line = interface.iter().find(|l| l.starts_with("DNS = "));
        if network.dns.is_empty() {
            if dns_line.is_some() {
                return false;
            }
        } else {
            let want = format!(
                "DNS = {}",
                network
                    .dns
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if dns_line.copied() != Some(want.as_str()) {
                return false;
            }
        }
    } else if interface
        .iter()
        .any(|l| l.starts_with("MTU = ") || l.starts_with("DNS = "))
    {
        return false;
    }
    let others: Vec<&EdgeRecord> = peers
        .iter()
        .filter(|p| !(p.site == me.site && p.edge == me.edge))
        .collect();
    if peer_sections.len() != others.len() {
        return false;
    }
    for peer in others {
        let Some(section) = peer_sections
            .iter()
            .find(|s| has(s, format!("PublicKey = {}", peer.public_key)))
        else {
            return false;
        };
        let allowed = if site_mode {
            let Some((_, network)) = networks.iter().find(|(s, _)| s == &peer.site) else {
                return false;
            };
            format!("AllowedIPs = {}/32, {}", peer.overlay_ip, network.lan)
        } else {
            format!("AllowedIPs = {}/32", peer.overlay_ip)
        };
        if !has(section, allowed) || !has(section, "PersistentKeepalive = 25".to_string()) {
            return false;
        }
        let endpoint_line = section.iter().find(|l| l.starts_with("Endpoint = "));
        match (&peer.endpoint, endpoint_line) {
            (Some(ep), Some(line)) if *line == format!("Endpoint = {ep}") => {}
            (None, None) => {}
            _ => return false,
        }
    }
    true
}

/// Sinh cấu hình WireGuard đầy đủ cho một edge từ danh sách peer + mạng
/// site đi kèm (đường tích hợp controller/edge thật, dùng chung cho gói
/// ký số và phản hồi PEERS):
/// - `networks` rỗng = gói cũ không có site network: dựng overlay như
///   trước (tương thích ngược), vẫn validate mọi bản ghi peer.
/// - `networks` không rỗng = chế độ site-to-site toàn phần: mọi site của
///   mọi peer (kể cả chính mình) phải có đúng một mạng, không mạng thừa
///   cho site không có peer, mỗi site đúng một edge (hai edge cùng site
///   chung LAN sẽ làm AllowedIPs mơ hồ nên bị từ chối), LAN không chồng
///   nhau/chồng overlay. Thiếu/thừa/chồng đều trả None để health-check
///   từ chối và rollback giữ nguyên bản đang chạy.
pub fn render_wireguard_with_site_networks(
    site: &str,
    edge: &str,
    peers: &[EdgeRecord],
    networks: &[(String, SiteNetwork)],
    private_key: &str,
    listen_port: u16,
) -> Option<String> {
    if listen_port == 0 || !valid_wireguard_public_key(private_key) || peers.is_empty() {
        return None;
    }
    // Mọi bản ghi phải chuẩn và không trùng danh tính/overlay/khoá.
    for (i, peer) in peers.iter().enumerate() {
        if !valid_edge_record(peer) {
            return None;
        }
        if peers[..i].iter().any(|p| {
            (p.site == peer.site && p.edge == peer.edge)
                || p.overlay_ip == peer.overlay_ip
                || p.public_key == peer.public_key
        }) {
            return None;
        }
    }
    let me = peers.iter().find(|p| p.site == site && p.edge == edge)?;
    let rendered = if networks.is_empty() {
        render_wireguard_config(me, peers, private_key, listen_port)
    } else {
        // Đúng một mạng cho mỗi site có peer, không thừa, không thiếu.
        let mut peer_sites: Vec<&str> = peers.iter().map(|p| p.site.as_str()).collect();
        peer_sites.sort_unstable();
        if peer_sites.windows(2).any(|w| w[0] == w[1]) {
            return None; // hai edge cùng site trong chế độ site network
        }
        let mut network_sites: Vec<&str> = networks.iter().map(|(s, _)| s.as_str()).collect();
        network_sites.sort_unstable();
        if network_sites.windows(2).any(|w| w[0] == w[1]) || network_sites != peer_sites {
            return None;
        }
        let network_of = |name: &str| networks.iter().find(|(s, _)| s == name).map(|(_, n)| n);
        let me_cfg = SiteConfig {
            edge: me,
            network: network_of(&me.site)?,
        };
        let peer_cfgs: Vec<SiteConfig> = peers
            .iter()
            .map(|p| network_of(&p.site).map(|network| SiteConfig { edge: p, network }))
            .collect::<Option<Vec<_>>>()?;
        render_site_wireguard_config(&me_cfg, &peer_cfgs, private_key, listen_port)?
    };
    rendered_matches(&rendered, me, peers, networks, listen_port).then_some(rendered)
}

/// Lớp lưu lượng của chính sách ứng dụng, khớp 3 SLA profile sẵn có.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficClass {
    Realtime,
    Business,
    Bulk,
}

impl TrafficClass {
    pub fn name(&self) -> &'static str {
        match self {
            TrafficClass::Realtime => "realtime",
            TrafficClass::Business => "business",
            TrafficClass::Bulk => "bulk",
        }
    }

    /// Nhãn fwmark để tc phân lớp (xem render_qos_tc_script).
    pub fn fwmark(&self) -> u32 {
        match self {
            TrafficClass::Realtime => 10,
            TrafficClass::Business => 20,
            TrafficClass::Bulk => 30,
        }
    }

    pub fn sla(&self) -> SlaProfile {
        match self {
            TrafficClass::Realtime => SlaProfile::REALTIME,
            TrafficClass::Business => SlaProfile::BUSINESS,
            TrafficClass::Bulk => SlaProfile::BULK,
        }
    }
}

/// Giao thức lớp vận chuyển để phân loại ứng dụng.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppProtocol {
    Tcp,
    Udp,
}

impl AppProtocol {
    pub fn parse(text: &str) -> Option<AppProtocol> {
        match text {
            "tcp" => Some(AppProtocol::Tcp),
            "udp" => Some(AppProtocol::Udp),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            AppProtocol::Tcp => "tcp",
            AppProtocol::Udp => "udp",
        }
    }
}

/// Kết quả phân loại: lớp, fwmark đi kèm và SLA của lớp.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AppClassification {
    pub class: TrafficClass,
    pub fwmark: u32,
    pub sla: SlaProfile,
}

/// Phân loại ứng dụng theo giao thức + cổng đích:
/// realtime = UDP 5060 (SIP) và UDP 16384..=32767 (RTP);
/// business = TCP 443/8443 (HTTPS/ERP), 3389 (RDP), 445 (SMB);
/// còn lại bulk. Cổng đúng nhưng sai giao thức không được nâng lớp.
pub fn classify_app(proto: AppProtocol, dst_port: u16) -> AppClassification {
    let class = match proto {
        AppProtocol::Udp if dst_port == 5060 || (16384..=32767).contains(&dst_port) => {
            TrafficClass::Realtime
        }
        AppProtocol::Tcp if matches!(dst_port, 443 | 8443 | 3389 | 445) => TrafficClass::Business,
        _ => TrafficClass::Bulk,
    };
    AppClassification {
        class,
        fwmark: class.fwmark(),
        sla: class.sla(),
    }
}

/// Tên giao diện Linux hợp lệ cho script tc: tối đa 15 ký tự chữ/số và
/// `.` `_` `-`, không bắt đầu bằng `-`/`.` — chặn chèn lệnh shell vì tên
/// được in thẳng vào script.
pub fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with(['-', '.'])
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Sinh script tc HTB 3 lớp theo fwmark của classify_app: realtime
/// (prio 0) đảm bảo 20% băng thông, business (prio 1) 50%, bulk
/// (prio 2, mặc định) phần còn lại; mọi lớp ceil bằng tổng, lá
/// fq_codel. Chỉ sinh chuỗi để xét duyệt, không tự chạy. Từ chối tên
/// giao diện sai hoặc tổng băng thông ngoài 1..=100_000 Mbit/s.
pub fn render_qos_tc_script(iface: &str, total_mbit: u32) -> Option<String> {
    if !valid_interface_name(iface) || !(1..=100_000).contains(&total_mbit) {
        return None;
    }
    // Tính theo kbit để tổng nhỏ (1 Mbit/s) vẫn chia đúng tỉ lệ.
    let total_kbit = u64::from(total_mbit) * 1000;
    let realtime_kbit = total_kbit * 20 / 100;
    let business_kbit = total_kbit * 50 / 100;
    let bulk_kbit = total_kbit - realtime_kbit - business_kbit;
    let mut out = String::new();
    out.push_str("#!/bin/sh\n");
    out.push_str("# Sinh tu dong boi sdwan-edge — xem xet truoc khi chay\n");
    out.push_str("set -eu\n");
    out.push_str(&format!(
        "tc qdisc del dev {iface} root 2>/dev/null || true\n"
    ));
    out.push_str(&format!(
        "tc qdisc add dev {iface} root handle 1: htb default 30\n"
    ));
    out.push_str(&format!(
        "tc class add dev {iface} parent 1: classid 1:1 htb rate {total_kbit}kbit ceil {total_kbit}kbit\n"
    ));
    for (class, rate_kbit, prio) in [
        (TrafficClass::Realtime, realtime_kbit, 0),
        (TrafficClass::Business, business_kbit, 1),
        (TrafficClass::Bulk, bulk_kbit, 2),
    ] {
        let mark = class.fwmark();
        out.push_str(&format!(
            "tc class add dev {iface} parent 1:1 classid 1:{mark} htb rate {rate_kbit}kbit ceil {total_kbit}kbit prio {prio}\n"
        ));
        out.push_str(&format!(
            "tc qdisc add dev {iface} parent 1:{mark} handle {mark}: fq_codel\n"
        ));
        out.push_str(&format!(
            "tc filter add dev {iface} parent 1: protocol ip prio {} handle {mark} fw flowid 1:{mark}\n",
            prio + 1
        ));
    }
    Some(out)
}

/// Sức khoẻ một tunnel WireGuard từ tuổi handshake và lưu lượng gần nhất.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelHealth {
    Healthy,
    Degraded,
    Down,
}

impl TunnelHealth {
    pub fn as_str(&self) -> &'static str {
        match self {
            TunnelHealth::Healthy => "healthy",
            TunnelHealth::Degraded => "degraded",
            TunnelHealth::Down => "down",
        }
    }

    pub fn is_healthy(&self) -> bool {
        *self == TunnelHealth::Healthy
    }
}

/// Tuổi handshake tối đa còn coi tunnel sống (WireGuard loại khoá phiên
/// sau 180 giây không handshake mới).
pub const HANDSHAKE_MAX_AGE_S: u64 = 180;

/// Đánh giá tunnel: chưa từng handshake hoặc handshake cũ hơn 180 giây
/// là Down; handshake còn mới nhưng gửi đi mà không nhận về byte nào
/// (rx_delta = 0, tx_delta > 0) là Degraded — dấu hiệu đường một chiều;
/// còn lại Healthy, kể cả tunnel rảnh (rx = tx = 0).
pub fn evaluate_tunnel_health(
    handshake_age_s: Option<u64>,
    rx_delta: u64,
    tx_delta: u64,
) -> TunnelHealth {
    match handshake_age_s {
        None => TunnelHealth::Down,
        Some(age) if age > HANDSHAKE_MAX_AGE_S => TunnelHealth::Down,
        Some(_) if rx_delta == 0 && tx_delta > 0 => TunnelHealth::Degraded,
        Some(_) => TunnelHealth::Healthy,
    }
}

#[cfg(test)]
mod phase4_tests {
    use super::*;

    fn site(
        name: &str,
        overlay: &str,
        key: &str,
        lan: &str,
        mtu: u16,
        dns: &[&str],
    ) -> (EdgeRecord, SiteNetwork) {
        (
            EdgeRecord {
                site: name.into(),
                edge: "edge-1".into(),
                public_key: key.into(),
                overlay_ip: overlay.into(),
                endpoint: None,
                cert_fingerprint: None,
            },
            SiteNetwork {
                lan: Cidr::parse(lan).unwrap(),
                mtu,
                dns: dns.iter().map(|d| d.parse().unwrap()).collect(),
            },
        )
    }

    const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KEY_B: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    const KEY_C: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

    #[test]
    fn cidr_parse_accepts_canonical_and_rejects_the_rest() {
        assert_eq!(
            Cidr::parse("192.168.1.0/24").unwrap().to_string(),
            "192.168.1.0/24"
        );
        assert!(Cidr::parse("0.0.0.0/0").is_some());
        assert!(Cidr::parse("192.168.1.7/32").is_some());
        assert!(Cidr::parse("10.0.0.0/8").is_some());
        for bad in [
            "192.168.1.1/24",   // bit host chưa chuẩn hoá
            "192.168.1.0/33",   // prefix quá lớn
            "192.168.1.0/-1",   // prefix âm
            "192.168.1.0/024",  // số 0 dẫn đầu ở prefix
            "192.168.01.0/24",  // số 0 dẫn đầu ở địa chỉ
            "192.168.1.0",      // thiếu prefix
            "192.168.1.0/",     // prefix rỗng
            "/24",              // thiếu địa chỉ
            "192.168.1.0/24 ",  // khoảng trắng thừa
            " 192.168.1.0/24",  // khoảng trắng đầu
            "192.168.1.0/24/1", // thừa dấu gạch
            "2001:db8::/32",    // IPv6 không thuộc kiểu này
            "192.168.1.256/24", // octet quá lớn
            "",
        ] {
            assert!(Cidr::parse(bad).is_none(), "{bad}");
        }
        assert!(Cidr::new(Ipv4Addr::new(192, 168, 1, 1), 24).is_none());
        assert!(Cidr::new(Ipv4Addr::new(192, 168, 1, 0), 33).is_none());
    }

    #[test]
    fn cidr_contains_and_overlaps_boundaries() {
        let lan = Cidr::parse("192.168.1.0/24").unwrap();
        assert!(lan.contains(Ipv4Addr::new(192, 168, 1, 0)));
        assert!(lan.contains(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!lan.contains(Ipv4Addr::new(192, 168, 2, 1)));
        assert_eq!(lan.last_address(), Ipv4Addr::new(192, 168, 1, 255));
        let all = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(all.contains(Ipv4Addr::new(203, 0, 113, 9)));
        assert!(all.overlaps(&lan));
        let host = Cidr::parse("192.168.1.7/32").unwrap();
        assert!(host.contains(Ipv4Addr::new(192, 168, 1, 7)));
        assert!(!host.contains(Ipv4Addr::new(192, 168, 1, 8)));
        assert!(lan.overlaps(&host), "dải con phải chồng dải cha");
        let neighbour = Cidr::parse("192.168.2.0/24").unwrap();
        assert!(!lan.overlaps(&neighbour), "kề nhau không chồng");
        let half = Cidr::parse("192.168.1.128/25").unwrap();
        assert!(lan.overlaps(&half) && half.overlaps(&lan));
        assert!(!half.overlaps(&Cidr::parse("192.168.1.0/25").unwrap()));
    }

    #[test]
    fn site_network_validate_mtu_dns_and_overlay() {
        let ok = |mtu: u16, dns: &[&str], lan: &str| {
            site("hub", "10.77.0.1", KEY_A, lan, mtu, dns)
                .1
                .validate()
                .is_ok()
        };
        assert!(ok(576, &[], "192.168.1.0/24"), "MTU biên dưới");
        assert!(
            ok(9000, &["1.1.1.1", "8.8.8.8"], "192.168.1.0/24"),
            "MTU biên trên"
        );
        assert!(!ok(575, &[], "192.168.1.0/24"), "MTU quá nhỏ");
        assert!(!ok(9001, &[], "192.168.1.0/24"), "MTU quá lớn");
        assert!(!ok(0, &[], "192.168.1.0/24"), "MTU 0");
        assert!(!ok(1420, &["0.0.0.0"], "192.168.1.0/24"), "DNS unspecified");
        assert!(
            !ok(1420, &["255.255.255.255"], "192.168.1.0/24"),
            "DNS broadcast"
        );
        assert!(!ok(1420, &["224.0.0.1"], "192.168.1.0/24"), "DNS multicast");
        assert!(
            !ok(1420, &["1.1.1.1", "1.1.1.1"], "192.168.1.0/24"),
            "DNS trùng"
        );
        assert!(
            !ok(
                1420,
                &[
                    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "9.9.9.10", "1.1.1.2",
                    "1.1.1.3", "1.1.1.4"
                ],
                "192.168.1.0/24"
            ),
            "quá 8 DNS"
        );
        assert!(!ok(1420, &[], "10.77.5.0/24"), "LAN trong overlay");
        assert!(!ok(1420, &[], "10.76.0.0/15"), "LAN trùm overlay");
        assert!(ok(1420, &[], "10.78.0.0/16"), "LAN kề overlay thì được");
        // Dải đặc biệt và prefix quá nhỏ không bao giờ là LAN site.
        for (lan, why) in [
            ("0.0.0.0/0", "LAN mặc định"),
            ("0.0.0.0/8", "dải this-host"),
            ("127.0.0.0/8", "loopback"),
            ("127.5.0.0/16", "trong loopback"),
            ("126.0.0.0/7", "trùm một phần loopback"),
            ("224.0.0.0/4", "multicast"),
            ("239.0.0.0/8", "trong multicast"),
            ("240.0.0.0/4", "reserved"),
            ("255.255.255.0/24", "chứa broadcast"),
            ("192.168.1.0/31", "prefix /31"),
            ("192.168.1.7/32", "prefix /32"),
        ] {
            assert!(!ok(1420, &[], lan), "{why}: {lan}");
        }
        assert!(
            ok(1420, &[], "192.168.1.0/30"),
            "LAN /30 nhỏ nhất còn dùng được"
        );
        assert!(ok(1420, &[], "223.0.0.0/8"), "kề multicast thì được");
    }

    #[test]
    fn render_site_config_full_shape() {
        let (me_edge, me_net) = site(
            "hub",
            "10.77.0.1",
            KEY_A,
            "192.168.1.0/24",
            1420,
            &["192.168.1.1", "1.1.1.1"],
        );
        let (mut peer_edge, peer_net) =
            site("branch", "10.77.0.2", KEY_B, "192.168.2.0/24", 1400, &[]);
        peer_edge.endpoint = Some("203.0.113.10:51820".into());
        let me = SiteConfig {
            edge: &me_edge,
            network: &me_net,
        };
        let peer = SiteConfig {
            edge: &peer_edge,
            network: &peer_net,
        };
        // Peer list chứa chính mình: bị bỏ qua, không tự chồng LAN.
        let cfg = render_site_wireguard_config(&me, &[me, peer], KEY_C, 51820).unwrap();
        assert!(cfg.contains("Address = 10.77.0.1/32"), "{cfg}");
        assert!(cfg.contains("ListenPort = 51820"));
        assert!(cfg.contains("MTU = 1420"));
        assert!(cfg.contains("DNS = 192.168.1.1, 1.1.1.1"));
        assert!(cfg.contains("AllowedIPs = 10.77.0.2/32, 192.168.2.0/24"));
        assert!(cfg.contains("Endpoint = 203.0.113.10:51820"));
        assert!(cfg.contains("PersistentKeepalive = 25"));
        assert_eq!(cfg.matches("[Peer]").count(), 1);
        // Không DNS thì không có dòng DNS.
        let (me_edge2, me_net2) = site("hub", "10.77.0.1", KEY_A, "192.168.1.0/24", 1420, &[]);
        let me2 = SiteConfig {
            edge: &me_edge2,
            network: &me_net2,
        };
        let cfg2 = render_site_wireguard_config(&me2, &[peer], KEY_C, 51820).unwrap();
        assert!(!cfg2.contains("DNS ="), "{cfg2}");
    }

    #[test]
    fn render_site_config_rejects_overlaps_and_bad_inputs() {
        let (me_edge, me_net) = site("hub", "10.77.0.1", KEY_A, "192.168.1.0/24", 1420, &[]);
        let me = SiteConfig {
            edge: &me_edge,
            network: &me_net,
        };
        let render = |peer: &SiteConfig| render_site_wireguard_config(&me, &[*peer], KEY_C, 51820);
        // LAN peer trùng LAN của mình.
        let (e, n) = site("branch", "10.77.0.2", KEY_B, "192.168.1.128/25", 1420, &[]);
        assert!(
            render(&SiteConfig {
                edge: &e,
                network: &n
            })
            .is_none(),
            "chồng LAN mình"
        );
        // LAN peer chồng overlay.
        let (e, n) = site("branch", "10.77.0.2", KEY_B, "10.77.9.0/24", 1420, &[]);
        assert!(
            render(&SiteConfig {
                edge: &e,
                network: &n
            })
            .is_none(),
            "chồng overlay"
        );
        // MTU peer sai / DNS peer sai.
        let (e, n) = site("branch", "10.77.0.2", KEY_B, "192.168.2.0/24", 100, &[]);
        assert!(
            render(&SiteConfig {
                edge: &e,
                network: &n
            })
            .is_none(),
            "MTU peer sai"
        );
        let (e, n) = site(
            "branch",
            "10.77.0.2",
            KEY_B,
            "192.168.2.0/24",
            1420,
            &["0.0.0.0"],
        );
        assert!(
            render(&SiteConfig {
                edge: &e,
                network: &n
            })
            .is_none(),
            "DNS peer sai"
        );
        // Trùng overlay với mình, khoá peer hỏng, endpoint hỏng.
        let (e, n) = site("branch", "10.77.0.1", KEY_B, "192.168.2.0/24", 1420, &[]);
        assert!(
            render(&SiteConfig {
                edge: &e,
                network: &n
            })
            .is_none(),
            "trùng overlay"
        );
        let (e, n) = site("branch", "10.77.0.2", "short=", "192.168.2.0/24", 1420, &[]);
        assert!(
            render(&SiteConfig {
                edge: &e,
                network: &n
            })
            .is_none(),
            "khoá peer hỏng"
        );
        let (mut e, n) = site("branch", "10.77.0.2", KEY_B, "192.168.2.0/24", 1420, &[]);
        e.endpoint = Some("host khong hop le:51820".into());
        assert!(
            render(&SiteConfig {
                edge: &e,
                network: &n
            })
            .is_none(),
            "endpoint hỏng"
        );
        // Hai peer chồng LAN nhau.
        let (e1, n1) = site("branch-a", "10.77.0.2", KEY_B, "192.168.2.0/24", 1420, &[]);
        let (e2, n2) = site(
            "branch-b",
            "10.77.0.3",
            KEY_C,
            "192.168.2.128/25",
            1420,
            &[],
        );
        let p1 = SiteConfig {
            edge: &e1,
            network: &n1,
        };
        let p2 = SiteConfig {
            edge: &e2,
            network: &n2,
        };
        assert!(
            render_site_wireguard_config(&me, &[p1, p2], KEY_C, 51820).is_none(),
            "hai peer chồng LAN"
        );
        // Peer cùng site+edge với mình nhưng khác dữ liệu: xung đột,
        // phải từ chối thay vì lặng lẽ bỏ qua (bản trùng khớp hệt mình
        // vẫn bị bỏ qua, xem render_site_config_full_shape).
        for (overlay, key, lan, why) in [
            ("10.77.0.9", KEY_A, "192.168.1.0/24", "khác overlay"),
            ("10.77.0.1", KEY_B, "192.168.1.0/24", "khác khoá"),
            ("10.77.0.1", KEY_A, "192.168.9.0/24", "khác LAN"),
        ] {
            let (e, n) = site("hub", overlay, key, lan, 1420, &[]);
            assert!(
                render(&SiteConfig {
                    edge: &e,
                    network: &n
                })
                .is_none(),
                "trùng danh tính mình nhưng {why}"
            );
        }
        // Cổng nghe 0 và khoá riêng hỏng.
        assert!(render_site_wireguard_config(&me, &[p1], KEY_C, 0).is_none());
        assert!(render_site_wireguard_config(&me, &[p1], "hong", 51820).is_none());
        // MTU của chính mình sai.
        let (e, n) = site("hub", "10.77.0.1", KEY_A, "192.168.1.0/24", 9001, &[]);
        let bad_me = SiteConfig {
            edge: &e,
            network: &n,
        };
        assert!(render_site_wireguard_config(&bad_me, &[p1], KEY_C, 51820).is_none());
    }

    #[test]
    fn classify_app_rules_and_boundaries() {
        let class = |p: AppProtocol, port: u16| classify_app(p, port).class;
        // Realtime: SIP + dải RTP, đúng biên.
        assert_eq!(class(AppProtocol::Udp, 5060), TrafficClass::Realtime);
        assert_eq!(class(AppProtocol::Udp, 16384), TrafficClass::Realtime);
        assert_eq!(class(AppProtocol::Udp, 32767), TrafficClass::Realtime);
        assert_eq!(class(AppProtocol::Udp, 16383), TrafficClass::Bulk);
        assert_eq!(class(AppProtocol::Udp, 32768), TrafficClass::Bulk);
        assert_eq!(class(AppProtocol::Udp, 5061), TrafficClass::Bulk);
        // Business: chỉ TCP.
        for port in [443, 8443, 3389, 445] {
            assert_eq!(
                class(AppProtocol::Tcp, port),
                TrafficClass::Business,
                "{port}"
            );
            assert_eq!(
                class(AppProtocol::Udp, port),
                TrafficClass::Bulk,
                "udp {port}"
            );
        }
        // Sai giao thức không nâng lớp; còn lại bulk.
        assert_eq!(class(AppProtocol::Tcp, 5060), TrafficClass::Bulk);
        assert_eq!(class(AppProtocol::Tcp, 20000), TrafficClass::Bulk);
        assert_eq!(class(AppProtocol::Tcp, 80), TrafficClass::Bulk);
        assert_eq!(class(AppProtocol::Udp, 53), TrafficClass::Bulk);
        assert_eq!(class(AppProtocol::Tcp, 0), TrafficClass::Bulk);
        assert_eq!(class(AppProtocol::Udp, 65535), TrafficClass::Bulk);
        // fwmark + SLA đi kèm đúng lớp.
        let rt = classify_app(AppProtocol::Udp, 5060);
        assert_eq!((rt.fwmark, rt.sla), (10, SlaProfile::REALTIME));
        let biz = classify_app(AppProtocol::Tcp, 443);
        assert_eq!((biz.fwmark, biz.sla), (20, SlaProfile::BUSINESS));
        let bulk = classify_app(AppProtocol::Tcp, 80);
        assert_eq!((bulk.fwmark, bulk.sla), (30, SlaProfile::BULK));
        assert_eq!(AppProtocol::parse("udp"), Some(AppProtocol::Udp));
        assert_eq!(AppProtocol::parse("tcp"), Some(AppProtocol::Tcp));
        assert_eq!(AppProtocol::parse("UDP"), None);
        assert_eq!(AppProtocol::parse("icmp"), None);
    }

    #[test]
    fn qos_script_shape_rates_and_validation() {
        let script = render_qos_tc_script("eth0", 100).unwrap();
        assert!(script.starts_with("#!/bin/sh\n"), "{script}");
        assert!(script.contains("tc qdisc add dev eth0 root handle 1: htb default 30"));
        // 100 Mbit: realtime 20, business 50, bulk 30 (kbit), ceil = tổng.
        assert!(
            script.contains("classid 1:10 htb rate 20000kbit ceil 100000kbit prio 0"),
            "{script}"
        );
        assert!(script.contains("classid 1:20 htb rate 50000kbit ceil 100000kbit prio 1"));
        assert!(script.contains("classid 1:30 htb rate 30000kbit ceil 100000kbit prio 2"));
        assert_eq!(script.matches("fq_codel").count(), 3);
        for mark in [10, 20, 30] {
            assert!(
                script.contains(&format!("handle {mark} fw flowid 1:{mark}")),
                "filter fwmark {mark}"
            );
        }
        // Tổng nhỏ vẫn chia đúng tỉ lệ theo kbit, không rate 0.
        let small = render_qos_tc_script("wg0", 1).unwrap();
        assert!(small.contains("classid 1:10 htb rate 200kbit ceil 1000kbit"));
        assert!(small.contains("classid 1:30 htb rate 300kbit ceil 1000kbit"));
        // Tên giao diện / băng thông sai bị từ chối, kể cả chèn lệnh.
        for bad_iface in [
            "",
            "eth0;rm -rf /",
            "eth 0",
            "-eth0",
            ".eth0",
            "a..b",
            "1234567890123456",
            "eth0$(id)",
        ] {
            assert!(
                render_qos_tc_script(bad_iface, 100).is_none(),
                "{bad_iface}"
            );
        }
        assert!(render_qos_tc_script("eth0", 0).is_none());
        assert!(render_qos_tc_script("eth0", 100_001).is_none());
        assert!(render_qos_tc_script("enp0s3.100", 1000).is_some());
    }

    #[test]
    fn tunnel_health_rules_and_boundaries() {
        assert_eq!(evaluate_tunnel_health(None, 0, 0), TunnelHealth::Down);
        assert_eq!(evaluate_tunnel_health(None, 100, 100), TunnelHealth::Down);
        assert_eq!(
            evaluate_tunnel_health(Some(181), 100, 100),
            TunnelHealth::Down
        );
        assert_eq!(
            evaluate_tunnel_health(Some(10_000), 0, 5),
            TunnelHealth::Down
        );
        // Biên 180 giây chưa Down.
        assert_eq!(
            evaluate_tunnel_health(Some(180), 100, 100),
            TunnelHealth::Healthy
        );
        assert_eq!(evaluate_tunnel_health(Some(0), 1, 1), TunnelHealth::Healthy);
        // Gửi mà không nhận: Degraded.
        assert_eq!(
            evaluate_tunnel_health(Some(10), 0, 1),
            TunnelHealth::Degraded
        );
        assert_eq!(
            evaluate_tunnel_health(Some(180), 0, 999),
            TunnelHealth::Degraded
        );
        // Rảnh hoàn toàn với handshake mới: Healthy.
        assert_eq!(
            evaluate_tunnel_health(Some(10), 0, 0),
            TunnelHealth::Healthy
        );
        // Chỉ nhận: Healthy.
        assert_eq!(
            evaluate_tunnel_health(Some(10), 500, 0),
            TunnelHealth::Healthy
        );
        assert!(TunnelHealth::Healthy.is_healthy());
        assert!(!TunnelHealth::Degraded.is_healthy());
        assert!(!TunnelHealth::Down.is_healthy());
        assert_eq!(TunnelHealth::Degraded.as_str(), "degraded");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_provider_is_narrowed_to_one_suite_group_and_scheme() {
        let provider = tls_provider();
        assert_eq!(provider.cipher_suites.len(), 1);
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.signature_verification_algorithms.all.len(), 1);
        assert_eq!(provider.signature_verification_algorithms.mapping.len(), 1);
        assert_eq!(
            provider.signature_verification_algorithms.mapping[0].0,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256
        );
    }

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
        // Ký tự thứ 43 canonical gồm cả chữ số (chỉ số 52/56/60):
        // khoá ngẫu nhiên thật kết thúc 0=/4=/8= phải được nhận.
        for tail in ["0=", "4=", "8="] {
            let key = format!("{}{tail}", "A".repeat(42));
            assert!(valid_wireguard_public_key(&key), "{key}");
        }
        for tail in ["1=", "5=", "9=", "+=", "/="] {
            let key = format!("{}{tail}", "A".repeat(42));
            assert!(!valid_wireguard_public_key(&key), "{key}");
        }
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
    /// Các dòng CLASS/SITE/PEER đã chuẩn hoá (thứ tự cố định do nơi phát hành xếp).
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
    /// tên hợp lệ, phiên bản thập phân chuẩn, dòng CLASS/SITE/PEER đúng grammar,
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
        let mut sites: Vec<String> = Vec::new();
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
                ["SITE", ..] => {
                    // Grammar + validate từng mạng site ngay ở parse;
                    // quan hệ SITE<->PEER (thiếu/thừa/chồng LAN giữa các
                    // site) là health-check ngữ nghĩa ở render_wireguard,
                    // để gói ký sai quan hệ bị rollback thay vì áp một nửa.
                    match parse_site_line(line) {
                        Some((name, _)) if !sites.contains(&name) => {
                            sites.push(name);
                            true
                        }
                        _ => false,
                    }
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

    /// Danh sách peer trong gói, phân tích lại nghiêm ngặt (không tin
    /// rằng gói chắc chắn đi qua `parse`: struct có thể dựng tay). Dòng
    /// lạ ngoài CLASS/PEER/SITE, peer trùng danh tính/overlay/khoá hoặc
    /// trường không chuẩn đều trả None.
    pub fn peer_records(&self) -> Option<Vec<EdgeRecord>> {
        let mut peers: Vec<EdgeRecord> = Vec::new();
        for line in &self.lines {
            let f: Vec<&str> = line.split(' ').collect();
            match f.as_slice() {
                ["CLASS", ..] | ["SITE", ..] => {}
                ["PEER", s, e, key, ip, ep] => {
                    let record = EdgeRecord {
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
                    };
                    if !valid_edge_record(&record)
                        || peers.iter().any(|p: &EdgeRecord| {
                            (p.site == record.site && p.edge == record.edge)
                                || p.overlay_ip == record.overlay_ip
                                || p.public_key == record.public_key
                        })
                    {
                        return None;
                    }
                    peers.push(record);
                }
                _ => return None,
            }
        }
        Some(peers)
    }

    /// Mạng site trong gói (dòng SITE), phân tích lại nghiêm ngặt như
    /// `peer_records`. Gói cũ không có SITE trả danh sách rỗng (overlay).
    pub fn site_networks(&self) -> Option<Vec<(String, SiteNetwork)>> {
        let mut networks: Vec<(String, SiteNetwork)> = Vec::new();
        for line in &self.lines {
            let f: Vec<&str> = line.split(' ').collect();
            match f.as_slice() {
                ["CLASS", ..] | ["PEER", ..] => {}
                ["SITE", ..] => {
                    let (name, network) = parse_site_line(line)?;
                    if networks.iter().any(|(s, _)| s == &name) {
                        return None;
                    }
                    networks.push((name, network));
                }
                _ => return None,
            }
        }
        Some(networks)
    }

    /// Health-check ngữ nghĩa + sinh cấu hình WireGuard đầy đủ từ gói đã
    /// kiểm chữ ký: peer khớp người nhận, subnet hợp lệ/không chồng lấn
    /// nguy hiểm, AllowedIPs/endpoint/MTU/DNS trong bản dựng đúng gói.
    /// None = health fail, nơi gọi phải rollback giữ nguyên bản đang chạy.
    pub fn render_wireguard(&self, private_key: &str, listen_port: u16) -> Option<String> {
        render_wireguard_with_site_networks(
            &self.site,
            &self.edge,
            &self.peer_records()?,
            &self.site_networks()?,
            private_key,
            listen_port,
        )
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

/// Giải mã hex dạng chuẩn duy nhất: chữ thường, độ dài chẵn. Dạng hoa
/// hoặc dấu `+` mà `u8::from_str_radix` vẫn nhận bị từ chối, khớp với
/// mọi nơi sinh hex trong hệ thống (vân tay, khoá ký, muối/nonce sao
/// lưu) để một giá trị không có hai cách viết.
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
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

#[cfg(test)]
mod site_line_fuzz_tests {
    use super::*;

    #[test]
    fn site_line_fuzz_mutations_never_panic_and_roundtrip() {
        // Fuzz xác định theo hạt giống cho dòng SITE: không panic, và
        // dòng nhận được luôn render lại thành dòng parse ra cùng mạng.
        let seed = "SITE branch 192.168.60.0/24 1420 192.168.60.10,192.168.60.11";
        assert!(parse_site_line(seed).is_some());
        let mut state: u64 = 0x517e_2026_1227;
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
                    _ => bytes.insert(i, b' '),
                }
            }
            let line = String::from_utf8_lossy(&bytes);
            if let Some((site, network)) = parse_site_line(&line) {
                let rendered =
                    render_site_line(&site, network.lan, Some(network.mtu), &network.dns);
                assert_eq!(parse_site_line(&rendered), Some((site, network)));
            }
        }
    }
}

#[cfg(test)]
mod site_integration_tests {
    use super::*;

    const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KEY_B: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    const KEY_C: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

    fn bundle(site_lines: &[&str]) -> SignedConfig {
        let mut lines = vec![
            "CLASS realtime max_latency_ms=150".to_string(),
            "CLASS business max_latency_ms=250".to_string(),
            "CLASS bulk max_latency_ms=500".to_string(),
        ];
        lines.extend(site_lines.iter().map(|s| s.to_string()));
        lines.push(format!("PEER hub edge-1 {KEY_A} 10.77.0.1 -"));
        lines.push(format!(
            "PEER branch edge-2 {KEY_B} 10.77.0.2 203.0.113.10:51820"
        ));
        SignedConfig {
            version: 9,
            site: "hub".to_string(),
            edge: "edge-1".to_string(),
            lines,
        }
    }

    #[test]
    fn legacy_bundle_without_site_renders_overlay() {
        let cfg = bundle(&[]);
        let rendered = cfg.render_wireguard(KEY_C, 51820).unwrap();
        assert!(rendered.contains("Address = 10.77.0.1/16"), "{rendered}");
        assert!(
            rendered.contains("AllowedIPs = 10.77.0.2/32\n"),
            "{rendered}"
        );
        assert!(!rendered.contains("MTU ="), "{rendered}");
        // Parse khứ hồi gói cũ vẫn được (tương thích ngược).
        let lines: Vec<String> = cfg
            .canonical()
            .lines()
            .skip(1)
            .map(str::to_string)
            .collect();
        assert_eq!(SignedConfig::parse(&lines), Some(cfg));
    }

    #[test]
    fn site_bundle_renders_full_site_config() {
        let cfg = bundle(&[
            "SITE hub 192.168.50.0/24 1420 192.168.50.10",
            "SITE branch 192.168.60.0/24 - -",
        ]);
        let rendered = cfg.render_wireguard(KEY_C, 51820).unwrap();
        assert!(rendered.contains("Address = 10.77.0.1/32"), "{rendered}");
        assert!(rendered.contains("MTU = 1420"), "{rendered}");
        assert!(rendered.contains("DNS = 192.168.50.10"), "{rendered}");
        assert!(
            rendered.contains("AllowedIPs = 10.77.0.2/32, 192.168.60.0/24"),
            "{rendered}"
        );
        assert!(
            rendered.contains("Endpoint = 203.0.113.10:51820"),
            "{rendered}"
        );
        // MTU/DNS vắng mặt ở phía branch: mặc định 1420, không dòng DNS.
        let mut branch_cfg = cfg.clone();
        branch_cfg.site = "branch".to_string();
        branch_cfg.edge = "edge-2".to_string();
        let rendered = branch_cfg.render_wireguard(KEY_C, 51820).unwrap();
        assert!(rendered.contains("MTU = 1420"), "{rendered}");
        assert!(!rendered.contains("DNS ="), "{rendered}");
        assert!(
            rendered.contains("AllowedIPs = 10.77.0.1/32, 192.168.50.0/24"),
            "{rendered}"
        );
        // Parse khứ hồi gói có SITE.
        let lines: Vec<String> = cfg
            .canonical()
            .lines()
            .skip(1)
            .map(str::to_string)
            .collect();
        assert_eq!(SignedConfig::parse(&lines), Some(cfg));
    }

    #[test]
    fn site_bundle_semantic_failures_are_rejected() {
        // Thiếu mạng của một site peer (một phần) -> health fail.
        assert!(bundle(&["SITE hub 192.168.50.0/24 - -"])
            .render_wireguard(KEY_C, 51820)
            .is_none());
        // Mạng thừa cho site không có peer.
        assert!(bundle(&[
            "SITE hub 192.168.50.0/24 - -",
            "SITE branch 192.168.60.0/24 - -",
            "SITE ghost 192.168.70.0/24 - -",
        ])
        .render_wireguard(KEY_C, 51820)
        .is_none());
        // LAN hai site chồng nhau.
        assert!(bundle(&[
            "SITE hub 192.168.50.0/24 - -",
            "SITE branch 192.168.50.128/25 - -",
        ])
        .render_wireguard(KEY_C, 51820)
        .is_none());
        // LAN chồng overlay / dải đặc biệt / MTU sai / DNS sai.
        for bad in [
            "SITE branch 10.77.9.0/24 - -",
            "SITE branch 127.0.0.0/8 - -",
            "SITE branch 0.0.0.0/0 - -",
            "SITE branch 192.168.60.0/24 100 -",
            "SITE branch 192.168.60.0/24 01420 -",
            "SITE branch 192.168.60.0/24 - 0.0.0.0",
            "SITE branch 192.168.60.0/24 - 1.1.1.1,1.1.1.1",
            "SITE branch 192.168.60.1/24 - -",
        ] {
            assert!(
                bundle(&["SITE hub 192.168.50.0/24 - -", bad])
                    .render_wireguard(KEY_C, 51820)
                    .is_none(),
                "{bad}"
            );
        }
        // Người nhận không có trong danh sách peer.
        let mut cfg = bundle(&[
            "SITE hub 192.168.50.0/24 - -",
            "SITE branch 192.168.60.0/24 - -",
        ]);
        cfg.edge = "edge-9".to_string();
        assert!(cfg.render_wireguard(KEY_C, 51820).is_none());
        // Hai edge cùng site trong chế độ site network: AllowedIPs mơ hồ.
        let mut cfg = bundle(&[
            "SITE hub 192.168.50.0/24 - -",
            "SITE branch 192.168.60.0/24 - -",
        ]);
        cfg.lines
            .push(format!("PEER hub edge-3 {KEY_C} 10.77.0.3 -"));
        assert!(cfg.render_wireguard(KEY_C, 51820).is_none());
    }

    #[test]
    fn parse_rejects_bad_site_lines_and_tamper_breaks_signature() {
        let base: Vec<String> = bundle(&[
            "SITE hub 192.168.50.0/24 1420 192.168.50.10",
            "SITE branch 192.168.60.0/24 - -",
        ])
        .canonical()
        .lines()
        .skip(1)
        .map(str::to_string)
        .collect();
        assert!(SignedConfig::parse(&base).is_some());
        let mut dup = base.clone();
        dup.push("SITE hub 192.168.99.0/24 - -".to_string());
        assert!(SignedConfig::parse(&dup).is_none(), "trùng SITE");
        for bad in [
            "SITE branch 192.168.60.0/24",
            "SITE branch 192.168.60.0/24 - - extra",
            "SITE Branch 192.168.60.0/24 - -",
            "SITE branch 192.168.60.0/33 - -",
            "SITE branch 192.168.60.0/24 - 1.1.1.1, 8.8.8.8",
        ] {
            let mut lines = base.clone();
            lines.push(bad.to_string());
            assert!(SignedConfig::parse(&lines).is_none(), "{bad}");
        }
        // Sửa LAN sau khi ký: chữ ký không còn khớp.
        let cfg = bundle(&[
            "SITE hub 192.168.50.0/24 - -",
            "SITE branch 192.168.60.0/24 - -",
        ]);
        let seed = [7u8; 32];
        let sig = cfg.sign(&seed);
        assert!(cfg.verify(&signing_public_key_hex(&seed), &sig));
        let forged = bundle(&["SITE hub 192.168.50.0/24 - -", "SITE branch 10.0.0.0/8 - -"]);
        assert!(!forged.verify(&signing_public_key_hex(&seed), &sig));
    }
}

#[cfg(test)]
mod parser_fuzz_expanded_tests {
    use super::*;

    /// Fuzz xác định cho các parser còn lại của core: CIDR, hex và sổ
    /// neo tin cậy. Bất biến: không panic; nhận được thì dạng chuẩn
    /// khứ hồi (render/encode lại parse ra cùng giá trị).
    #[test]
    fn cidr_hex_anchor_fuzz_mutations_stay_canonical() {
        let anchor_key = signing_public_key_hex(&[3u8; 32]);
        let seeds: Vec<String> = vec![
            "192.168.60.0/24".to_string(),
            "10.77.0.0/16".to_string(),
            anchor_key.clone(),
            format!("{anchor_key}\tactive\n"),
        ];
        assert!(Cidr::parse(&seeds[0]).is_some());
        assert_eq!(hex_decode(&seeds[2]).map(|v| v.len()), Some(32));
        assert!(TrustAnchor::parse(&seeds[3]).is_some());
        // Dạng không chuẩn bị từ chối rõ, không chỉ qua fuzz.
        assert!(hex_decode(&anchor_key.to_uppercase()).is_none());
        assert!(hex_decode("+f").is_none());
        assert!(hex_decode("abc").is_none());
        let mut state: u64 = 0x51d7_2026_1227;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..6000 {
            let seed = &seeds[(next() as usize) % seeds.len()];
            let mut bytes = seed.clone().into_bytes();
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
                    _ => bytes.insert(i, b'/'),
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            if let Some(cidr) = Cidr::parse(&text) {
                assert_eq!(Cidr::parse(&cidr.to_string()), Some(cidr));
            }
            if let Some(raw) = hex_decode(&text) {
                assert_eq!(hex_encode(&raw), text.as_ref());
            }
            if let Some(anchor) = TrustAnchor::parse(&text) {
                assert_eq!(TrustAnchor::parse(&anchor.render()), Some(anchor));
            }
        }
    }
}
