# Lộ trình

## Giai đoạn 0 — Nền (2026-12-26)
- [x] Dựng workspace mới (kiểm tra thư mục trống, cargo test lab).
- [x] `sdwan-core`: mô hình đường/SLA/chọn đường + test.
- [x] Tài liệu kiến trúc, bảo mật (kiểm tra thư mục docs/, verify test quét tài liệu).

## Giai đoạn 1 — MVP đo và chọn đường (lab)
- [x] Probe UDP đo latency/jitter/loss; EWMA + chống dao động; simulate failover.
- [x] Failover trong lab hai đường suy hao kiểm soát: hội tụ trung vị 314ms (chết hẳn) / 540ms (suy thoái), 5 lần mỗi ca, probe + lab-measure test.
- [x] QoS thoại dưới tải bulk: MOS ước lượng 1,00 không ưu tiên → 4,38 có ưu tiên, 3 lần mỗi ca, báo cáo lab docs/LAB-MEASUREMENTS.md.
- Cổng: test xanh + báo cáo số đo lab; chưa chạm mạng thật.

## Giai đoạn 2 — Overlay + controller tối thiểu
- [x] Controller lab: đăng ký edge, cấp địa chỉ overlay 10.77.0.0/16,
      sổ đăng ký bền qua khởi động lại, chính sách 3 lớp, danh sách peer.
- [x] Edge: enroll + sinh cấu hình WireGuard từ peer của controller
      (khoá riêng ở lại máy edge).
- [x] TLS kênh điều khiển (rustls, ghim vân tay chứng chỉ controller),
      mã đăng ký một lần gắn site/edge, hết hạn 24h, lưu dạng băm.
- [x] Xác thực hai chiều bằng vân tay chứng chỉ edge (mTLS lab, giả mạo bị chặn).
- [x] Cấu hình ký số + rollback (lab: ký Ed25519, chống hạ cấp, health-check tự rollback, verify test + lab-test).
- [x] Console tối thiểu lab (trạng thái chi nhánh/thiết bị thật;
      đường/ứng dụng là dữ liệu mẫu xem trước gắn nhãn, chỉ lab/localhost):
      test controller + lab-test console + ảnh chụp docs/screenshots/,
      sổ lệch docs/UI-LEDGER.md. Cảnh báo chủ động làm ở đợt 0.6.0 dưới đây.
- [x] Console đăng nhập/phân quyền admin/chỉ xem trong lab (mã thiết lập một lần,
      Argon2id, phiên cookie HttpOnly + SameSite=Strict, CSRF, khoá dò
      mật khẩu, audit log): test controller + lab-test console auth
      (chưa đăng nhập chặn API, viewer không ghi, thiếu CSRF bị chặn,
      hết hạn/đăng xuất, khoá brute-force, không lộ băm/token) + ảnh chụp
      docs/screenshots/. TLS tích hợp ở Phase 2 an toàn dưới đây.

## Giai đoạn 3 — Pilot một chi nhánh thật
- BLOCK hiện tại: chỉ khi được phê duyệt riêng, có kế hoạch rollback, áp
  overlay/QoS lên interface thật được chứng minh và pentest theo Rules of
  Engagement đạt (không còn Critical/High chưa vá).
- Tiêu chí đạt đo được: thoại hai chiều, ERP, failover, QoS giờ cao điểm.

## Lộ trình phase tiếp theo — nhỏ, an toàn, dễ dùng (2026-12-26)

Nguyên tắc xuyên suốt: dung lượng nhỏ nhất có thể mà vẫn an toàn bảo mật
và dễ dùng; không hy sinh bảo mật hay dễ dùng để nhỏ. Mỗi phase qua cổng
bằng chứng đo được mới sang phase sau.

- Phase 0 — Baseline đo được (2026-12-26, máy vận hành, lab): binary debug
  controller 30.720.544 B, edge 27.567.512 B; release controller 2.795.360 B,
  edge 2.672.840 B; release + strip controller 2.236.240 B, edge 2.135.072 B.
  RAM lúc rỗi (trung vị 3 lần): controller 3.808 KiB, console 3.052 KiB,
  edge echo 2.708 KiB; khởi động controller khoảng 2 ms, console khoảng
  54 ms. Ngân sách lúc đó, vượt là FAIL trong verify
  (`scripts/size-budget.sh`, kèm kiểm âm): edge release+strip tối đa
  2.500.000 B, controller tối đa 2.750.000 B (đã siết ở Phase 1 dưới
  đây); RAM rỗi mục tiêu edge và
  controller/console mỗi tiến trình tối đa 8 MiB (lúc kiểm tra mật khẩu
  Argon2id dùng thêm khoảng 19 MiB tạm thời cho mỗi lần kiểm tra, đã ghi
  trong docs/SECURITY.md). Chi tiết số đo: docs/LAB-MEASUREMENTS.md.
- [x] Phase 1 — Thu nhỏ trong ngân sách (lab, test + verify 9/9): release
  profile `opt-level="s"`, `lto="fat"`, `codegen-units=1`, `strip=true`
  (đo từng biện pháp; `"z"` và LTO thin lớn hơn nên loại; `panic="abort"`
  loại vì controller mỗi kết nối một thread), cắt feature thừa
  rcgen/argon2/sha2/ed25519-dalek (bỏ `pem`+`base64` khỏi cây
  dependency). Release+strip: edge 2.135.072 → 1.458.528 B (−31,7%),
  controller 2.236.240 → 1.553.768 B (−30,5%); RAM rỗi giảm, khởi động
  không đổi đáng kể. Ngân sách mới, vượt là FAIL kèm kiểm âm: edge tối
  đa 1.560.000 B, controller tối đa 1.665.000 B. Bằng chứng:
  docs/LAB-MEASUREMENTS.md (bảng trước/sau), `scripts/verify.sh` +
  `scripts/lab-test.sh` xanh, TLS/Argon2id/Ed25519 giữ nguyên.
- [x] Phase 2 — An toàn (lab, test + verify 9/9 + pentest lab): console
  TLS tích hợp chứng chỉ tự sinh + vân tay ghim/so khớp, cookie Secure
  mặc định khi TLS, HTTP chỉ loopback; đóng nợ QC (validate ngữ nghĩa
  sổ khi nạp, mutex poison fail-closed, đổi danh tính bắt buộc mã mới
  và không trùng khoá/vân tay, khoá identity/TLS 0600 từ lúc tạo,
  zeroize khoá ký, verify_strict, trần gói cấu hình, tmp duy nhất);
  xoay/thu hồi khoá ký + neo tin cậy bền trên edge có rollback, khôi
  phục admin duy nhất qua file máy chủ có audit; SBOM từ Cargo.lock
  (cargo audit chưa có công cụ trên máy lab, ghi rõ chưa rà CVE);
  property/fuzz test đầu vào parse (sổ, gói cấu hình, HTTP, JSON);
  pentest lab nội bộ theo Rules of Engagement docs/PENTEST-LAB.md +
  scripts/pentest-lab.sh. Dung lượng release+strip edge
  1.458.528 → 1.500.512 B, controller 1.553.768 → 1.601.920 B, vẫn
  trong ngân sách 1.560.000/1.665.000 B. Pilot mạng thật vẫn BLOCK:
  cần pentest độc lập, pháp lý dữ liệu, interface thật, duyệt riêng.
- [x] Phase 3 — Dễ dùng (console lab, test + verify 9/9, ảnh chụp
  Chromium thật): console tiếng đời thường trước kỹ thuật (nhãn DỮ LIỆU
  MẪU thay DEMO, "chưa có chi nhánh thật", cảnh báo lab viết lại dễ
  hiểu, footer mili-giây/điểm thoại trên 5); trợ năng: liên kết bỏ qua
  tới nội dung chính, mốc main, focus tiêu đề khi đổi màn (trước rơi về
  BODY), vùng thông báo aria-live cho trình đọc màn hình, thông báo
  thành công role=status, nút sáng/tối aria-pressed, gợi ý trường gắn
  aria-describedby, viền ô nhập/nút phụ tương phản ≥3:1, nút Cập nhật
  trạng thái vào mục chi nhánh; mục tiêu chạm ≥44px, không tràn ngang
  390px. Đo tác vụ (Chromium, máy lab): Tab tới ô đầu đăng nhập 2→1,
  Tab tới Cập nhật trạng thái sau đăng nhập 2→1, Tab tới ô tạo tài
  khoản 4→2; thời gian tự động hoá trung vị 3 lần không đổi đáng kể
  (đăng nhập 370→417 ms, cập nhật 66→74 ms, tạo tài khoản 194→210 ms,
  nhiễu đo). Dung lượng controller 1.601.920 → 1.606.016 B, edge giữ
  1.500.512 B, trong ngân sách. Bằng chứng: docs/UI-LEDGER.md mục
  18-24, docs/screenshots/ 8 ảnh chụp lại, test trợ năng xác định trong
  crates/controller. Chưa lúc đó: cảnh báo chủ động (làm ở 0.6.0), kiểm với người dùng
  thật, trình đọc màn hình thật, điện thoại thật.
- [x] Phase 4 — Mở rộng trong lab cách ly (test + verify 9/9 + lab
  network namespace trên máy vận hành, không chạm mạng thật): cấu hình
  WireGuard site-to-site đầy đủ LAN AllowedIPs/route/NAT/MTU 1420/DNS
  ở `sdwan-core` kèm test (validate CIDR, chồng LAN/overlay và dải đặc
  biệt bị từ chối) — chưa tích hợp controller/edge, topology lab dựng
  tay bằng netlink theo cùng thông số; chính sách ứng dụng 3 lớp
  realtime/business/bulk theo cổng + fwmark; QoS trong lab là nguyên
  văn `sdwan-edge qos-script wg0 10` của binary release + fwmark gán
  bằng nft trong namespace branch (UDP 16384→10, TCP 443→20, còn
  lại→30) trên interface wg0 (thoại RTT trung bình 400,13 ms không
  QoS → 1,19 ms có QoS dưới bulk bão hoà, mất 0% cả hai ca), đa WAN
  giả lập hai veth failover hội tụ 165 ms ở lần chạy vòng sửa QC
  (lần đội 62 ms), handshake mới qua WAN dự phòng 175 ms, DNS qua
  tunnel, health-check gọi thật `sdwan-edge health` trên số
  handshake/counter đọc qua netlink (verdict healthy, exit 0 hai phía).
  Bằng chứng: `scripts/lab-netns.sh` tổng 6 lần chạy thật (đội 3 + QC
  độc lập 1 ở bộ kiểm cũ PASS 22/22 + vòng sửa QC 1 PASS 24/24 + QC
  vòng 2 độc lập 1 PASS 24/24),
  docs/LAB-MEASUREMENTS.md mục Phase 4, test core/edge. Dung lượng
  Phase 4 release+strip edge 1.508.768 B, controller 1.606.336 B;
  ngân sách giữ nguyên edge tối đa 1.560.000 B, controller tối đa
  1.665.000 B. Tích hợp bản dựng site-to-site vào controller/edge đã
  làm ở đợt 0.5.0 dưới đây. Chưa: interface/thiết bị chi nhánh thật,
  NAT traversal Internet thật, pilot mạng thật vẫn BLOCK chờ phê duyệt
  riêng + pentest độc lập.
- [x] Tích hợp mạng site vào controller/edge (0.5.0, lab, test +
  verify 9/9 + pentest lab + lab network namespace): khai LAN/MTU/DNS
  từng site qua CLI máy chủ có audit, dòng SITE trong gói ký số,
  health-check ngữ nghĩa toàn phần (thiếu/thừa/chồng LAN bị rollback
  giữ nguyên), edge sinh `wg0.conf` đầy đủ, gói cũ không SITE tương
  thích ngược dạng overlay; lab netns đi chính đường controller phát
  gói ký → edge áp → sinh cấu hình → dựng interface, PASS 28/28 trên
  máy vận hành (handshake 0,11 s, failover 61 ms, thoại 399,83 →
  0,58 ms). Dung lượng edge 1.530.688 B, controller 1.635.456 B trong
  ngân sách. Chưa: thiết bị thật, nhiều edge chung site, pilot BLOCK.
- [x] Cảnh báo chủ động + rà advisory + chuẩn bị pentest độc lập
  (0.6.0, lab, test + verify 9/9 + pentest lab + cargo audit): console
  mục "Cần chú ý" tự hiện/tự cập nhật 30 giây, aria-live chỉ đọc khi
  cảnh báo đổi; trạng thái thông suốt/đường đang chậm/mất kết nối/chưa
  rõ từ lần liên lạc xác thực (`<store>.seen.tsv` 0600) + số đo edge báo
  qua REPORT mTLS; ảnh docs/screenshots/ 8 ảnh, sổ lệch mục 25-27.
  cargo audit 0.23.0 bắt RUSTSEC-2026-0620 (curve25519-dalek 4.1.3) đã
  vá bằng ed25519/x25519-dalek 3.0.0 + curve25519-dalek 5.1.0, rà lại
  sạch 0/75, CI thêm job advisory + cross-build ARM64; lõi cross-build
  aarch64-musl tại máy vận hành, edge/controller ARM chờ CI/thiết bị
  thật. Gói pentest độc lập RoE + checklist DPIA soạn ở phạm vi riêng
  tư, chưa chạy ngoài. Dung lượng trong ngân sách cũ nhờ opt-level "z"
  đo lại nhỏ hơn "s" ở cây này. Chưa: pentest độc lập chạy thật, pháp
  lý dữ liệu cuối, thiết bị ARM thật, pilot BLOCK.
- [x] Lịch sử chất lượng đường + sao lưu/khôi phục (0.7.0, lab, test +
  verify 9/9 + pentest lab): REPORT jitter/đường, lịch sử bền 30 ngày/
  50.000 mẫu 0600, SLA 7 ngày kèm mẫu số trên console, ảnh 8 tấm + sổ
  lệch mục 28-30; backup/verify-backup/restore một file 0600 manifest
  SHA-256, kiểm chứng trước/sau, rollback khi lỗi, lab vòng hỏng →
  khôi phục → enroll/đăng nhập; thu nhỏ bù TLS 1.3 duy nhất + console
  thu nhỏ lúc build + khoá file std + SHA-256 ring, ngân sách cũ giữ
  nguyên. Gói pentest độc lập/DPIA cập nhật ở phạm vi riêng tư, chưa
  chạy ngoài. Chưa: đo độc lập từ controller, sao lưu mã hoá/khôi phục
  khi tiến trình đang chạy, thiết bị thật, pilot BLOCK.
- [x] Sao lưu mã hoá + đo độc lập từ controller (0.8.0, lab, test +
  verify 9/9 + pentest lab): backup bắt buộc mật khẩu env/stdin, gói
  bản 2 AES-256-GCM + Argon2id m=64 MiB/t=3, AAD header, sai mật
  khẩu/sửa/cụt fail-closed, gói rõ cũ đọc kèm cảnh báo; MEASURE/ECHO
  nonce qua mTLS controller tự bấm giờ RTT/jitter/mất gói, giới hạn
  1 lần/10 giây/edge, lịch sử/console tách nhãn nguồn controller tự
  đo/edge tự báo; provider TLS thu hẹp AES-128-GCM/X25519/ECDSA P-256
  thu nhỏ bù, ngân sách cũ giữ nguyên. Chưa: đo đường dữ liệu
  overlay/WAN độc lập, khôi phục khi tiến trình đang chạy, thiết bị
  thật, pilot BLOCK.
- [x] Khôi phục an toàn khi đang chạy + đo đường dữ liệu lab (0.9.0,
  lab, test + verify 9/9 + pentest lab + lab-netns): khoá chia sẻ theo
  vai controller/console giữ suốt đời tiến trình, restore lấy khoá độc
  quyền không chờ cả hai vai, đang chạy thì fail-closed + audit
  controller_restore_blocked + hướng dẫn dừng, lab-test chặn cả hai vai
  rồi dừng → khôi phục → enroll/đăng nhập; data-plane-lab UDP echo
  300 gói/chiều qua overlay WireGuard thật trong namespace cách ly,
  RTT/jitter/mất gói kèm mẫu số tách nhãn khỏi kênh điều khiển.
  Chưa: phát hiện tiến trình bản cũ đang chạy, đo WAN/LAN thật, thiết
  bị thật, pilot BLOCK.
- [x] Hardening lab sau 0.9.0 (0.10.0, lab, test + verify 9/9 +
  pentest lab + lab-netns): restore quét /proc chặn tiến trình
  controller/console bản cũ cùng sổ (flock không thấy), lab-test giả
  lập bản cũ bị chặn rồi dừng → khôi phục; hồ sơ TLS trình duyệt cũ
  (TLS 1.2, chỉ P-256, chỉ ChaCha20, chỉ AES-256-GCM) bắt tay
  fail-closed, không hạ cấp, console còn phục vụ sau bắt tay hỏng;
  data-plane-lab thêm profile payload 1200 byte 300 gói/chiều qua
  overlay WireGuard namespace cách ly; fuzz thêm parser gói sao lưu/
  JSON/seen/history/dòng SITE/tham số CLI edge, test 74 → 78.
  Chưa: tiến trình sổ mặc định/khác máy khi khôi phục, đo WAN/LAN
  thật, thiết bị thật, pilot BLOCK.
- [x] Hardening lab sau 0.10.0 (0.11.0, lab, test + verify 9/9 +
  pentest lab): audit log trần 4 MiB + một thế hệ xoay `.1` dưới khoá
  file, vào gói sao lưu thành `audit-prev`, lab-test vòng khôi phục
  audit-prev và gói cũ xoá `.1`; console trần 4 việc Argon2id đồng
  thời, 429 busy khi đầy, pentest lab lũ đăng nhập song song; fuzz
  parser sổ đăng ký/cookie/CIDR/hex/neo tin cậy/base64, hex và base64
  siết dạng chuẩn duy nhất, test 78 → 87; tài liệu vận hành rollback
  docs/OPERATIONS.md. Chưa: giữ audit dài hơn hai thế hệ trên đĩa
  (sao lưu gói định kỳ thay thế), đo WAN/LAN thật, thiết bị thật,
  pilot BLOCK.
- Phase 5 — Pilot thật qua cổng: chỉ khi Phase 2-4 đạt bằng chứng, áp
  overlay/QoS lên interface thật được chứng minh, pentest đạt và được phê
  duyệt riêng; tiêu chí đo được ở Giai đoạn 3.
