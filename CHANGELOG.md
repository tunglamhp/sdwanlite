# SDWANLITE — Lịch sử phiên bản

Mọi tuyên bố "đã có" dưới đây chỉ đúng trong phạm vi bằng chứng ghi kèm.
Số đo là số đo lab, không phải cam kết trên mạng thật.

## [0.11.0] — lab preview (2026-12-27)

Đợt hardening lab sau 0.10.0: trần audit log, trần việc mật khẩu đồng
thời ở console, fuzz parser còn lại, tài liệu vận hành rollback. Vẫn
bản lab, pilot mạng thật vẫn BLOCK.

- Audit log có trần và xoay: file hiện tại tối đa 4 MiB, một thế hệ
  xoay `<store>.audit.log.1` 0600, tổng audit trên đĩa khoảng 8 MiB;
  ghi/xoay dưới khoá file audit nên controller/console/lệnh file máy
  chủ không mất dòng hay xoay chồng nhau. Xoay lỗi (ví dụ `.1` là thư
  mục) là fail-closed: thao tác nhạy cảm bị từ chối ở bước kiểm tra
  audit trước khi đổi trạng thái, file hiện tại còn nguyên. Thế hệ
  xoay vào gói sao lưu thành thành phần `audit-prev` (đọc/ghi cặp
  audit dưới cùng khoá); gói cũ không có thành phần này vẫn khôi phục
  được và xoá `.1` cũ trên đĩa, gói có `audit-prev` khôi phục bằng
  bản cũ bị từ chối fail-closed. Bằng chứng: test xoay/trần/quyền,
  ghi đồng thời 8 luồng không xé dòng, gói sao lưu audit-prev,
  lab-test vòng sao lưu/khôi phục audit-prev, pentest lab audit chạm
  trần hai lần tổng vẫn bị chặn.
- Giới hạn tài nguyên console: việc băm/kiểm mật khẩu Argon2id tối đa
  4 việc đồng thời (mỗi việc khoảng 19 MiB tạm), vượt trần trả 429
  `busy` ngay không xếp hàng, không ghi audit đăng nhập bại và không
  tính vào khoá dò mật khẩu; áp cho thiết lập admin, đăng nhập, đổi
  mật khẩu, tạo tài khoản và đặt lại mật khẩu. Trước đây 32 kết nối
  console có thể giữ 32 lần kiểm mật khẩu cùng lúc. Bằng chứng: test
  trần/nhả chỗ, test dispatch đăng nhập 429 khi đầy trần rồi 401 lỗi
  chung sau khi nhả, pentest lab lũ 12 đăng nhập song song không 500
  và console còn phục vụ.
- Fuzz parser mở rộng (xác định theo hạt giống, không thêm
  dependency): sổ đăng ký controller (edge/mạng site/mã chờ/phiên
  bản, khứ hồi dạng chuẩn từng byte), cookie phiên, CIDR, hex, sổ
  neo tin cậy, base64 khoá WireGuard ở edge. Hai parser siết dạng
  chuẩn duy nhất theo bất biến khứ hồi: hex chỉ chữ thường (dạng hoa
  và dấu cộng bị từ chối), base64 chỉ padding ở cuối cụm cuối và bit
  thừa bằng 0. Tổng test tăng từ 78 lên 87.
- Tài liệu vận hành rollback docs/OPERATIONS.md: sao lưu/kiểm chứng,
  khôi phục controller từng bước, rollback khoá ký (xoay/quay lại/
  purge/thu hồi một chiều), rollback cấu hình edge, mất admin, bảng
  từ chối fail-closed thường gặp và kiểm chứng sau rollback.
- Ngân sách dung lượng giữ nguyên (edge tối đa 1.560.000 B, controller
  tối đa 1.665.000 B); số đo máy này edge 1.388.688 B, controller
  1.604.376 B ở docs/LAB-MEASUREMENTS.md.

## [0.10.0] — lab preview (2026-12-27)

Đợt hardening lab sau 0.9.0: phát hiện tiến trình bản cũ khi khôi
phục, hồ sơ trình duyệt cũ/TLS fail-closed, đo đường dữ liệu lab thêm
profile gói lớn, fuzz thêm parser. Vẫn bản lab, pilot mạng thật vẫn
BLOCK.

- Khôi phục khi tiến trình bản cũ đang chạy: sau khi lấy khoá độc
  quyền flock cả hai vai, `restore` quét `/proc` tìm tiến trình vai
  controller (`<addr> <store>`) hoặc console (`console <store>`) cùng
  sổ mà flock không thấy được vì bản cũ (trước 0.9.0) không giữ khoá
  đang chạy; thấy thì từ chối fail-closed kèm pid + hướng dẫn dừng,
  audit `controller_restore_blocked`, chưa chạm thành phần nào. Lệnh
  ngắn hạn cùng sổ (backup/restore/issue-code) và công cụ khác mở file
  sổ không bị chặn oan. Giới hạn trung thực: chỉ thấy tiến trình cùng
  máy có sổ ghi trong dòng lệnh; chạy bằng sổ mặc định không ghi trong
  dòng lệnh, khác máy/container, hoặc dòng lệnh bị che vẫn phải dừng
  thủ công. Bằng chứng: test matcher dòng lệnh, lab-test tiến trình
  bản cũ giả lập bị chặn (sổ không lệch byte) rồi dừng → khôi phục.
- Trình duyệt cũ/TLS: không hạ cấp TLS để chiều trình duyệt cũ.
  Console giữ TLS 1.3 duy nhất + AES-128-GCM + X25519; hồ sơ thiếu
  một khả năng bắt buộc (chỉ TLS 1.2, TLS 1.3 chỉ P-256, chỉ
  ChaCha20-Poly1305, chỉ AES-256-GCM) đều bắt tay thất bại
  fail-closed, console vẫn phục vụ bình thường sau các lần bắt tay
  hỏng; đối chứng dương AES-128-GCM+X25519 bắt tay được. Yêu cầu tối
  thiểu ghi rõ ở docs/SECURITY.md. Bằng chứng: pentest lab.
- Đo đường dữ liệu lab thêm profile gói lớn: data-plane-lab nay đo
  hai profile cố định 300 gói/chiều ở 100 gói/giây qua overlay
  WireGuard thật trong namespace cách ly — payload 152 byte và 1200
  byte (gần MTU overlay 1420 sau overhead, chưa phân mảnh trên veth)
  — cùng cổng lab mất gói tối đa 1% và RTT trung bình dưới 50
  mili-giây, kèm mẫu số từng chiều/profile. Vẫn là veth trong một máy
  lab, không phải đo WAN/LAN thật. Số đo ở docs/LAB-MEASUREMENTS.md.
- Fuzz thêm parser (xác định theo hạt giống, không thêm dependency):
  gói sao lưu rõ, JSON phẳng của console, seen, history (controller),
  dòng SITE (core), tham số CLI classify/health/strict-u64 (edge);
  bất biến không panic và kết quả nhận được luôn dạng chuẩn/trong
  trần. Tổng test tăng từ 74 lên 78.
- Ngân sách dung lượng giữ nguyên (edge tối đa 1.560.000 B, controller
  tối đa 1.665.000 B); số đo máy vận hành ở docs/LAB-MEASUREMENTS.md.

## [0.9.0] — lab preview (2026-12-27)

Đợt khôi phục an toàn khi tiến trình đang chạy + đo đường dữ liệu lab
độc lập, vẫn bản lab, pilot mạng thật vẫn BLOCK.

- Khôi phục fail-closed khi đang chạy: controller và console giữ khoá
  chia sẻ (shared flock) `<store>.controller.running.lock` /
  `<store>.console.running.lock` (0600) suốt đời tiến trình, lấy trước
  khi nạp sổ/tài khoản/khoá ký/chứng chỉ. `restore` phải lấy được khoá
  độc quyền không chờ trên cả hai file và giữ tới khi ghi audit xong;
  còn tiến trình cùng sổ đang chạy thì bị từ chối trước khi chạm thành
  phần nào, thông điệp nêu vai đang chạy + hướng dẫn dừng
  controller/console, xác nhận đã thoát rồi chạy lại, audit ghi
  `controller_restore_blocked` (chỉ thêm dòng audit). Tiến trình khởi
  động giữa khôi phục chờ ở khoá chia sẻ rồi mới nạp trạng thái đã
  khôi phục; tiến trình chết/crash tự nhả flock nên không chặn oan vì
  file cũ (dòng pid trong file chỉ tham khảo). Giới hạn: chỉ phát hiện
  tiến trình bản 0.9.0 trở đi trên cùng máy/hệ file hỗ trợ flock; tiến
  trình bản cũ đang chạy vẫn phải dừng thủ công trước khi khôi phục.
  Bằng chứng: test khoá theo vai, lab-test restore bị chặn khi
  controller chạy và khi console chạy (sổ/tài khoản/khoá ký không lệch
  byte) rồi dừng → khôi phục → enroll/report/đăng nhập, pentest lab.
- Đo đường dữ liệu lab độc lập: lab network namespace thêm mục
  data-plane-lab — UDP echo 300 gói/chiều ở 100 gói/giây, payload 152
  byte, giữa hai namespace LAN qua overlay WireGuard thật (wg0 hai
  edge), trước NAT/QoS/tải nền, báo RTT min/trung bình/p50/p95/max,
  jitter (trung bình chênh lệch RTT liên tiếp theo thứ tự gói) và mất
  gói kèm mẫu số từng chiều, cổng lab định trước mất gói tối đa 1%
  (tối đa 3/300) và RTT trung bình dưới 50 mili-giây. Nhãn tách khỏi
  số đo kênh điều khiển MEASURE và số edge tự báo REPORT; đây là số đo
  veth trong một máy lab cách ly, không phải đo WAN/LAN thật và không
  quét/chạm mạng thật. Số đo ở docs/LAB-MEASUREMENTS.md.
- Ngân sách dung lượng giữ nguyên (edge tối đa 1.560.000 B, controller
  tối đa 1.665.000 B); số đo máy vận hành ở docs/LAB-MEASUREMENTS.md.

## [0.8.0] — lab preview (2026-12-26)

Đợt sao lưu mã hoá + đo độc lập từ controller, vẫn bản lab, pilot mạng
thật vẫn BLOCK.

- Sao lưu mã hoá tích hợp: `backup` nay bắt buộc mật khẩu qua
  `SDWAN_BACKUP_PASSWORD` hoặc stdin khi đặt
  `SDWAN_BACKUP_PASSWORD_STDIN=1` (không qua argv/log/audit, 12-128 ký
  tự), gói bản 2 mã hoá AES-256-GCM (ring) toàn bộ gói rõ bản 1, khoá
  suy bằng Argon2id (m=64 MiB, t=3, p=1; muối 16 byte + nonce 12 byte
  ngẫu nhiên /dev/urandom mỗi gói, header là AAD). Sai mật khẩu, sửa
  byte ciphertext/header/tham số KDF, cụt gói đều fail-closed cùng một
  lỗi chung; trần tham số KDF chống gói sửa biến verify thành cạn
  CPU/RAM. `verify-backup`/`restore` gói mã hoá cần mật khẩu; gói rõ
  bản 1 cũ vẫn đọc được kèm cảnh báo chưa mã hoá (đường chuyển: khôi
  phục rồi sao lưu lại có mật khẩu, xoá gói cũ theo quy trình vận hành
  viên). File vẫn 0600 không ghi đè, audit ghi nhãn
  backup-encrypted/backup-plain-legacy không secret. Bằng chứng: test
  controller (roundtrip/sai mật khẩu/sửa ciphertext-salt-tham số/cụt/
  hai gói khác nhau/gói cũ), lab-test (env + stdin, không lộ nội dung
  rõ, vòng hỏng → khôi phục), pentest lab (thiếu/sai mật khẩu, sửa,
  cụt, quyền rộng, audit không lộ mật khẩu).
- Đo độc lập từ controller: lệnh mTLS mới `MEASURE <site> <edge>` +
  `sdwan-edge measure`: controller kiểm vân tay chứng chỉ đã đăng ký,
  gửi 10 thử thách ECHO nonce ngẫu nhiên 128 bit trên chính kết nối
  mTLS edge mở, tự bấm giờ RTT/jitter/mất gói (hạn 500 mili-giây mỗi
  thử thách, trả lời sai seq/nonce bị bỏ qua, giới hạn 1 lần/10 giây
  mỗi edge, edge chỉ trả lời đúng dạng chuẩn tối đa 20 thử thách,
  không phản xạ payload tuỳ ý). Mẫu ghi lịch sử đường `control` nhãn
  nguồn controller-measured, tách khỏi mẫu edge-reported của REPORT
  (lịch sử/seen thêm trường nguồn, file cũ đọc thành edge tự báo);
  console SLA thêm cột "Nguồn đo" (Controller tự đo/Edge tự báo) và
  cảnh báo ghi nguồn số đo. Mất toàn bộ không bịa RTT. Đây là số đo
  kênh điều khiển controller-edge, chưa phải đo đường dữ liệu
  overlay/WAN. Bằng chứng: test thống kê đo + tách nguồn SLA,
  lab-test (đo thật 10/10, giới hạn tần suất, giả mạo bị chặn, SLA qua
  API tách nguồn), pentest lab (giả mạo/dồn dập/nhãn nguồn).
- Thu nhỏ bù trong ngân sách cũ (edge tối đa 1.560.000 B, controller
  tối đa 1.665.000 B, không nới): provider TLS thu hẹp dùng chung
  (TLS 1.3 + AES-128-GCM + X25519 + xác minh ECDSA P-256; chứng chỉ
  SDWANLITE đều ECDSA P-256 tự sinh, console cần trình duyệt hiện đại
  hỗ trợ TLS 1.3/X25519/AES-GCM), bỏ RSA/Ed25519/P-384/ChaCha/AES-256
  khỏi binary. Số đo máy vận hành ở docs/LAB-MEASUREMENTS.md.
- Chuẩn bị pentest độc lập/pháp lý dữ liệu cập nhật ở phạm vi riêng tư
  theo tính năng mới (gói mã hoá, kênh đo); chưa chạy pentest ngoài,
  chưa kết luận pháp lý cuối.

## [0.7.0] — lab preview (2026-12-26)

Đợt lịch sử chất lượng đường + sao lưu/khôi phục controller, vẫn bản
lab, pilot mạng thật vẫn BLOCK.

- Lịch sử đo bền: REPORT mở rộng `[jitter_x10|-] [path]` (dạng cũ 2 số
  vẫn nhận), controller ghi `<store>.history.tsv` 0600 nguyên tử dưới
  khoá sổ; retention rõ tối đa 30 ngày và 50.000 mẫu mới nhất, mẫu cùng
  đường trong 10 giây gộp thành mẫu mới nhất. Console thêm mục "Chất
  lượng đường 7 ngày qua": tỉ lệ đạt (trễ < 150 mili-giây, mất gói <
  2%) luôn kèm mẫu số ok/tổng lần đo, khoảng thời gian, trung bình
  trễ/jitter/mất gói theo site/edge/đường; trống báo trống, lịch sử
  hỏng báo chưa đọc được, dữ liệu mẫu vẫn tách nhãn riêng. Bằng chứng:
  test controller (parse/prune/SLA mẫu số), lab-test (REPORT jitter/
  đường thật, SLA qua API), pentest lab (jitter vượt trần/tên đường
  traversal bị chặn, history 0600), ảnh docs/screenshots/ 8 ảnh, sổ
  lệch docs/UI-LEDGER.md mục 28-30.
- Sao lưu/khôi phục controller: `backup <store> <file>`,
  `verify-backup <file>`, `restore <store> <file>` qua truy cập file
  máy chủ, có audit. Một file 0600 (không ghi đè, khôi phục từ chối
  quyền rộng hơn 0600) gồm sổ/tài khoản/audit/seen/lịch sử/khoá ký
  (+prev/rotation)/chứng chỉ + khoá TLS/console, manifest SHA-256 từng
  thành phần + checksum toàn gói, tên thành phần danh sách trắng.
  Khôi phục kiểm checksum + ngữ nghĩa trước khi chạm đĩa, chụp trạng
  thái hiện tại, ghi nguyên tử từng file, xoá thành phần vắng mặt
  trong gói, kiểm chứng sau ghi, lỗi thì rollback về ảnh chụp. Seen/
  lịch sử hỏng bị loại khỏi gói kèm cảnh báo thay vì chặn sao lưu toàn
  bộ; sổ/tài khoản/khoá hỏng chặn cứng. Log chỉ in số file/số byte.
  Dừng controller/console trước khi khôi phục. Bằng chứng: test
  controller (roundtrip, sửa byte, traversal, thiếu sổ, DER nhị phân),
  lab-test vòng backup → phá sổ/xoá tài khoản/lịch sử/khoá → restore →
  enroll/report/đăng nhập còn chạy, pentest lab gói sửa/quyền rộng.
- Thu nhỏ bù trong ngân sách cũ (edge tối đa 1.560.000 B, controller
  tối đa 1.665.000 B, không nới): TLS 1.3 duy nhất (bỏ tls12 của
  rustls; kênh điều khiển hai đầu đều của SDWANLITE, console cần trình
  duyệt hỗ trợ TLS 1.3, pentest lab kiểm TLS 1.2 bị từ chối), console
  thu nhỏ lúc build (nguồn giữ nguyên), khoá file của std thay fs2,
  SHA-256 của ring thay crate sha2 riêng. Số đo cuối ở
  docs/LAB-MEASUREMENTS.md.
- Chuẩn bị pentest độc lập/pháp lý dữ liệu được cập nhật ở phạm vi
  riêng tư theo tính năng mới (lịch sử đo, gói sao lưu chứa khoá);
  chưa chạy pentest ngoài, chưa kết luận pháp lý cuối.

## [0.6.0] — lab preview (2026-12-26)

Đợt cảnh báo chủ động + rà advisory + chuẩn bị pentest độc lập, vẫn bản
lab, pilot mạng thật vẫn BLOCK.

- Cảnh báo chủ động trên console: mục "Cần chú ý" hiện ngay khi đăng
  nhập, không cần bấm; trang tự cập nhật mỗi 30 giây, trình đọc màn hình
  chỉ đọc khi cảnh báo thay đổi (aria-live assertive riêng, vùng polite
  cũ giữ nguyên). Trạng thái từng chi nhánh suy từ lần liên lạc xác thực
  gần nhất (ENROLL/PEERS/CONFIG/REPORT ghi `<store>.seen.tsv` 0600) và số
  đo đường edge tự báo qua lệnh mới `sdwan-edge report` (mTLS như PEERS,
  số ngoài trần bị từ chối): thông suốt / đường đang chậm (trễ >= 150
  mili-giây hoặc mất gói >= 2%) / mất kết nối (quá 5 phút không liên lạc)
  / chưa rõ. File seen hỏng thì báo chưa rõ, không bịa số. Dữ liệu mẫu
  vẫn tách nhãn riêng. Bằng chứng: test controller (ngưỡng trạng thái,
  parse seen, JSON cảnh báo), lab-test (REPORT thật, giả mạo bị chặn,
  suy thoái/mất kết nối/chưa rõ qua API), pentest lab, ảnh chụp
  docs/screenshots/ 8 ảnh desktop/điện thoại sáng/tối, sổ lệch
  docs/UI-LEDGER.md mục 25-27.
- Rà advisory dependency chạy thật: `cargo audit` 0.23.0 trên máy vận
  hành bắt 1 lỗ hổng curve25519-dalek 4.1.3 (RUSTSEC-2026-0620, backend
  AVX-512); nâng ed25519-dalek/x25519-dalek 2.x lên 3.0.0,
  curve25519-dalek 5.1.0, chạy lại sạch 0 lỗ hổng/75 dependency. CI thêm
  job rà advisory RustSec mỗi PR/push và job cross-build ARM64
  (aarch64-unknown-linux-gnu) đo dung lượng. SBOM sinh lại 75 package.
  Trên máy vận hành, lõi sdwan-core cross-build aarch64-musl được
  (rlib 633.076 B); edge/controller ARM chưa build tại máy vì thiếu
  trình biên dịch C cho ARM, chưa chạy trên thiết bị ARM thật.
- Chuẩn bị pentest độc lập + pháp lý dữ liệu: gói phạm vi/RoE/tiêu chí
  BLOCK/retest và checklist DPIA đã soạn ở phạm vi riêng tư; chưa chạy
  pentest ngoài, chưa pilot thật.
- Dung lượng: thư viện ký số mới làm controller vượt ngân sách ở
  opt-level "s"; đo lại thấy "z" nhỏ hơn ở cây này nên đổi profile,
  ngân sách giữ nguyên (edge tối đa 1.560.000 B, controller tối đa
  1.665.000 B). Số đo cuối ghi ở docs/LAB-MEASUREMENTS.md.

## [0.5.0] — lab preview (2026-12-26)

Đợt tích hợp mạng site vào controller/edge thật, vẫn là bản lab, chưa
pilot mạng thật, không tạo bản phát hành trong đợt này.

Đã có, kèm bằng chứng:

- Mạng site trong gói cấu hình ký số: quản trị viên khai LAN/MTU/DNS
  từng site qua `set-site-network`/`clear-site-network`/
  `list-site-networks` (truy cập file máy chủ, audit fail-closed, LAN
  chồng site khác/overlay/dải đặc biệt bị từ chối ngay khi khai). Gói
  ký mang dòng `SITE <site> <lan> <mtu|-> <dns|->` cùng endpoint peer;
  edge kiểm chữ ký rồi health-check ngữ nghĩa toàn phần (subnet hợp lệ,
  không chồng lấn nguy hiểm, SITE đủ/không thừa so với peer, AllowedIPs/
  endpoint/MTU/DNS trong bản dựng đúng gói) trước khi commit, sinh
  `wg0.conf` đầy đủ (0600) bằng bản dựng site-to-site của core. Health
  fail giữ nguyên bản đang chạy lẫn `wg0.conf`; rollback đưa cả hai về
  bản trước. Gói cũ không SITE vẫn áp dạng overlay (tương thích ngược);
  khai một phần bị từ chối toàn phần thay vì áp nửa vời. Mỗi site một
  edge trong chế độ mạng site (hai edge chung LAN bị từ chối vì
  AllowedIPs mơ hồ). Bằng chứng: test core/controller/edge,
  `scripts/lab-test.sh`, `scripts/pentest-lab.sh`.
- Lab interface thật cách ly `scripts/lab-netns.sh` nay đi chính đường
  tích hợp: controller release phát mã + gói ký SITE, hai edge enroll
  mTLS + áp gói + sinh `wg0.conf`, interface wg0/route dựng nguyên văn
  từ cấu hình đó (địa chỉ/MTU/AllowedIPs/endpoint/keepalive), DNS truy
  vấn tới máy chủ ghi trong cấu hình. Lần chạy tích hợp trên máy vận
  hành PASS 28/28 cả hai lần chạy; lần đầu: handshake tuổi 0,11 s, overlay ping mất 0% trung
  bình 0,317 ms, LAN hai chiều mất 0% (1,065/1,165 ms), failover hội tụ
  61 ms, handshake mới qua WAN dự phòng 104 ms, DNS qua tunnel 0,72 ms,
  thoại RTT 399,83 ms → 0,58 ms dưới bulk bão hoà (mất 0,4% → 0%).
  Khung vật lý lab (veth, NAT, gán fwmark, chuyển endpoint khi failover)
  vẫn là giàn lab, ghi rõ trong script. Số đo: docs/LAB-MEASUREMENTS.md.
- Sửa validator khoá WireGuard thiếu ký tự canonical thứ 43 là chữ số
  (`0`/`4`/`8`): khoá ngẫu nhiên thật kết thúc các ký tự đó trước đây bị
  từ chối đăng ký; có test hồi quy.
- Dung lượng release+strip trên máy vận hành: edge 1.530.688 B,
  controller 1.635.456 B. Ngân sách giữ nguyên edge tối đa 1.560.000 B,
  controller tối đa 1.665.000 B.

Chưa chứng minh: thiết bị/interface chi nhánh thật, NAT traversal
Internet thật, nhiều edge chung một site, pilot mạng thật (vẫn BLOCK).

## [0.4.0] — lab preview (2026-12-26)

Phase 4 mở rộng trong lab cách ly, vẫn là bản lab, chưa pilot mạng thật.

Đã có, kèm bằng chứng:

- Cấu hình WireGuard site-to-site đầy đủ trong core: CIDR IPv4 nghiêm
  ngặt, LAN AllowedIPs hai phía, MTU, DNS, từ chối LAN chồng nhau hoặc
  chồng overlay 10.77.0.0/16. Mới ở core + test, chưa tích hợp
  controller/edge. Bằng chứng: test core.
- Chính sách ứng dụng 3 lớp realtime/business/bulk theo giao thức/cổng
  + fwmark, sinh script QoS tc HTB 3 lớp (edge `classify`, `qos-script`),
  health-check tunnel theo tuổi handshake + counter rx/tx (edge
  `health`). Bằng chứng: test core/edge.
- Lab interface thật cách ly `scripts/lab-netns.sh`: 4 network namespace
  (hub, branch, hai máy LAN), WireGuard kernel cấu hình qua netlink
  (topology dựng tay theo cùng thông số LAN/MTU 1420/AllowedIPs), NAT
  masquerade, DNS qua tunnel, đa WAN giả lập failover, QoS áp nguyên
  văn script `sdwan-edge qos-script wg0 10` + fwmark nft và health gọi
  thật `sdwan-edge health`. Tổng 6 lần chạy thật trên máy vận hành
  (đội 3 + QC độc lập 1 ở bộ kiểm cũ PASS 22/22 + vòng sửa QC 1 PASS
  24/24 + QC vòng 2 độc lập 1 PASS 24/24); lần mới nhất failover hội tụ 165 ms, thoại RTT 400,13 ms →
  1,19 ms dưới bulk bão hoà. Không chạm mạng thật/router. Số đo chi
  tiết: docs/LAB-MEASUREMENTS.md mục Phase 4.
- Vòng sửa QC độc lập Phase 4 (2026-12-26): guard uid_map áp cho mọi
  subcommand của lab (từ chối root thật, user thường và uid_map
  "0 0 1"; kiểm âm chạy trực tiếp ngoài unshare trong wrapper), lab
  dùng script QoS/health thật của sản phẩm thay filter/điều kiện viết
  tay, `SiteNetwork::validate` chặn LAN loopback/multicast/reserved/
  0.0.0.0/0 và prefix /31-/32, peer trùng site+edge nhưng khác
  overlay/khoá/LAN bị từ chối thay vì bỏ qua (test core bổ sung).
- Dung lượng Phase 4 release+strip: edge 1.508.768 B, controller
  1.606.336 B. Ngân sách giữ nguyên: edge tối đa 1.560.000 B,
  controller tối đa 1.665.000 B, verify bước 8 kèm kiểm âm.

## [0.3.0] — lab preview (2026-12-26)

Phase 2 an toàn, vẫn là bản lab, chưa pilot mạng thật.

Đã có, kèm bằng chứng:

- Console TLS tích hợp mặc định (rustls, chứng chỉ tự sinh riêng, vân
  tay SHA-256 in ở console máy chủ để so khớp/ghim, cookie Secure mặc
  định khi TLS); HTTP rõ chỉ loopback khi chọn `--http`, nghe ngoài
  loopback qua HTTP bị từ chối khởi động. `X-Forwarded-Proto` chỉ được
  tin khi bật rõ trust-proxy. Bằng chứng: test controller,
  `scripts/lab-test.sh`, `scripts/pentest-lab.sh`.
- Đóng nợ QC: validate ngữ nghĩa sổ đăng ký khi nạp (fail-closed),
  mutex poison fail-closed, đổi danh tính edge bắt buộc mã mới và không
  trùng khoá/vân tay với edge khác, khoá identity/TLS 0600 ngay từ lúc
  tạo, zeroize khoá ký, kiểm chữ ký nghiêm ngặt, trần gói cấu hình
  256 KiB, tmp ghi nguyên tử duy nhất và dọn khi lỗi, khoá tạm dò mã
  đăng ký, trần tham số Argon2id/phiên/bộ đếm. Bằng chứng: test
  controller/core (gồm property/fuzz đầu vào parse), lab-test.
- Xoay/thu hồi khoá ký cấu hình + sổ neo tin cậy bền trên edge có
  rollback; khôi phục admin duy nhất qua truy cập file máy chủ có
  audit. Bằng chứng: `scripts/lab-test.sh`.
- SBOM sinh từ Cargo.lock (`docs/SBOM.md`, verify kiểm lệch);
  `cargo audit` chưa chạy được vì công cụ không có sẵn trên máy lab,
  ghi rõ chưa rà CVE thay vì tuyên bố không có CVE.
- Pentest lab nội bộ theo Rules of Engagement: `docs/PENTEST-LAB.md`,
  `scripts/pentest-lab.sh` PASS toàn bộ vòng này, phát hiện đã sửa
  trong vòng kèm mức độ.
- Dung lượng release+strip: edge 1.458.528 → 1.500.512 B, controller
  1.553.768 → 1.601.920 B (đo lại sau vòng sửa QC Phase 2), vẫn trong ngân sách Phase 1
  (1.560.000/1.665.000 B), không nới ngân sách.

- Vòng sửa QC độc lập Phase 2 (2026-12-26): revoke khoá ký purge luôn
  `.prev` còn sót (rollback sau revoke không hồi sinh khoá cũ), audit
  thao tác nhạy cảm fail-closed, sổ cụt fail-closed, neo tin cậy đúng
  một khoá active, ngân sách dung lượng luôn build trước khi đo.
  Bằng chứng: test 50/0, verify 9/9, LAB PASS,
  pentest-lab 20/20 + console 23/23 trên máy vận hành.

- Tích hợp vào nhánh chính + CI thật (2026-12-26): Phase 2 vào
  `main`; workflow CI cũ của cây trước (hỏng thụt lề, job trỏ thư
  mục/script không còn tồn tại, mọi lần chạy fail 0 giây không job)
  được thay bằng CI chạy `scripts/verify.sh` 9 bước +
  `scripts/pentest-lab.sh`, quyền chỉ đọc, không secret. Kết quả
  chạy thật xem ở tab Actions; không tuyên bố xanh trong tài liệu.

- Phase 3 dễ dùng (2026-12-26, vẫn lab): console tiếng đời thường
  (nhãn DỮ LIỆU MẪU, cảnh báo lab dễ hiểu, bỏ chữ kỹ thuật đứng
  trước), trợ năng bàn phím/trình đọc màn hình (bỏ qua tới nội dung
  chính, focus tiêu đề khi đổi màn, aria-live, aria-pressed,
  aria-describedby, viền ô nhập tương phản ≥3:1), nút Cập nhật trạng
  thái vào mục chi nhánh. Đo bước Tab: đăng nhập 2→1, cập nhật trạng
  thái 2→1, tạo tài khoản 4→2; thời gian tự động hoá không đổi đáng
  kể. Ảnh chụp lại 8 ảnh desktop/điện thoại sáng/tối, sổ lệch
  docs/UI-LEDGER.md mục 18-24. Controller 1.606.016 B trong ngân
  sách. Chưa kiểm: điện thoại thật, trình đọc màn hình thật, người
  dùng thật; cảnh báo chủ động chưa có.

Chưa có / chưa chứng minh: pentest độc lập ngoài đội, pháp lý dữ liệu,
áp overlay/QoS lên interface thật, pilot mạng thật (vẫn BLOCK).

## [0.2.0] — lab preview (2026-12-26)

Thêm đăng nhập/phân quyền cho console, vẫn là bản lab, chưa pilot mạng thật.

Đã có, kèm bằng chứng:

- Tài khoản admin/chỉ xem: admin đầu tiên tạo bằng mã thiết lập một lần in
  ở console máy chủ (hết hạn 60 phút, không mật khẩu mặc định), mật khẩu băm
  Argon2id bằng thư viện chuẩn, file tài khoản quyền 0600 ghi nguyên tử.
  Bằng chứng: test trong `crates/controller`, `scripts/lab-test.sh`.
- Phiên đăng nhập cookie HttpOnly + SameSite=Strict (thêm Secure khi chạy
  sau TLS), token phiên ngẫu nhiên chỉ lưu dạng băm phía máy chủ, hết hạn,
  đăng xuất huỷ phiên, đổi mật khẩu huỷ mọi phiên của tài khoản. Thao tác
  ghi yêu cầu CSRF token; tài khoản chỉ xem bị chặn ghi ở phía máy chủ.
  Bằng chứng: `scripts/lab-test.sh`.
- Chống dò mật khẩu: khoá tạm sau 5 lần sai, lỗi đăng nhập không lộ tài
  khoản có tồn tại hay không. Audit log đăng nhập thành/bại, tạo tài
  khoản, đổi quyền/mật khẩu, xoá tài khoản — không mật khẩu/token. Bằng
  chứng: `scripts/lab-test.sh`.
- Giao diện đăng nhập/thiết lập đầu tiên, trạng thái người dùng/đăng xuất,
  quản trị tài khoản tối thiểu cho admin, tiếng đời thường, desktop/điện
  thoại sáng/tối, DEMO tách rõ. Bằng chứng: ảnh chụp Chromium headless lưu
  kèm hồ sơ lab tại `docs/screenshots/`, sổ lệch `docs/UI-LEDGER.md`.
- Kiểm chứng lab dùng cổng động và tự dọn tiến trình/cổng, tránh flake cổng
  cố định. Bằng chứng: `scripts/verify.sh` (9 bước).
- Thu nhỏ binary Phase 1: release profile tối ưu kích thước + LTO + strip,
  cắt feature dependency thừa; release+strip edge 1.458.528 B, controller
  1.553.768 B, ngân sách siết còn 1.560.000/1.665.000 B, vượt là FAIL.
  Không đổi tính năng hay hành vi bảo mật. Bằng chứng:
  `docs/LAB-MEASUREMENTS.md`, `scripts/verify.sh`.

Chưa có / chưa chứng minh: TLS tích hợp cho console (hiện HTTP localhost
lab, phơi mạng cần reverse proxy TLS), pilot mạng thật, áp overlay và QoS
lên interface thật của thiết bị, kiểm thử bảo mật (pentest) độc lập. Pilot
vẫn BLOCK chờ interface thật, pentest theo Rules of Engagement và phê duyệt
riêng.

## [0.1.0] — lab preview (2026-12-26)

Bản xem trước đầu tiên, chạy trong lab, chưa pilot mạng chi nhánh thật.

Đã có, kèm bằng chứng:

- Đo và chọn đường theo ngưỡng chất lượng, chống dao động: chuyển đường
  trung vị 314 ms khi một đường chết hẳn, 540 ms khi suy thoái (5 lần mỗi
  trường hợp, lab hai đường suy hao kiểm soát); 0 lần nhảy đường khi chất
  lượng dao động quanh ngưỡng. Bằng chứng: `docs/LAB-MEASUREMENTS.md`,
  test trong `crates/core`.
- Ưu tiên thoại trong mô hình lab: điểm chất lượng thoại ước lượng (MOS)
  4,38 có ưu tiên so với 1,00 không ưu tiên dưới tải nặng (3 lần mỗi trường
  hợp). Bằng chứng: `docs/LAB-MEASUREMENTS.md`.
- Controller: đăng ký thiết bị chi nhánh bằng mã một lần (hết hạn 24 giờ,
  lưu dạng băm), cấp địa chỉ mạng riêng, sổ đăng ký bền qua khởi động lại,
  chính sách ba lớp lưu lượng. Bằng chứng: `scripts/lab-test.sh`.
- Kênh điều khiển TLS xác thực hai chiều bằng vân tay chứng chỉ; giả mạo
  danh tính bị chặn. Bằng chứng: `scripts/lab-test.sh`.
- Cấu hình ký số Ed25519 + tự rollback khi kiểm tra sức khoẻ thất bại,
  chống hạ cấp/phát lại phiên bản cũ. Bằng chứng: `scripts/lab-test.sh`.
- Console web lab chỉ đọc: trạng thái chi nhánh/thiết bị thật; đường/ứng
  dụng là DEMO xem trước (dữ liệu mẫu tĩnh gắn nhãn DEMO), chưa có site thật
  ghi rõ, chưa đăng nhập/phân quyền nên chỉ
  dùng lab/localhost. Bằng chứng: test trong `crates/controller`,
  `scripts/lab-test.sh`, ảnh chụp console lưu kèm hồ sơ lab tại
  `docs/screenshots/` trong cây làm việc.
- Logo gốc tự vẽ (`assets/`), README giới thiệu, phiên bản semver nhất quán
  được kiểm tra tự động trong `scripts/verify.sh` (9 bước).

Chưa có / chưa chứng minh: pilot mạng thật, áp overlay và QoS lên interface
thật của thiết bị, đăng nhập/phân quyền cho console, kiểm thử bảo mật
(pentest) độc lập.

## Quy tắc tăng số phiên bản (semver)

- **Patch** (0.1.1): sửa lỗi, không thêm tính năng, không đổi hành vi đã
  công bố.
- **Minor** (0.2.0): thêm tính năng tương thích ngược; trong giai đoạn 0.x,
  thay đổi phá vỡ tương thích cũng tăng minor và ghi rõ trong mục này.
- **Major** (1.0.0): chỉ khi đồng thời đạt cả hai điều kiện — pilot trên
  mạng chi nhánh thật thành công theo tiêu chí đo được, và kiểm thử bảo mật
  (pentest) độc lập đạt, không còn lỗi Critical/High chưa vá. Trước đó mọi
  bản phát hành đều ghi rõ trạng thái lab/preview tương ứng.
