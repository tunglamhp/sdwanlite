# Bảo mật

> **Trạng thái:** tài liệu mục tiêu/thiết kế. Tính năng chỉ được coi là đã có khi ROADMAP đánh dấu kèm bằng chứng test/lab; phần còn lại là chưa triển khai.


- Không tự chế mã hoá. Overlay WireGuard; kênh điều khiển TLS với xác thực
  hai chiều; cấu hình và bản cập nhật ký số, chống hạ cấp phiên bản.
- Danh tính edge: khoá riêng sinh tại thiết bị, không rời thiết bị;
  controller chỉ giữ khoá công khai. Thu hồi danh tính phải làm được ngay.
- Phân quyền theo vai trò, audit log mọi thay đổi chính sách, phê duyệt
  hai người cho thay đổi nguy hiểm.
- Secret: không trong log, argv, HTML/JS, repo. File secret quyền 0600.
- Edge mặc định chặn inbound; quản trị chỉ qua kênh điều khiển đã xác thực.
- Pentest theo Rules of Engagement trước pilot thật;
  Critical/High chưa vá thì BLOCK phát hành.
- Riêng tư: telemetry chỉ gồm số đo mạng cần thiết; nhận diện ứng dụng sâu
  phải khai báo rõ dữ liệu thu thập và cho phép tắt.

- Console lab (có đăng nhập/phân quyền, đã chứng minh trong lab): TLS
  tích hợp mặc định bằng rustls, chứng chỉ tự sinh riêng cho console
  (SAN localhost/127.0.0.1/::1, khoá riêng 0600 ngay từ lúc tạo), vân
  tay SHA-256 in ở console máy chủ và lệnh `console-fingerprint` để
  người dùng so khớp/ghim khi trình duyệt cảnh báo chứng chỉ tự ký;
  không so khớp vân tay thì không tiếp tục. HTTP rõ chỉ nghe loopback
  khi chọn rõ `--http`, nghe ngoài loopback qua HTTP bị từ chối khởi
  động. HTTP tối giản tự viết bằng thư viện chuẩn, trần phần đầu 8 KiB,
  tối đa 32 dòng header (quá thì trả 431), thân request tối đa 16 KiB,
  deadline tổng 5 giây cho toàn bộ việc đọc phần đầu + thân (không phải mỗi
  lần đọc một timeout riêng, chống slowloris; quá hạn trả 408), giới hạn kết
  nối đồng thời. Khi nghe trên loopback, header `Host` phải thuộc loopback
  (`127.0.0.1`, `localhost` hoặc `[::1]`, có hoặc không kèm cổng); `Host`
  lạ hoặc thiếu trả 403, chống DNS rebinding vào console localhost. Mọi
  phản hồi, kể cả lỗi, đều mang đủ header CSP/nosniff/no-store.
  `/api/status` chỉ xuất site/edge/địa chỉ overlay và phiên bản cấu hình —
  không khoá công khai, vân tay chứng chỉ, endpoint hay mã đăng ký (kể cả
  dạng băm), có test chống lộ; chưa đăng nhập thì API dữ liệu trả 401.
- Tài khoản console: admin (toàn quyền) và chỉ xem (chỉ đọc), kiểm quyền
  phía máy chủ ở mọi API. Admin đầu tiên tạo bằng mã thiết lập một lần in ở
  console máy chủ khi chưa có tài khoản nào (mã chỉ lưu dạng băm trong bộ
  nhớ, hết hạn 60 phút, dùng một lần), không có mật khẩu mặc định. Mật khẩu
  băm Argon2id bằng thư viện chuẩn, file tài khoản `<store>.auth.tsv` quyền
  0600, ghi nguyên tử (tmp + fsync + rename + sync thư mục) dưới khoá file;
  dòng hỏng thì dừng rõ ràng (fail-closed).
- Phiên đăng nhập: token ngẫu nhiên 32 byte từ nguồn an toàn của hệ điều
  hành, máy chủ chỉ lưu băm SHA-256 của token phiên và CSRF token. Cookie
  `HttpOnly` + `SameSite=Strict` + `Path=/`, hạn mặc định 8 giờ; thêm
  `Secure` mặc định khi console chạy TLS tích hợp (hoặc biến môi trường
  `SDWAN_CONSOLE_SECURE_COOKIE=1`; `X-Forwarded-Proto` chỉ được tin khi
  vận hành viên bật rõ `SDWAN_CONSOLE_TRUST_PROXY=1` sau reverse proxy
  thật, client tự gửi header này không có tác dụng). Đăng xuất huỷ
  phiên; đổi/đặt lại mật khẩu
  huỷ mọi phiên của tài khoản đó. Mọi thao tác ghi yêu cầu CSRF token qua
  header, kèm kiểm tra Origin cùng Host và thân JSON.
- Trần việc mật khẩu: băm/kiểm Argon2id ở console tối đa 4 việc đồng
  thời (mỗi việc khoảng 19 MiB tạm), vượt trần trả 429 `busy` ngay
  không xếp hàng và không tính vào khoá dò mật khẩu; 32 kết nối
  console không còn giữ được 32 lần kiểm mật khẩu cùng lúc.
- Chống dò mật khẩu: khoá tạm theo tên đăng nhập + địa chỉ nguồn sau 5 lần
  sai (mặc định khoá 300 giây; lab rút ngắn bằng biến môi trường), lỗi đăng
  nhập dùng chung một câu và tài khoản không tồn tại vẫn kiểm tra với băm
  giả để không lộ tài khoản có tồn tại hay không.
- Audit log `<store>.audit.log` quyền 0600, trần 4 MiB và một thế hệ
  xoay `<store>.audit.log.1` 0600 (tổng khoảng 8 MiB, ghi/xoay dưới
  khoá file audit; xoay lỗi là fail-closed ở bước kiểm tra trước thao
  tác nhạy cảm): đăng nhập thành/bại/bị khoá,
  thiết lập admin đầu tiên, tạo tài khoản, đổi quyền, đổi/đặt lại mật khẩu,
  xoá tài khoản, đăng xuất, đăng ký/đổi danh tính edge, xoay/thu hồi/
  rollback khoá ký, khôi phục admin. Không ghi mật khẩu hay token vào
  audit log, có kiểm chứng trong lab-test. Thao tác nhạy cảm qua file
  máy chủ (xoay/thu hồi/rollback/purge khoá ký, khôi phục admin) audit
  fail-closed: kiểm tra audit ghi được trước khi đổi trạng thái, ghi
  audit lỗi sau thao tác là thoát khác 0 không tuyên bố thành công.
- Khôi phục mất admin duy nhất qua truy cập file máy chủ:
  `SDWAN_RECOVERY_PASSWORD=... recover-admin <store> <username>` đặt lại
  một tài khoản thành admin (mật khẩu không qua argv), ghi audit
  `admin_recovery`; phải khởi động lại console để huỷ mọi phiên cũ.
- Giới hạn thật của console: chứng chỉ tự ký không được trình duyệt tin
  mặc định, người dùng phải so khớp vân tay qua kênh tin cậy; TLS tích
  hợp không đồng nghĩa an toàn khi mở thẳng ra Internet. Pilot chi
  nhánh thật vẫn BLOCK: cần chứng minh áp overlay lên interface thật,
  pentest độc lập theo Rules of Engagement và phê duyệt riêng.
- Cấu hình ký số (lab đã chứng minh): controller giữ khoá ký riêng quyền
  0600 và zeroize trong bộ nhớ khi drop, edge ghim khoá công khai trong
  sổ neo tin cậy bền `<state_dir>/trust-anchor.tsv` (0600); kiểm chữ ký
  nghiêm ngặt (`verify_strict`), gói sai chữ ký/sai người nhận/hạ cấp/
  vượt trần 256 KiB bị từ chối; áp nguyên tử, health-check thất bại tự
  rollback, mốc phiên bản cao nhất không hạ kể cả khi rollback thủ công.
- Mạng site trong gói ký (lab đã chứng minh): dòng SITE (LAN/MTU/DNS
  từng site) nằm trong nội dung ký nên sửa LAN sau ký bị chặn; khai mạng
  qua file máy chủ có audit fail-closed, LAN chồng site khác/overlay/
  dải đặc biệt bị từ chối khi khai và khi nạp sổ. Edge health-check ngữ
  nghĩa toàn phần trước commit: SITE thiếu/thừa so với peer, LAN chồng
  nhau, AllowedIPs/endpoint/MTU/DNS lệch gói đều rollback giữ nguyên
  bản đang chạy và `wg0.conf` (0600, chứa khoá riêng của chính edge).
  Gói cũ không SITE áp dạng overlay; khai một phần không áp nửa vời.
- Xoay/thu hồi khoá ký (lab đã chứng minh): `rotate-signing-key` giữ
  khoá cũ dự phòng `.prev` (0600) để rollback bằng
  `rollback-signing-key`, `purge-previous-signing-key` xoá dự phòng khi
  mọi edge đã nhận khoá mới, `revoke-signing-key` không giữ dự phòng và
  purge luôn `.prev` còn sót từ lần rotate trước trong cùng giao dịch
  (chọn purge tự động thay vì từ chối chờ purge thủ công, để không kéo
  dài cửa sổ khoá nghi lộ còn active; purge lỗi thì abort trước khi cài
  khoá mới). Sau revoke, `rollback-signing-key` không còn `.prev` nên
  bị từ chối — không hồi sinh được khoá trước lần rotate hay khoá đã
  thu hồi. Hồi quy đúng chuỗi rotate→revoke→rollback có trong
  `scripts/lab-test.sh` và `scripts/pentest-lab.sh`.
  Cả hai phát tuyên bố xoay khoá do khoá cũ ký; edge chỉ nhận khoá mới
  qua `trust-rotate` khi khoá cũ đang active ký tuyên bố khớp, khoá cũ
  thành superseded (chỉ kiểm rollback) hoặc revoked (chặn mọi gói kể
  cả rollback). Cần khởi động lại controller để dùng khoá mới. Thu hồi
  cục bộ qua `trust-revoke`, không thu hồi được khoá active cuối cùng.
- Sổ đăng ký validate ngữ nghĩa khi nạp (fail-closed): tên/khoá/vân
  tay/endpoint dạng chuẩn, IP overlay dạng chuẩn trong dải, mạng site
  (LAN/MTU/DNS) dạng chuẩn không chồng nhau, không trùng
  site/edge/IP/khoá/vân tay/mã chờ, thứ tự mục cố định; sổ cụt thiếu
  `#codes`/`#config-version`/số phiên bản bị từ chối (file rỗng khởi
  tạo lần đầu vẫn hợp lệ). Sổ neo tin cậy của edge ép đúng một khoá
  active khi nạp. Ngân sách dung lượng trong verify tự build release
  khi thiếu binary, build lỗi là FAIL — không bỏ qua im lặng. Đăng ký lại/đổi
  danh tính bắt buộc mã một lần mới; khoá/vân tay thuộc edge khác bị từ
  chối. Mutex poison fail-closed. Khoá identity/TLS tạo 0600 ngay từ
  đầu. Tmp ghi nguyên tử duy nhất và dọn khi lỗi.
- Dependency: SBOM sinh từ Cargo.lock ở docs/SBOM.md, verify kiểm lệch.
  `cargo audit` 0.23.0 đã chạy trên máy vận hành 2026-12-26 (0.6.0):
  bắt curve25519-dalek 4.1.3 RUSTSEC-2026-0620 (AVX-512), đã nâng
  ed25519-dalek/x25519-dalek 3.0.0 + curve25519-dalek 5.1.0, rà lại
  sạch 0 lỗ hổng/75 dependency; CI rà advisory RustSec mỗi PR/push.
  Sạch chỉ đúng lúc rà, không phải cam kết vĩnh viễn. rustls 0.23.49,
  rustls-webpki 0.103.17.
- Cảnh báo chủ động + lịch sử đo (lab): lần liên lạc xác thực lưu
  `<store>.seen.tsv`, lịch sử REPORT (trễ/jitter/mất gói/đường) lưu
  `<store>.history.tsv`, cả hai 0600 dưới khoá file sổ; retention lịch
  sử tối đa 30 ngày và 50.000 mẫu mới nhất, mẫu cùng đường trong 10
  giây gộp một. REPORT bắt buộc mTLS đúng danh tính đã đăng ký, số đo
  dạng chuẩn trong trần (trễ/jitter 0..=10000, mất gói 0..=100%), tên
  đường dạng chuẩn, giả mạo/ngoài trần/traversal bị chặn (pentest lab).
  Console xuất trạng thái + SLA 7 ngày kèm mẫu số, không endpoint/
  khoá/vân tay; lịch sử hỏng báo chưa đọc được, không bịa tỉ lệ. Lịch
  sử không chứa nội dung lưu lượng hay secret.
- Đo độc lập từ controller (lab, 0.8.0): `MEASURE` qua mTLS đúng danh
  tính đã đăng ký; controller gửi 10 thử thách ECHO nonce ngẫu nhiên
  128 bit, tự bấm giờ, hạn 500 mili-giây/thử thách, trả lời sai
  seq/nonce bị bỏ qua (chống giả mạo/phát lại), giới hạn 1 lần/10 giây
  mỗi edge đặt chỗ trước khi đo kể cả đo hỏng; edge chỉ trả lời đúng
  dạng chuẩn tối đa 20 thử thách trên kết nối mTLS đã ghim chứng chỉ
  mà chính nó mở, không phản xạ payload tuỳ ý. Mẫu nhãn nguồn
  controller-measured đường `control`, tách khỏi edge-reported;
  lịch sử/seen thêm trường nguồn, file cũ đọc thành edge tự báo; mất
  toàn bộ không ghi RTT bịa. Số đo là kênh điều khiển, chưa phải
  đường dữ liệu overlay/WAN.
- Sao lưu/khôi phục (lab): gói một file 0600 chứa khoá riêng + băm mật
  khẩu nên phải bảo vệ như khoá; không ghi đè gói có sẵn, khôi phục từ
  chối gói quyền rộng hơn 0600, manifest SHA-256 từng thành phần +
  checksum toàn gói, tên thành phần danh sách trắng (không ghi ra
  ngoài file trạng thái của store), kiểm ngữ nghĩa trước khi chạm đĩa,
  ghi nguyên tử + kiểm chứng sau + rollback về ảnh chụp khi lỗi, audit
  `controller_backup`/`controller_restore`, log không chứa secret.
  Trần gói 16 MiB (mỗi thành phần 8 MiB). Thế hệ audit đã xoay là
  thành phần `audit-prev` trong gói; gói cũ thiếu thành phần này
  khôi phục sẽ xoá `.1` trên đĩa, gói có `audit-prev` bị bản cũ từ
  chối fail-closed. Quy trình vận hành/rollback: docs/OPERATIONS.md. Seen/lịch sử hỏng bị loại
  khỏi gói kèm cảnh báo; sổ/tài khoản/khoá hỏng chặn sao lưu.
- Khôi phục khi đang chạy (0.9.0): controller/console giữ khoá chia sẻ
  flock `<store>.<vai>.running.lock` 0600 suốt đời tiến trình, lấy
  trước khi nạp trạng thái bộ nhớ; restore cần khoá độc quyền không
  chờ trên cả hai file, giữ tới khi ghi audit xong. Còn tiến trình
  cùng sổ đang chạy là fail-closed: chưa chạm thành phần nào, thông
  điệp nêu vai đang chạy + hướng dẫn dừng rồi chạy lại, audit
  `controller_restore_blocked` (chỉ thêm dòng audit). Khởi động giữa
  khôi phục chờ khoá chia sẻ rồi mới nạp trạng thái đã khôi phục;
  crash/kill tự nhả flock, không chặn oan vì file cũ. Từ 0.10.0,
  sau khi lấy được khoá độc quyền, restore còn quét `/proc` tìm tiến
  trình vai controller/console bản cũ cùng sổ theo dòng lệnh
  (`<addr> <store>` / `console <store>`); thấy là fail-closed kèm pid
  như trên, lệnh ngắn hạn cùng sổ không bị chặn oan. Giới hạn: quét
  chỉ thấy tiến trình cùng máy có sổ ghi trong dòng lệnh; chạy bằng
  sổ mặc định không ghi trong dòng lệnh, khác máy/container, hoặc
  dòng lệnh bị che vẫn phải dừng thủ công trước khi khôi phục. Đo
  đường dữ liệu data-plane-lab là số đo lab namespace cách ly (UDP
  echo LAN-LAN qua overlay WireGuard, payload 152 + 1200 byte), tách
  nhãn khỏi kênh điều khiển MEASURE, không phải đo WAN thật.
- Sao lưu mã hoá (0.8.0): gói mới bản 2 mã hoá AES-256-GCM (ring)
  toàn bộ gói rõ, khoá Argon2id m=64 MiB/t=3/p=1, muối/nonce ngẫu
  nhiên /dev/urandom, header (phiên bản/tham số/muối/nonce) là AAD;
  mật khẩu 12-128 ký tự chỉ qua SDWAN_BACKUP_PASSWORD hoặc stdin khi
  SDWAN_BACKUP_PASSWORD_STDIN=1, không argv/log/audit, xoá khỏi bộ
  nhớ sau khi dùng. Sai mật khẩu/sửa byte/cụt gói fail-closed cùng
  một lỗi chung; trần tham số KDF khi đọc (m tối đa 128 MiB, t tối đa
  5, m*t tối đa 384 MiB-vòng) chống cạn CPU/RAM. Gói rõ bản 1 cũ vẫn
  verify/restore kèm cảnh báo chưa mã hoá; audit phân biệt
  backup-encrypted/backup-plain-legacy. Không có đường khôi phục khi
  mất mật khẩu.
- TLS 1.3 duy nhất từ 0.7.0 (bỏ TLS 1.2): kênh điều khiển hai đầu đều
  của SDWANLITE; console cần trình duyệt hỗ trợ TLS 1.3. Từ 0.8.0
  provider TLS thu hẹp: chỉ AES-128-GCM-SHA256 + X25519 + xác minh
  ECDSA P-256/SHA-256, khoá riêng nạp chỉ ECDSA (chứng chỉ SDWANLITE
  tự sinh đều ECDSA P-256). Yêu cầu tối thiểu của trình duyệt mở
  console: TLS 1.3 + X25519 + AES-128-GCM-SHA256 + ECDSA P-256.
  Trình duyệt cũ thiếu một khả năng bắt buộc sẽ bắt tay thất bại
  fail-closed — không có hạ cấp TLS, không trang lỗi qua kết nối chưa
  bắt tay được; cách xử lý là dùng trình duyệt hiện đại, không nới
  provider. Pentest lab kiểm bốn hồ sơ thiếu khả năng (chỉ TLS 1.2,
  TLS 1.3 chỉ P-256, chỉ ChaCha20-Poly1305, chỉ AES-256-GCM) đều bị
  từ chối, đối chứng dương AES-128-GCM+X25519 bắt tay được, và
  console vẫn phục vụ sau các lần bắt tay hỏng.
- Pentest lab nội bộ theo Rules of Engagement: docs/PENTEST-LAB.md +
  `scripts/pentest-lab.sh` (auth/session/CSRF/brute-force, mTLS giả
  mạo, gói cấu hình sửa/hạ cấp, cạn tài nguyên). Chưa thay pentest độc
  lập ngoài đội. CI của repo (`.github/workflows/ci.yml`, quyền chỉ
  đọc, không secret) chạy cùng cổng verify 9 bước + pentest lab trên
  mỗi PR và mỗi lần đẩy lên `main`; CI xanh không thay pentest độc
  lập hay kiểm chứng trên máy vận hành.
- Chưa chứng minh: áp overlay lên interface/thiết bị chi nhánh thật
  (lab namespace cách ly đã chứng minh), health-check lưu lượng thật
  ngoài lab, pháp lý dữ liệu.
