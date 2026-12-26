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

- Console lab (có đăng nhập/phân quyền, đã chứng minh trong lab): HTTP tối
  giản tự viết bằng thư viện chuẩn, trần kích thước phần đầu request 8 KiB,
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
  `Secure` khi console chạy sau TLS (biến môi trường
  `SDWAN_CONSOLE_SECURE_COOKIE=1` hoặc reverse proxy báo
  `X-Forwarded-Proto: https`). Đăng xuất huỷ phiên; đổi/đặt lại mật khẩu
  huỷ mọi phiên của tài khoản đó. Mọi thao tác ghi yêu cầu CSRF token qua
  header, kèm kiểm tra Origin cùng Host và thân JSON.
- Chống dò mật khẩu: khoá tạm theo tên đăng nhập + địa chỉ nguồn sau 5 lần
  sai (mặc định khoá 300 giây; lab rút ngắn bằng biến môi trường), lỗi đăng
  nhập dùng chung một câu và tài khoản không tồn tại vẫn kiểm tra với băm
  giả để không lộ tài khoản có tồn tại hay không.
- Audit log `<store>.audit.log` quyền 0600: đăng nhập thành/bại/bị khoá,
  thiết lập admin đầu tiên, tạo tài khoản, đổi quyền, đổi/đặt lại mật khẩu,
  xoá tài khoản, đăng xuất. Không ghi mật khẩu hay token vào audit log, có
  kiểm chứng trong lab-test.
- Giới hạn thật của console: HTTP trên localhost cho lab, chưa có TLS tích
  hợp. Nghe ngoài localhost thì in cảnh báo; muốn phơi ra mạng phải đặt sau
  reverse proxy TLS, không mở thẳng ra Internet và không tuyên bố an toàn
  Internet. Pilot chi nhánh thật vẫn BLOCK: cần chứng minh áp overlay lên
  interface thật, pentest theo Rules of Engagement và phê duyệt riêng.
- Cấu hình ký số (lab đã chứng minh): controller giữ khoá ký riêng quyền
  0600, edge ghim khoá công khai; gói cấu hình sai chữ ký/sai người nhận/
  hạ cấp phiên bản bị từ chối; áp nguyên tử, health-check thất bại tự
  rollback, mốc phiên bản cao nhất không hạ kể cả khi rollback thủ công.
  Chưa chứng minh: áp overlay thật lên interface, health-check lưu lượng
  thật, xoay khoá ký.
