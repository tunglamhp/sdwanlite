# Bảo mật

> **Trạng thái:** tài liệu mục tiêu/thiết kế. Tính năng chỉ được coi là đã có khi ROADMAP đánh dấu kèm bằng chứng test/lab; phần còn lại là chưa triển khai.


- Không tự chế mã hoá. Overlay WireGuard; kênh điều khiển TLS với xác thực
  hai chiều; cấu hình và bản cập nhật ký số, chống hạ cấp phiên bản.
- Danh tính edge: khoá riêng sinh tại thiết bị, không rời thiết bị;
  controller chỉ giữ khoá công khai. Thu hồi danh tính phải làm được ngay.
- Phân quyền theo vai trò, audit log mọi thay đổi chính sách, phê duyệt
  hai người cho thay đổi nguy hiểm ở tầng Commercial.
- Secret: không trong log, argv, HTML/JS, repo. File secret quyền 0600.
- Edge mặc định chặn inbound; quản trị chỉ qua kênh điều khiển đã xác thực.
- Pentest theo Rules of Engagement trước pilot thật và trước thương mại hoá;
  Critical/High chưa vá thì BLOCK phát hành.
- Riêng tư: telemetry chỉ gồm số đo mạng cần thiết; nhận diện ứng dụng sâu
  phải khai báo rõ dữ liệu thu thập và cho phép tắt.

- Console lab (bề mặt mới, chỉ đọc): HTTP tối giản tự viết bằng thư viện
  chuẩn, chỉ nhận GET các đường cố định (`/`, `/api/status`, logo/favicon),
  trần kích thước phần đầu request 8 KiB, tối đa 32 dòng header (quá thì
  trả 431), deadline tổng 5 giây cho toàn bộ việc đọc phần đầu request
  (không phải mỗi lần đọc một timeout riêng, chống slowloris; quá hạn trả
  408), giới hạn kết nối đồng thời. Khi nghe trên loopback, header `Host`
  phải thuộc loopback (`127.0.0.1`, `localhost` hoặc `[::1]`, có hoặc không
  kèm cổng); `Host` lạ hoặc thiếu trả 403, chống DNS rebinding vào console
  localhost. Mọi phản hồi, kể cả lỗi 403/408/431/500, đều mang đủ header
  CSP/nosniff/no-store. `/api/status` chỉ xuất site/edge/địa
  chỉ overlay và phiên bản cấu hình — không khoá công khai, vân tay chứng
  chỉ, endpoint hay mã đăng ký (kể cả dạng băm), có test chống lộ. Chưa có
  đăng nhập/phân quyền: mặc định nghe 127.0.0.1:51823, nghe ngoài localhost
  thì in cảnh báo; chỉ dùng lab/localhost, không mở ra mạng thật. Đăng
  nhập/phân quyền + audit là điều kiện trước pilot, BLOCK pilot giữ nguyên.
- Cấu hình ký số (lab đã chứng minh): controller giữ khoá ký riêng quyền
  0600, edge ghim khoá công khai; gói cấu hình sai chữ ký/sai người nhận/
  hạ cấp phiên bản bị từ chối; áp nguyên tử, health-check thất bại tự
  rollback, mốc phiên bản cao nhất không hạ kể cả khi rollback thủ công.
  Chưa chứng minh: áp overlay thật lên interface, health-check lưu lượng
  thật, xoay khoá ký.
