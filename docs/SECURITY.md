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

- Cấu hình ký số (lab đã chứng minh): controller giữ khoá ký riêng quyền
  0600, edge ghim khoá công khai; gói cấu hình sai chữ ký/sai người nhận/
  hạ cấp phiên bản bị từ chối; áp nguyên tử, health-check thất bại tự
  rollback, mốc phiên bản cao nhất không hạ kể cả khi rollback thủ công.
  Chưa chứng minh: áp overlay thật lên interface, health-check lưu lượng
  thật, xoay khoá ký.
