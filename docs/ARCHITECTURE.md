# Kiến trúc

> **Trạng thái:** tài liệu mục tiêu/thiết kế. Tính năng chỉ được coi là đã có khi ROADMAP đánh dấu kèm bằng chứng test/lab; phần còn lại là chưa triển khai.


Ngày chốt nền: 2026-12-26.

## Thành phần

1. **Edge agent** (Rust, tại mỗi chi nhánh)
   - Nhiều WAN: cáp quang, LTE/5G, MPLS nếu có.
   - Overlay WireGuard site-to-site; không tự chế mã hoá.
   - Probe đo latency/jitter/loss/băng thông từng đường, liên tục.
   - Chọn đường theo lớp lưu lượng bằng `sdwan-core`; failover khi đường
     chết hoặc vi phạm SLA kéo dài (chống dao động bằng hysteresis).
   - QoS: ưu tiên thoại/ERP, chống bufferbloat (CAKE/HTB qua tc).
   - Firewall + phân đoạn mạng tại biên; mặc định chặn, mở theo chính sách.
   - Nhận cấu hình ký số từ controller, áp dụng nguyên tử, tự rollback
     khi mất liên lạc hoặc kiểm tra sức khoẻ thất bại.

2. **Controller/Orchestrator** (Rust)
   - Đăng ký site/edge, cấp danh tính và khoá, zero-touch provisioning.
   - Chính sách theo ý định nghiệp vụ: người dùng khai báo lớp lưu lượng
     (thoại, ERP, thường) và SLA mong muốn; hệ thống dịch thành quy tắc
     chọn đường/QoS/bảo mật cho từng edge.
   - Template theo loại chi nhánh, triển khai theo đợt, rollback một chạm.
   - Telemetry, cảnh báo, lịch sử chất lượng đường, báo cáo SLA (lab
     0.9.0: REPORT jitter/đường nguồn edge tự báo + MEASURE/ECHO nonce
     controller tự đo kênh điều khiển, lịch sử bền 30 ngày/50.000 mẫu
     tách nhãn nguồn, SLA 7 ngày kèm mẫu số; sao lưu mã hoá
     AES-256-GCM/Argon2id một file có manifest checksum + rollback
     khi lỗi, gói rõ cũ đọc kèm cảnh báo, khôi phục fail-closed khi
     controller/console đang chạy qua khoá flock theo vai; đo đường
     dữ liệu lab data-plane-lab qua overlay WireGuard trong namespace
     cách ly, tách nhãn khỏi kênh điều khiển).

3. **Console** (web)
   - Mục tiêu: trạng thái chi nhánh/đường/ứng dụng bằng tiếng đời thường
     trước, kỹ thuật sau. Hiện tại (lab): đăng nhập/phân quyền admin/chỉ
     xem + audit log, chi nhánh/thiết bị thật, cảnh báo chủ động và SLA
     đường thật; ứng dụng vẫn là dữ liệu mẫu xem trước tách nhãn. TLS
     1.3 tích hợp chứng chỉ tự sinh + vân tay để so khớp/ghim,
     cookie Secure mặc định; HTTP rõ chỉ loopback khi chọn rõ.
   - Desktop + điện thoại, sáng/tối, cổng thiết kế tổng hợp v2.

## Nguyên tắc

- An toàn mặc định: ký số cấu hình/cập nhật, phân quyền, audit log,
  secret không nằm dạng rõ, không secret trong log/argv.
- Đo trước, quyết sau: mọi tuyên bố chất lượng kèm số đo lặp lại được.
- Edge tự sống khi mất controller: giữ chính sách cuối, failover cục bộ.
- Không khoá khách hàng: xuất cấu hình, tài liệu giao thức mở ở mức hợp lý.
