# Phân tầng Free / Commercial

> **Trạng thái:** tài liệu mục tiêu/thiết kế. Tính năng chỉ được coi là đã có khi ROADMAP đánh dấu kèm bằng chứng test/lab; phần còn lại là chưa triển khai.


Nguyên tắc: bản Free phải dùng thật được cho doanh nghiệp nhỏ; bản
Commercial bán khả năng mở rộng, tự động hoá sâu và hỗ trợ — không bán
lại an toàn cơ bản. Cập nhật bảo mật cho cả hai tầng.

## Free (tự host)

- Controller tự host, giới hạn số site hợp lý (chốt sau khi đo chi phí vận hành).
- Overlay WireGuard, dual-WAN failover, chọn đường theo SLA 3 lớp lưu lượng.
- QoS cơ bản cho thoại/ERP, firewall phân đoạn cơ bản.
- Giám sát latency/jitter/loss, cảnh báo cơ bản, lịch sử ngắn.
- Cập nhật bảo mật, xuất cấu hình.

## Commercial

- Cloud orchestrator đa tổ chức/MSP, HA controller, lịch sử dài + báo cáo SLA.
- Chọn đường theo ứng dụng nâng cao, nhận diện ứng dụng sâu hơn.
- Path conditioning: FEC, nhân bản gói cho lưu lượng quan trọng, sửa thứ tự gói.
- WAN optimization (nén/khử trùng lặp) khi chứng minh được hiệu quả đo thật.
- NGFW/IPS, SASE/SSE tích hợp, chính sách theo danh tính người dùng.
- Tự động hoá: API, webhook, template nâng cao, triển khai theo đợt có phê duyệt.
- Hỗ trợ SLA, đào tạo, thiết bị edge đóng gói sẵn.

## Chưa chốt

- Tên sản phẩm, giá, giới hạn site của Free, mô hình licence (theo site/băng thông).
- Chỉ chốt sau pilot đo thật và kiểm tra nhãn hiệu/tên miền/pháp lý.
