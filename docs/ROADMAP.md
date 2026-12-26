# Lộ trình

## Giai đoạn 0 — Nền (2026-12-26)
- [x] Xoá hẳn cây cũ theo xác nhận của anh Lâm, dựng workspace mới.
- [x] `sdwan-core`: mô hình đường/SLA/chọn đường + test.
- [ ] Tài liệu kiến trúc, phân tầng, bảo mật, bài học hãng lớn.

## Giai đoạn 1 — MVP đo và chọn đường (lab)
- Probe đo latency/jitter/loss trên 2 đường giả lập; số đo lặp lại được.
- Edge áp chọn đường + failover trong lab (namespace/VM), đo thời gian hội tụ.
- QoS thoại dưới tải: đo MOS ước lượng trước/sau.
- Cổng: test xanh + báo cáo số đo lab; chưa chạm mạng thật.

## Giai đoạn 2 — Overlay + controller tối thiểu
- WireGuard mesh tự động giữa edge, đăng ký edge bằng mã một lần.
- Controller: site, chính sách 3 lớp, cấu hình ký số, rollback.
- Console tối thiểu: trạng thái site/đường, cảnh báo.

## Giai đoạn 3 — Pilot một chi nhánh thật
- Chỉ khi anh Lâm duyệt, qua Bé Sóng nếu chạm MikroTik, có rollback.
- Tiêu chí đạt đo được: thoại hai chiều, ERP, failover, QoS giờ cao điểm.

## Giai đoạn 4 — Commercial hoá
- Multi-tenant/MSP, path conditioning, NGFW/IPS, báo cáo SLA, hỗ trợ.
- Kiểm tra nhãn hiệu/tên miền/pháp lý dữ liệu trước khi bán.
