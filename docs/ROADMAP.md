# Lộ trình

## Giai đoạn 0 — Nền (2026-12-26)
- [x] Xoá hẳn cây cũ theo xác nhận của anh Lâm, dựng workspace mới (kiểm tra thư mục trống, cargo test lab).
- [x] `sdwan-core`: mô hình đường/SLA/chọn đường + test.
- [ ] Tài liệu kiến trúc, phân tầng, bảo mật, bài học hãng lớn.

## Giai đoạn 1 — MVP đo và chọn đường (lab)
- [x] Probe UDP đo latency/jitter/loss; EWMA + chống dao động; simulate failover.
- [ ] Edge áp chọn đường + failover trong lab (namespace/VM), đo thời gian hội tụ.
- [ ] QoS thoại dưới tải: đo MOS ước lượng trước/sau.
- Cổng: test xanh + báo cáo số đo lab; chưa chạm mạng thật.

## Giai đoạn 2 — Overlay + controller tối thiểu
- [x] Controller lab: đăng ký edge, cấp địa chỉ overlay 10.77.0.0/16,
      sổ đăng ký bền qua khởi động lại, chính sách 3 lớp, danh sách peer.
- [x] Edge: enroll + sinh cấu hình WireGuard từ peer của controller
      (khoá riêng ở lại máy edge).
- [x] TLS kênh điều khiển (rustls, ghim vân tay chứng chỉ controller),
      mã đăng ký một lần gắn site/edge, hết hạn 24h, lưu dạng băm.
- [x] Xác thực hai chiều bằng vân tay chứng chỉ edge (mTLS lab, giả mạo bị chặn).
- [ ] Cấu hình ký số + rollback.
- [ ] Console tối thiểu: trạng thái site/đường, cảnh báo.

## Giai đoạn 3 — Pilot một chi nhánh thật
- Chỉ khi anh Lâm duyệt, qua Bé Sóng nếu chạm MikroTik, có rollback.
- Tiêu chí đạt đo được: thoại hai chiều, ERP, failover, QoS giờ cao điểm.

## Giai đoạn 4 — Commercial hoá
- Multi-tenant/MSP, path conditioning, NGFW/IPS, báo cáo SLA, hỗ trợ.
- Kiểm tra nhãn hiệu/tên miền/pháp lý dữ liệu trước khi bán.
