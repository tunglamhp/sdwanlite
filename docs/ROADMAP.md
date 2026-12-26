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
      đường/ứng dụng là DEMO xem trước gắn nhãn, chỉ lab/localhost):
      test controller + lab-test console + ảnh chụp docs/screenshots/,
      sổ lệch docs/UI-LEDGER.md. Cảnh báo chủ động chưa có.
- [x] Console đăng nhập/phân quyền admin/chỉ xem trong lab (mã thiết lập một lần,
      Argon2id, phiên cookie HttpOnly + SameSite=Strict, CSRF, khoá dò
      mật khẩu, audit log): test controller + lab-test console auth
      (chưa đăng nhập chặn API, viewer không ghi, thiếu CSRF bị chặn,
      hết hạn/đăng xuất, khoá brute-force, không lộ băm/token) + ảnh chụp
      docs/screenshots/. TLS tích hợp chưa có: HTTP localhost lab, phơi
      mạng cần reverse proxy TLS.

## Giai đoạn 3 — Pilot một chi nhánh thật
- BLOCK hiện tại: chỉ khi được phê duyệt riêng, có kế hoạch rollback, áp
  overlay/QoS lên interface thật được chứng minh và pentest theo Rules of
  Engagement đạt (không còn Critical/High chưa vá).
- Tiêu chí đạt đo được: thoại hai chiều, ERP, failover, QoS giờ cao điểm.
