# sdwanlite

sdwanlite là sản phẩm SD-WAN cho doanh nghiệp nhiều chi nhánh: kết nối các
site qua overlay mã hoá, đo chất lượng từng đường truyền liên tục và tự
chọn đường tốt nhất cho từng lớp lưu lượng — thoại, ứng dụng nghiệp vụ và
lưu lượng thường — để chi nhánh luôn thông suốt kể cả khi một đường gặp sự cố.

## Tính năng chính

- **Overlay site-to-site:** các chi nhánh kết nối về nhau qua đường hầm mã
  hoá WireGuard, địa chỉ overlay cấp tự động, khoá riêng của từng edge sinh
  và ở lại tại thiết bị.
- **Đo và chọn đường theo SLA:** latency, jitter, mất gói và băng thông được
  đo liên tục, làm mượt chống nhiễu; đường mới chỉ được chọn khi tốt hơn rõ
  rệt và bền vững, còn khi đường đang dùng hỏng hoặc vi phạm SLA thì chuyển
  ngay.
- **Controller tập trung:** đăng ký edge bằng mã một lần, kênh điều khiển
  TLS xác thực hai chiều, chính sách ba lớp lưu lượng, sổ đăng ký bền qua
  khởi động lại.
- **An toàn mặc định:** cấu hình và cập nhật ký số, tự rollback khi kiểm tra
  sức khoẻ thất bại, edge tiếp tục chạy bằng chính sách cuối khi mất liên
  lạc với controller, cập nhật bảo mật cho mọi tầng sản phẩm.
- **Hai tầng sản phẩm:** Free tự host cho doanh nghiệp nhỏ dùng thật;
  Commercial cho mở rộng đa tổ chức, tự động hoá sâu, báo cáo SLA và hỗ trợ.

## Cấu trúc mã nguồn

- `crates/core` — mô hình đường truyền, chấm điểm SLA, chọn đường
- `crates/edge` — agent tại chi nhánh: đo đường, đăng ký, sinh cấu hình overlay
- `crates/controller` — bộ điều phối trung tâm: đăng ký edge, chính sách, peer
- `docs/` — kiến trúc, phân tầng sản phẩm, lộ trình, bảo mật

## Kiểm chứng

```sh
bash scripts/verify.sh
```

Cổng kiểm chứng gồm định dạng mã, clippy, test, quét secret, nhất quán tài
liệu và lab đầu-cuối controller + edge.
