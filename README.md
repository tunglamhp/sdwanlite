<p align="center">
  <img src="assets/logo.svg" alt="Logo SDWANLITE" width="96" height="96">
</p>

<h1 align="center">SDWANLITE</h1>

<p align="center">
  <strong>Phiên bản 0.1.0 — lab preview</strong><br>
  Chi nhánh luôn thông suốt, kể cả khi một đường truyền gặp sự cố.
</p>

> **Trạng thái thật:** 0.1.0 là bản xem trước trong phòng lab. Mọi số đo dưới
> đây đều là số đo lab có ghi rõ điều kiện, chưa chạy pilot trên mạng chi
> nhánh thật và chưa phải cam kết chất lượng ngoài thực tế.

## Vấn đề ở chi nhánh

Doanh nghiệp nhiều chi nhánh thường có hai đường Internet, nhưng khi một
đường chậm, chập chờn hoặc đứt hẳn, nhân viên vẫn phải chờ, gọi điện báo IT,
hoặc tự đổi dây mạng. Cuộc gọi thoại rè, phần mềm nghiệp vụ quay vòng, trong
khi đường còn lại vẫn đang trống. Cấu hình từng chi nhánh bằng tay thì chậm
và dễ sai, một cấu hình sai có thể làm cả chi nhánh mất liên lạc.

## SDWANLITE giải quyết thế nào

Mục tiêu vận hành của SDWANLITE là nối các chi nhánh thành một mạng riêng
mã hoá, đo chất lượng từng đường truyền liên tục và tự chọn đường tốt nhất
cho từng loại lưu lượng (phần đã chứng minh trong lab và phần chưa chứng
minh được ghi rõ ở từng mục dưới đây):

- **Thoại** được ưu tiên cao nhất để nghe rõ, không bị lưu lượng thường chen.
- **Phần mềm nghiệp vụ** đi đường ổn định, ưu tiên thứ hai.
- **Lưu lượng thường** đi đường còn trống.

Khi đường đang dùng suy thoái hoặc đứt, hệ thống tự chuyển sang đường còn
lại. Khi đường cũ hồi phục, hệ thống chỉ chuyển về khi nó tốt hơn rõ rệt và
bền vững, để tránh nhảy qua nhảy lại làm gián đoạn cuộc gọi. Quản trị viên
xem trạng thái bằng console web tiếng Việt dễ hiểu, phần kỹ thuật nằm sau
phần đời thường.

## Điểm mạnh công nghệ

- **Viết bằng Rust** — nhanh, nhẹ, an toàn bộ nhớ, phù hợp chạy lâu dài tại
  chi nhánh.
- **Mạng riêng mã hoá WireGuard** — chi nhánh nối về nhau qua đường hầm mã
  hoá, địa chỉ trong mạng riêng cấp tự động. Trong lab hiện tại, hệ thống
  sinh cấu hình WireGuard từ dữ liệu controller; áp lên interface thật của
  thiết bị chưa được chứng minh.
- **Đo đường liên tục** — độ trễ, độ rung (jitter), mất gói được đo và làm
  mượt chống nhiễu trước khi quyết định.
- **Tự chọn đường, chống dao động** — chuyển ngay khi đường hỏng hoặc vi
  phạm ngưỡng chất lượng, nhưng không nhảy đường khi chất lượng chỉ dao
  động quanh ngưỡng. Số đo lab: chuyển đường trung vị **314 ms** khi một
  đường chết hẳn và **540 ms** khi đường suy thoái (5 lần mỗi trường hợp,
  lab hai đường suy hao kiểm soát).
- **Ưu tiên thoại (QoS)** — trong mô hình lab, thoại giữ độ trễ thấp dưới
  tải nặng; điểm chất lượng thoại ước lượng (MOS) **4,38** có ưu tiên so với
  1,00 không ưu tiên (3 lần mỗi trường hợp). QoS trên interface thật của
  thiết bị chưa được chứng minh.
- **Cấu hình ký số + tự rollback** — cấu hình phát xuống chi nhánh được ký
  số; nếu kiểm tra sức khoẻ sau khi áp thất bại, thiết bị tự quay về bản
  cấu hình trước.
- **Console chỉ đọc** — trạng thái chi nhánh/thiết bị thật bằng tiếng đời
  thường trước, kỹ thuật sau; đường/ứng dụng là DEMO xem trước (dữ liệu mẫu
  tĩnh, luôn gắn nhãn DEMO), chưa có site thật thì ghi rõ chưa có, không giả
  lập số liệu trực tiếp.

Chi tiết số đo và giới hạn: [docs/LAB-MEASUREMENTS.md](docs/LAB-MEASUREMENTS.md).

## Bảo mật

- **Mã đăng ký một lần** cho từng thiết bị chi nhánh, hết hạn 24 giờ, chỉ
  lưu dạng băm và bị tiêu huỷ ngay sau lần dùng đúng đầu tiên.
- **Kênh điều khiển TLS xác thực hai chiều (mTLS)** — thiết bị ghim vân tay
  chứng chỉ của controller; controller kiểm tra vân tay chứng chỉ của thiết
  bị, giả mạo danh tính bị chặn trong lab.
- **Khoá riêng ở lại thiết bị chi nhánh** — controller chỉ giữ khoá công khai.
- **Cấu hình ký Ed25519, chống hạ cấp** — gói cấu hình sai chữ ký, sai người
  nhận hoặc phiên bản cũ phát lại đều bị từ chối, kể cả sau khi đã rollback.
- **Console chưa có đăng nhập/phân quyền** — chỉ đọc, chỉ dùng trong lab
  hoặc localhost, không mở ra mạng thật. Xem [docs/SECURITY.md](docs/SECURITY.md).

## Dùng thử nhanh (lab)

Cần Rust (cargo). Mọi lệnh dưới đây chạy trên máy của bạn, không chạm mạng
thật.

```sh
# 1. Build
cargo build --workspace

# 2. Chạy controller (in vân tay chứng chỉ để ghim ở thiết bị chi nhánh)
./target/debug/sdwan-controller 127.0.0.1:51822 controller-registry.tsv

# 3. Mở console lab chỉ đọc ở terminal khác, rồi vào http://127.0.0.1:51823/
./target/debug/sdwan-controller console controller-registry.tsv 127.0.0.1:51823

# 4. Kiểm chứng toàn bộ (9 bước: định dạng, clippy, test, quét secret,
#    tuyên bố, lộ trình, nội dung công khai, nhất quán phiên bản, lab đầu-cuối)
bash scripts/verify.sh
```

Đăng ký một thiết bị chi nhánh vào controller và sinh cấu hình overlay được
kiểm chứng tự động trong `scripts/lab-test.sh` (chạy ở bước cuối của
`verify.sh`). Logo và ý nghĩa của nó: [assets/README.md](assets/README.md).

## Hai tầng sản phẩm (mục tiêu, chưa phát hành)

Bảng dưới đây là **mục tiêu phân tầng, chưa phải tính năng đã có để dùng
thật**: bản 0.1.0 hiện chỉ là lab preview, chưa pilot mạng chi nhánh thật,
chưa có gói Free/Commercial phát hành. Tính năng chỉ được coi là đã có khi
lộ trình đánh dấu kèm bằng chứng test/lab.

| | Free (tự host) — mục tiêu | Commercial — mục tiêu, chưa có |
|---|---|---|
| Đối tượng (mục tiêu) | Doanh nghiệp nhỏ dùng thật sau pilot đạt | Mở rộng đa tổ chức, nhiều chi nhánh |
| Nội dung (mục tiêu; phần chưa chứng minh ghi ở trên) | Controller tự host, overlay mã hoá, tự chuyển đường, ưu tiên thoại/nghiệp vụ, giám sát cơ bản, cập nhật bảo mật | Quản trị đa tổ chức, báo cáo SLA, tự động hoá sâu, tính năng nâng cao, hỗ trợ — chưa triển khai |

An toàn cơ bản không bị khoá sau bản trả phí (nguyên tắc mục tiêu): cập nhật
bảo mật cho cả hai tầng. Chi tiết và phần chưa chốt:
[docs/PRODUCT-TIERS.md](docs/PRODUCT-TIERS.md).

## Lộ trình ngắn

1. **Đã có trong lab (0.1.0):** đo và chọn đường chống dao động, controller
   TLS/mTLS + mã một lần, cấu hình ký số + rollback, console chỉ đọc.
2. **Tiếp theo:** pilot một chi nhánh thật — chỉ khi được phê duyệt riêng,
   có kế hoạch rollback và kiểm thử bảo mật đạt.
3. **Sau pilot:** hoàn thiện tầng Commercial theo số đo thật.

Chi tiết kèm bằng chứng từng mục: [docs/ROADMAP.md](docs/ROADMAP.md).
Lịch sử phiên bản: [CHANGELOG.md](CHANGELOG.md).

## Cấu trúc mã nguồn

- `crates/core` — mô hình đường truyền, chấm điểm chất lượng, chọn đường
- `crates/edge` — agent tại chi nhánh: đo đường, đăng ký, sinh cấu hình overlay
- `crates/controller` — bộ điều phối trung tâm và console lab chỉ đọc
- `assets/` — logo và favicon tự vẽ
- `docs/` — kiến trúc, số đo lab, phân tầng, lộ trình, bảo mật
