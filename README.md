<p align="center">
  <img src="assets/logo.svg" alt="Logo SDWANLITE" width="96" height="96">
</p>

<h1 align="center">SDWANLITE</h1>

<p align="center">
  <strong>Phiên bản 0.12.0 — lab preview</strong><br>
  Chi nhánh luôn thông suốt, kể cả khi một đường truyền gặp sự cố.
</p>

> **Trạng thái thật:** 0.12.0 là bản xem trước trong phòng lab. Mọi số đo dưới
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
  hoá, địa chỉ trong mạng riêng cấp tự động. Cấu hình site-to-site đầy đủ
  (LAN hai phía trong AllowedIPs, MTU, DNS) đã tích hợp vào
  controller/edge: quản trị viên khai mạng từng site
  (`set-site-network`), gói cấu hình ký số mang dòng SITE, edge kiểm chữ
  ký + health-check ngữ nghĩa rồi sinh `wg0.conf` đầy đủ; gói cũ không
  mạng site vẫn áp dạng overlay. Lab cách ly dựng interface WireGuard
  thật từ chính `wg0.conf` đã áp đó bằng lệnh sản phẩm
  `sdwan-edge apply-interface` (netlink + `ip`, không shell, kiểm tra
  nghiêm ngặt trước khi chạm kernel, `--check` không chạm mạng); khoá
  riêng sinh tại máy edge bằng `sdwan-edge wg-keygen` (0600, không ghi
  đè). Áp lên thiết bị chi nhánh thật vẫn chưa được chứng minh.
- **Đo đường liên tục** — độ trễ, độ rung (jitter), mất gói được đo và làm
  mượt chống nhiễu trước khi quyết định.
- **Tự chọn đường, chống dao động** — chuyển ngay khi đường hỏng hoặc vi
  phạm ngưỡng chất lượng, nhưng không nhảy đường khi chất lượng chỉ dao
  động quanh ngưỡng. Số đo lab: chuyển đường trung vị **314 ms** khi một
  đường chết hẳn và **540 ms** khi đường suy thoái (5 lần mỗi trường hợp,
  lab hai đường suy hao kiểm soát).
- **Ưu tiên thoại (QoS)** — trong mô hình lab, thoại giữ độ trễ thấp dưới
  tải nặng; điểm chất lượng thoại ước lượng (MOS) **4,38** có ưu tiên so với
  1,00 không ưu tiên (3 lần mỗi trường hợp). Ngoài mô hình, lab cách ly
  (network namespace) đã áp nguyên văn script QoS của sản phẩm
  (`sdwan-edge qos-script wg0 10`, phân lớp theo fwmark gán bằng nft)
  lên interface wg0 thật trong namespace: thoại RTT trung bình
  **400,13 ms → 1,19 ms** dưới bulk bão hoà ở nút cổ chai 10 Mbit/s.
  QoS trên interface thật của thiết bị chi nhánh vẫn chưa được chứng minh.
- **Cấu hình ký số + tự rollback** — cấu hình phát xuống chi nhánh được ký
  số; nếu kiểm tra sức khoẻ sau khi áp thất bại, thiết bị tự quay về bản
  cấu hình trước.
- **Console có đăng nhập/phân quyền** — trạng thái chi nhánh/thiết bị thật
  bằng tiếng đời thường trước, kỹ thuật sau; đường/ứng dụng là dữ liệu
  mẫu xem trước (số mẫu tĩnh, luôn gắn nhãn DỮ LIỆU MẪU), chưa có chi
  nhánh thật thì ghi rõ
  chưa có, không giả lập số liệu trực tiếp. Tài khoản quản trị xem và quản
  lý tài khoản, tài khoản chỉ xem không thay đổi được gì.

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
- **Console đăng nhập/phân quyền + TLS tích hợp** — mật khẩu băm
  Argon2id, phiên đăng nhập bằng cookie HttpOnly + SameSite=Strict +
  Secure mặc định khi TLS, thao tác ghi cần CSRF token, khoá tạm khi dò
  mật khẩu, audit log đăng nhập/quản trị. Admin đầu tiên tạo bằng mã
  thiết lập một lần in ở console máy chủ, không có mật khẩu mặc định.
  Chứng chỉ console tự sinh kèm vân tay in ở máy chủ để so khớp khi
  trình duyệt cảnh báo; HTTP rõ chỉ nghe loopback khi chọn rõ. Chứng
  chỉ tự ký không đồng nghĩa an toàn khi mở thẳng ra Internet. Xem
  [docs/SECURITY.md](docs/SECURITY.md).
- **Sao lưu mã hoá + khôi phục có kiểm chứng** — `backup` bắt buộc mật
  khẩu qua biến môi trường/stdin (không qua dòng lệnh), gói mã hoá
  AES-256-GCM với khoá suy Argon2id; `verify-backup`/`restore` qua truy
  cập file máy chủ: một file 0600 gồm sổ, tài khoản, audit, lịch sử đo
  và khoá, manifest SHA-256 từng thành phần + checksum toàn gói trong
  phần rõ; khôi phục kiểm chứng trước/sau, ghi nguyên tử, lỗi thì quay
  về trạng thái trước. Gói cũ chưa mã hoá vẫn khôi phục được kèm cảnh
  báo. Mất mật khẩu là không khôi phục được gói. Khôi phục khi
  controller/console cùng sổ đang chạy bị từ chối fail-closed qua khoá
  đang chạy theo vai (audit ghi vết bị chặn, chưa chạm thành phần nào)
  kèm hướng dẫn dừng tiến trình rồi chạy lại; tiến trình bản cũ vẫn
  phải dừng thủ công.
- **Đo độc lập từ controller** — ngoài số đo thiết bị tự báo (REPORT),
  controller tự đo kênh điều khiển tới thiết bị bằng thử thách echo xác
  thực qua mTLS (`sdwan-edge measure`), ghi lịch sử tách nhãn nguồn
  "Controller tự đo"/"Edge tự báo" trên console. Đây là số đo kênh điều
  khiển; đường dữ liệu được đo riêng trong lab cách ly (UDP echo giữa
  hai LAN namespace qua overlay WireGuard thật, nhãn data-plane-lab,
  RTT/jitter/mất gói kèm mẫu số ở docs/LAB-MEASUREMENTS.md) — số lab
  trong một máy, chưa phải đo WAN thật.
- **Xoay/thu hồi khoá ký cấu hình** — edge giữ sổ neo tin cậy bền, chỉ
  nhận khoá mới qua tuyên bố do khoá cũ ký; khoá đã thu hồi bị từ chối
  kể cả rollback. Khôi phục admin duy nhất qua truy cập file máy chủ
  có audit. Bằng chứng lab: `scripts/lab-test.sh`,
  `scripts/pentest-lab.sh`, [docs/PENTEST-LAB.md](docs/PENTEST-LAB.md).

## Dùng thử nhanh (lab)

Cần Rust (cargo, bản ổn định từ 1.89 trở lên cho khoá file của thư viện chuẩn). Mọi lệnh dưới đây chạy trên máy của bạn, không chạm mạng
thật.

```sh
# 1. Build
cargo build --workspace

# 2. Chạy controller (in vân tay chứng chỉ để ghim ở thiết bị chi nhánh)
./target/debug/sdwan-controller 127.0.0.1:51822 controller-registry.tsv

# 3. Mở console lab ở terminal khác, rồi vào https://127.0.0.1:51823/
#    Chứng chỉ tự ký: chỉ tiếp tục khi vân tay trong trình duyệt khớp
#    dòng console-cert-sha256 in ở console máy chủ. Lần đầu chưa có tài
#    khoản, console máy chủ in mã thiết lập một lần; nhập mã đó trên web
#    để tạo tài khoản quản trị đầu tiên.
./target/debug/sdwan-controller console controller-registry.tsv 127.0.0.1:51823

# 4. Kiểm chứng toàn bộ (9 bước: định dạng, clippy, test, quét secret,
#    tuyên bố, lộ trình, nội dung công khai, nhất quán phiên bản, lab đầu-cuối)
bash scripts/verify.sh
```

Đăng ký một thiết bị chi nhánh vào controller và sinh cấu hình overlay được
kiểm chứng tự động trong `scripts/lab-test.sh` (chạy ở bước cuối của
`verify.sh`). Logo và ý nghĩa của nó: [assets/README.md](assets/README.md).

## Lộ trình ngắn

1. **Đã có trong lab (0.12.0):** gói tự host systemd không dịch vụ ngoài (`deploy/selfhost/`, hướng dẫn `--help` hai binary, `wg-keygen`, `apply-interface` dựng interface thật trong lab cách ly), đo và chọn đường chống dao động, controller
   TLS/mTLS + mã một lần, cấu hình ký số + rollback + xoay/thu hồi khoá,
   mạng site (LAN/MTU/DNS) trong gói ký số với health-check ngữ nghĩa và
   `wg0.conf` do edge sinh, console TLS tích hợp đăng nhập/phân quyền
   admin/chỉ xem + audit log, console dễ dùng + trợ năng, pentest lab nội
   bộ theo Rules of Engagement, cảnh báo chủ động trên console (mục
   "Cần chú ý": mất kết nối/đường đang chậm từ lần liên lạc xác thực và
   số đo edge tự báo, tự cập nhật 30 giây, aria-live), lịch sử chất
   lượng đường bền 30 ngày + báo cáo SLA 7 ngày kèm mẫu số trên console
   (dữ liệu mẫu tách nhãn riêng), sao lưu mã hoá AES-256-GCM/Argon2id +
   khôi phục controller một file có manifest checksum + kiểm chứng
   trước/sau + rollback khi lỗi + từ chối khôi phục khi tiến trình
   đang chạy (kể cả tiến trình bản cũ cùng sổ qua quét dòng lệnh),
   hồ sơ TLS trình duyệt cũ bắt tay fail-closed không hạ cấp, đo độc
   lập từ controller qua echo xác thực mTLS tách nhãn nguồn đo + đo
   đường dữ liệu lab data-plane-lab payload 152/1200 byte qua overlay
   WireGuard trong namespace cách ly, fuzz parser xác định theo hạt
   giống, rà advisory
   dependency bằng cargo audit (đã vá RUSTSEC-2026-0620, CI rà mỗi
   PR/push) + cross-build ARM64 trên CI, và overlay/QoS áp lên interface thật
   trong lab cách ly (network namespace: controller phát gói ký SITE,
   edge áp + sinh cấu hình, interface dựng từ chính cấu hình đó, NAT,
   DNS qua tunnel, đa WAN giả lập failover, QoS 3 lớp đo thật bằng chính
   script `sdwan-edge qos-script` + fwmark nft và health-check
   `sdwan-edge health` của sản phẩm — `scripts/lab-netns.sh`, lần chạy
   tích hợp trên máy vận hành PASS 38/38, số đo ở
   docs/LAB-MEASUREMENTS.md).
2. **Tiếp theo:** mỗi thay đổi qua cổng kiểm chứng 9 bước
   (`scripts/verify.sh`) + pentest lab + lab cách ly, chạy cả trên CI
   của repo; pilot thật vẫn chờ phê duyệt riêng ở mục 3.
3. **Pilot một chi nhánh thật:** chỉ khi được phê duyệt riêng, có kế
   hoạch rollback, áp overlay lên interface thật được chứng minh và
   kiểm thử bảo mật (pentest) theo Rules of Engagement đạt. Pilot hiện
   vẫn bị chặn (BLOCK) chờ các điều kiện đó.

Chi tiết kèm bằng chứng từng mục: [docs/ROADMAP.md](docs/ROADMAP.md).
Lịch sử phiên bản: [CHANGELOG.md](CHANGELOG.md).

## Cấu trúc mã nguồn

- `crates/core` — mô hình đường truyền, chấm điểm chất lượng, chọn đường
- `crates/edge` — agent tại chi nhánh: đo đường, đăng ký, áp gói ký và sinh cấu hình WireGuard site-to-site
- `crates/controller` — bộ điều phối trung tâm và console lab có đăng nhập
- `assets/` — logo và favicon tự vẽ
- `docs/` — kiến trúc, số đo lab, lộ trình, bảo mật
