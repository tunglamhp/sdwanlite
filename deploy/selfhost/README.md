# SDWANLITE tự host trong lab (systemd)

Gói cài controller + console + edge trên máy của người vận hành, không
dùng dịch vụ ngoài, không tải gì từ mạng lúc cài. Đây vẫn là bản xem
trước trong phòng lab (xem trạng thái thật ở README gốc): gói này chạy
tiến trình thật bằng systemd và edge tự áp gói cấu hình ký số theo chu
kỳ, nhưng việc dựng interface WireGuard thật trên thiết bị chi nhánh
chưa được chứng minh trên thiết bị chi nhánh thật — trong lab cách ly,
`apply-interface` đã dựng interface WireGuard thật từ `wg0.conf`
đã áp (netlink + `ip`, không shell) và đo được lưu lượng qua tunnel.

## Thành phần

| Unit | Vai trò | Mặc định |
|---|---|---|
| `sdwan-controller.service` | Kênh điều khiển mTLS cho edge | `127.0.0.1:51822` |
| `sdwan-console.service` | Console web TLS, đăng nhập/phân quyền | `127.0.0.1:51823` |
| `sdwan-edge-apply.service` + `.timer` | Edge kéo + áp gói ký số mỗi 5 phút | bật tay sau enroll |
| `sdwan-edge-interface.service` | Áp `wg0.conf` lên interface wg0 (chỉ CAP_NET_ADMIN) | tự chạy sau apply-config thành công |
| `sdwan-edge-echo.service` | Echo UDP để đo đường (tuỳ chọn) | `127.0.0.1:51821` |

Đường dẫn: binary `/opt/sdwanlite/bin/`, cấu hình `/etc/sdwanlite/*.env`
(0640, thuộc `root:sdwanlite`), state `/var/lib/sdwanlite/{controller,edge}`
(0700, hai user hệ thống tách biệt `sdwanlite-ctrl` (controller/console) và
`sdwanlite-edge` (edge), unit có hardening `ProtectSystem=strict`,
`NoNewPrivileges`, bỏ mọi capability (trừ unit interface root chỉ
CAP_NET_ADMIN, xác thực gói ký số trước khi áp)).

## Cài

```sh
cargo build --release --workspace
sudo bash deploy/selfhost/install.sh            # chỉ cài file, chưa bật gì
sudo systemctl enable --now sdwan-controller sdwan-console
journalctl -u sdwan-controller -u sdwan-console --no-pager | head -20
```

Journal in `cert-sha256` (vân tay ghim cho edge), `config-pubkey` (khoá
công khai ký cấu hình) và `console-cert-sha256` kèm mã thiết lập admin
một lần. Mở `https://127.0.0.1:51823/`, chỉ tiếp tục khi vân tay trình
duyệt khớp `console-cert-sha256`, nhập mã thiết lập để tạo admin đầu
tiên. Console mặc định chỉ nghe loopback — muốn xem từ máy khác thì
dùng đường hầm SSH tới loopback thay vì mở console ra mạng; chứng chỉ
tự ký không đồng nghĩa an toàn khi mở thẳng ra Internet.

Dàn thử không cần root, không chạm systemd: `bash deploy/selfhost/install.sh
--stage /tmp/sdwan-stage`. Kiểm gói: `bash scripts/selfhost-check.sh`.

## Đăng ký một edge (thủ công, một lần)

Trên máy controller, phát mã một lần (hết hạn 24 giờ, dùng đúng một lần):

```sh
sudo -u sdwanlite-ctrl /opt/sdwanlite/bin/sdwan-controller issue-code \
  /var/lib/sdwanlite/controller/registry.tsv branch-a edge-1
```

Trên máy edge, sau khi đã cài gói và sửa `/etc/sdwanlite/edge.env`
(`CONTROLLER`, `CERT_SHA256_PIN`, `CONFIG_PUBKEY` lấy từ journal ở
trên; địa chỉ `192.0.2.10` trong mẫu là địa chỉ tài liệu RFC 5737):

```sh
sudo install -d -o sdwanlite-edge -g sdwanlite-edge -m 0700 /var/lib/sdwanlite/edge/state
# Sinh khoá riêng WireGuard tại máy edge (0600, không ghi đè khoá đã có);
# lệnh in khoá công khai ở dòng đầu, khoá riêng không rời máy này:
PUB=$(sudo -u sdwanlite-edge /opt/sdwanlite/bin/sdwan-edge wg-keygen /var/lib/sdwanlite/edge/wg.key)
sudo -u sdwanlite-edge env SDWAN_ENROLL_CODE='<mã một lần>' /opt/sdwanlite/bin/sdwan-edge enroll \
  192.0.2.10:51822 '<cert-sha256>' branch-a edge-1 "$PUB" \
  /var/lib/sdwanlite/edge/identity.cert /var/lib/sdwanlite/edge/identity.key
sudo systemctl enable --now sdwan-edge-apply.timer sdwan-edge-interface.service
systemctl status sdwan-edge-apply.service   # sau nhịp đầu: OK applied version ...
# Kiểm tra cấu hình trước khi áp interface, rồi xem interface đã lên:
sudo -u sdwanlite-edge /opt/sdwanlite/bin/sdwan-edge apply-interface /var/lib/sdwanlite/edge/state wg0 --check
ip addr show dev wg0
```

Mã một lần chỉ truyền qua biến môi trường lúc enroll, không ghi vào
file env/unit. Chứng chỉ/danh tính edge do lệnh enroll tự sinh tại
đường dẫn đã cho. Muốn edge tới được controller qua mạng thật, người
vận hành tự mở đúng cổng controller cho nguồn edge của mình và tự đổi
`CONTROLLER_ADDR` khỏi loopback — gói này không tự sửa tường lửa và
không tuyên bố đã chạy pilot mạng thật.

## Vận hành

- **Nâng cấp:** build bản mới rồi chạy lại `install.sh` (env/state giữ
  nguyên), sau đó `sudo systemctl restart sdwan-controller sdwan-console`.
  Kiểm `bash scripts/verify.sh` trước khi đưa bản mới vào máy lab.
- **Sao lưu controller:** dừng console+controller, rồi dùng lệnh có sẵn
  `backup`/`verify-backup`/`restore` của `sdwan-controller` (mật khẩu
  qua biến môi trường/stdin, không qua dòng lệnh; chi tiết ở README
  gốc). Khôi phục khi tiến trình cùng sổ đang chạy bị từ chối
  fail-closed — dừng dịch vụ trước, khôi phục, rồi bật lại.
- **Gỡ:** `sudo bash deploy/selfhost/install.sh --uninstall` gỡ unit +
  binary, giữ nguyên state và env thật; xoá tay hai nơi đó chỉ khi chắc
  chắn không cần sổ/khoá nữa.
- **Nhật ký:** `journalctl -u sdwan-controller -u sdwan-console -u
  sdwan-edge-apply`. Không có mật khẩu mặc định; mất mật khẩu sao lưu
  là không khôi phục được gói sao lưu đó.

## Chưa chứng minh

Chưa chạy gói này trên máy chi nhánh thật, chưa đo WAN thật, chưa kiểm
thử bảo mật độc lập cho cách đóng gói này. Dựng interface WireGuard
thật từ `wg0.conf` đã áp mới chứng minh trong lab cách ly (network
namespace), chưa phải thiết bị/mạng thật. DNS trong cấu hình không tự
áp vào hệ thống. Pilot mạng thật vẫn chờ phê duyệt riêng cùng các
điều kiện ở README gốc. Hướng dẫn đầy đủ: `sdwan-edge --help`,
`sdwan-controller --help`.
