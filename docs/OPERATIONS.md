# Vận hành và rollback (lab)

Tài liệu này là quy trình tay cho vận hành viên SDWANLITE trong lab:
sao lưu trước thay đổi, khôi phục khi hỏng, rollback khoá ký và cấu
hình edge, và cách đọc các từ chối fail-closed thường gặp. Mọi lệnh
dưới đây chạy qua truy cập file máy chủ; secret không bao giờ đi qua
dòng lệnh (argv), log hay audit. Pilot mạng thật vẫn BLOCK như ghi ở
docs/ROADMAP.md — quy trình này không thay phê duyệt pilot.

## Nguyên tắc chung

- Sao lưu trước mọi thay đổi trạng thái, kiểm chứng gói ngay sau khi
  tạo, và giữ gói ở nơi khác máy đang chạy controller. Gói chứa khoá
  riêng và băm mật khẩu: bảo vệ như khoá, quyền 0600.
- Không sửa tay các file trạng thái của store (sổ đăng ký, tài khoản,
  audit, khoá ký, chứng chỉ). File hỏng bị nạp fail-closed; sửa tay
  làm mất khả năng phân biệt hỏng thật với bị sửa.
- Mọi thao tác nhạy cảm ghi audit `<store>.audit.log` (0600). Audit
  chạm trần 4 MiB thì xoay sang `<store>.audit.log.1` trước khi ghi
  tiếp; chỉ giữ một thế hệ xoay, tổng audit trên đĩa khoảng 8 MiB.
  Cần giữ audit lâu hơn trần này thì sao lưu gói định kỳ và lưu trữ
  gói ngoài máy — thế hệ cũ hơn `.1` không còn trên đĩa.
- Thao tác bị từ chối fail-closed là hệ thống đang bảo vệ trạng thái,
  không phải lỗi cần vượt qua bằng cách xoá file khoá hay nới quyền.

## Sao lưu và kiểm chứng

```sh
# Mật khẩu qua biến môi trường hoặc stdin, không qua argv.
SDWAN_BACKUP_PASSWORD='<mật khẩu sao lưu>' \
  sdwan-controller backup <store> <file-gói>
# hoặc: SDWAN_BACKUP_PASSWORD_STDIN=1 và nhập mật khẩu qua stdin.

SDWAN_BACKUP_PASSWORD='<mật khẩu sao lưu>' \
  sdwan-controller verify-backup <file-gói>
```

- `backup` không ghi đè file gói đã có; chọn tên mới cho mỗi lần sao
  lưu và ghi lại thời điểm cùng phiên bản trong nhật ký vận hành của
  riêng bạn (không ghi mật khẩu).
- Gói gồm sổ đăng ký, tài khoản, audit hiện tại và thế hệ audit đã
  xoay (`audit-prev`), seen, lịch sử đo, khoá ký và chứng chỉ. Gói do
  bản cũ tạo không có `audit-prev` vẫn khôi phục được; khi khôi phục
  gói cũ, thế hệ `.1` đang có trên đĩa bị xoá để trạng thái về đúng
  lúc sao lưu. Ngược lại, gói có `audit-prev` chỉ khôi phục bằng bản
  có hỗ trợ thành phần này — bản cũ từ chối gói fail-closed.
- `verify-backup` phải chạy và đạt trước khi coi gói là bản dự phòng
  dùng được. Mất mật khẩu là không khôi phục được gói; không có đường
  vòng.

## Khôi phục controller (rollback toàn bộ trạng thái)

1. Dừng controller và console cùng store, xác nhận cả hai tiến trình
   đã thoát hẳn. Khôi phục khi còn tiến trình cùng store đang chạy
   bị từ chối fail-closed (kể cả tiến trình bản cũ nhận diện qua dòng
   lệnh), audit ghi `controller_restore_blocked`, chưa thành phần nào
   bị chạm. Đừng cố vượt qua: dừng đúng tiến trình được nêu trong
   thông điệp lỗi rồi chạy lại.
2. Kiểm chứng gói một lần nữa ngay trước khi khôi phục:

   ```sh
   SDWAN_BACKUP_PASSWORD='<mật khẩu sao lưu>' \
     sdwan-controller verify-backup <file-gói>
   ```

3. Khôi phục:

   ```sh
   SDWAN_BACKUP_PASSWORD='<mật khẩu sao lưu>' \
     sdwan-controller restore <store> <file-gói>
   ```

   Khôi phục kiểm ngữ nghĩa toàn gói trước khi chạm đĩa, ghi nguyên
   tử từng thành phần, kiểm chứng lại sau ghi; bất kỳ lỗi nào cũng tự
   quay về ảnh chụp trạng thái trước khôi phục. Nếu thông điệp nói cả
   rollback cũng lỗi, dừng mọi thao tác khác, giữ nguyên hiện trạng
   và kiểm tra thủ công ngay — không chạy lại restore chồng lên.
4. Khởi động lại controller, đối chiếu dòng `cert-sha256` in ra với
   vân tay đã ghim ở edge; lệch vân tay nghĩa là gói khôi phục không
   phải trạng thái mong đợi, dừng và kiểm tra gói đã dùng.
5. Khởi động console, đăng nhập bằng tài khoản tại thời điểm sao lưu
   (mật khẩu đổi sau thời điểm sao lưu không còn hiệu lực), kiểm tra
   mục trạng thái chi nhánh và audit có dòng `controller_restore`.
6. Kiểm tra một edge thật trong lab: enroll/report hoặc measure còn
   chạy trước khi tuyên bố khôi phục xong.

Lưu ý: khôi phục đưa mọi thành phần về thời điểm sao lưu, gồm mã
đăng ký chờ, phiên bản cấu hình và khoá ký. Edge đã nhận cấu hình
phiên bản cao hơn mốc trong gói sẽ từ chối gói cấu hình cũ phát lại
(chống hạ cấp không hạ mốc), nên sau khôi phục controller cần phát
cấu hình phiên bản mới hơn mốc edge đã áp.

## Rollback khoá ký cấu hình

- Xoay khoá thường: `sdwan-controller rotate-signing-key <store>`,
  rồi khởi động lại controller để dùng khoá mới. Khoá cũ được giữ dự
  phòng `.prev` (0600) và tuyên bố xoay do khoá cũ ký được phát cho
  edge qua `sdwan-edge trust-rotate <state_dir> <file-tuyên-bố>`.
- Quay lại khoá trước khi xoay (chỉ khi chưa thu hồi):
  `sdwan-controller rollback-signing-key <store>`, khởi động lại
  controller, kiểm tra `config-pubkey` in ra khớp khoá mong đợi và
  audit có dòng `signing_key_rollback`.
- Khi mọi edge đã nhận khoá mới và không còn nhu cầu quay lại:
  `sdwan-controller purge-previous-signing-key <store>` xoá dự phòng.
  Sau purge không rollback khoá được nữa.
- Nghi khoá bị lộ: `sdwan-controller revoke-signing-key <store>` —
  không giữ dự phòng, purge luôn `.prev` còn sót, và
  `rollback-signing-key` sau đó bị từ chối. Đây là đường một chiều có
  chủ đích: khoá đã thu hồi không hồi sinh được. Edge thu hồi cục bộ
  bằng `sdwan-edge trust-revoke <state_dir> <config_pubkey_hex>`;
  không thu hồi được khoá active cuối cùng.
- Mọi lệnh khoá ký đều audit fail-closed: audit không ghi/xoay được
  thì lệnh bị từ chối trước khi đổi khoá. Xử lý nguyên nhân audit
  (quyền file, đĩa đầy, `.1` không phải file thường) rồi chạy lại,
  không xoá audit để qua mặt.

## Rollback cấu hình ở edge

- Áp gói cấu hình mới thất bại health-check: edge tự giữ nguyên bản
  đang chạy và `wg0.conf`, không cần thao tác tay.
- Quay tay về bản trước:
  `sdwan-edge rollback <state_dir> <site> <edge> <config_pubkey_hex> <wg_private_key_file>`
  — bản trước vẫn phải qua kiểm chữ ký và health-check mới được áp;
  mốc chống hạ cấp không hạ, nên gói cũ hơn mốc đã áp vẫn bị từ chối
  phát lại sau rollback.
- Sau rollback, kiểm tra bằng `sdwan-edge health <age_s|none> <rx_delta> <tx_delta>`
  với số handshake/counter thật của interface và report về controller
  trước khi coi chi nhánh đã ổn định.

## Mất admin duy nhất

```sh
SDWAN_RECOVERY_PASSWORD='<mật khẩu mới>' \
  sdwan-controller recover-admin <store> <username>
```

Lệnh này chỉ qua truy cập file máy chủ, ghi audit `admin_recovery`,
và phải khởi động lại console để huỷ mọi phiên cũ. Đăng nhập lại bằng
mật khẩu mới và kiểm tra audit ngay sau đó.

## Từ chối thường gặp và cách xử lý

| Hiện tượng | Ý nghĩa | Việc cần làm |
|---|---|---|
| Restore bị chặn, nêu vai/pid đang chạy | Controller/console cùng store còn sống | Dừng đúng tiến trình đó, xác nhận đã thoát, chạy lại restore |
| Đăng nhập trả 429 `busy` | Đủ trần việc kiểm mật khẩu đồng thời ở console | Chờ một lúc rồi thử lại; lũ đăng nhập kéo dài là dấu hiệu dò mật khẩu, kiểm tra audit `login_fail`/`login_locked` |
| Đăng nhập trả 429 `locked` | Khoá tạm chống dò mật khẩu theo tài khoản + nguồn | Chờ hết hạn khoá; không khởi động lại console để né khoá |
| Lệnh nhạy cảm bị từ chối vì audit | Audit không ghi/xoay được, thao tác chưa áp | Kiểm tra quyền 0600, đĩa, và `<store>.audit.log.1` có phải file thường không; sửa nguyên nhân rồi chạy lại |
| Gói sao lưu bị từ chối quyền rộng hơn 0600 | Gói chứa khoá riêng, quyền file quá rộng | Siết quyền gói về 0600 trên máy tin cậy rồi thử lại; nếu gói từng nằm ở nơi không tin cậy, coi khoá trong gói là đã lộ và xoay khoá sau khôi phục |
| Sai mật khẩu gói / gói bị sửa | Cùng một lỗi chung, không lộ điểm hỏng | Dùng đúng mật khẩu và bản gói nguyên vẹn; không có cách khôi phục khi mất mật khẩu |
| Trình duyệt không bắt tay được với console | Hồ sơ TLS thiếu khả năng bắt buộc (TLS 1.3, X25519, AES-128-GCM, ECDSA P-256) | Dùng trình duyệt hiện đại; không hạ cấp TLS |

## Kiểm chứng sau mọi rollback

- Audit có dòng sự kiện tương ứng (`controller_restore`,
  `signing_key_rollback`, `admin_recovery`) và không có dòng lạ.
- Controller in đúng `cert-sha256` và `config-pubkey` mong đợi.
- Console đăng nhập được, trạng thái chi nhánh khớp thực tế lab.
- Ít nhất một edge report/measure thành công sau thay đổi.
- Gói sao lưu mới được tạo và `verify-backup` đạt sau khi trạng thái
  đã ổn định, để điểm rollback kế tiếp là trạng thái hiện tại chứ
  không phải gói cũ vừa dùng.
