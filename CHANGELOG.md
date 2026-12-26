# SDWANLITE — Lịch sử phiên bản

Mọi tuyên bố "đã có" dưới đây chỉ đúng trong phạm vi bằng chứng ghi kèm.
Số đo là số đo lab, không phải cam kết trên mạng thật.

## [0.2.0] — lab preview (2026-12-26)

Thêm đăng nhập/phân quyền cho console, vẫn là bản lab, chưa pilot mạng thật.

Đã có, kèm bằng chứng:

- Tài khoản admin/chỉ xem: admin đầu tiên tạo bằng mã thiết lập một lần in
  ở console máy chủ (hết hạn 60 phút, không mật khẩu mặc định), mật khẩu băm
  Argon2id bằng thư viện chuẩn, file tài khoản quyền 0600 ghi nguyên tử.
  Bằng chứng: test trong `crates/controller`, `scripts/lab-test.sh`.
- Phiên đăng nhập cookie HttpOnly + SameSite=Strict (thêm Secure khi chạy
  sau TLS), token phiên ngẫu nhiên chỉ lưu dạng băm phía máy chủ, hết hạn,
  đăng xuất huỷ phiên, đổi mật khẩu huỷ mọi phiên của tài khoản. Thao tác
  ghi yêu cầu CSRF token; tài khoản chỉ xem bị chặn ghi ở phía máy chủ.
  Bằng chứng: `scripts/lab-test.sh`.
- Chống dò mật khẩu: khoá tạm sau 5 lần sai, lỗi đăng nhập không lộ tài
  khoản có tồn tại hay không. Audit log đăng nhập thành/bại, tạo tài
  khoản, đổi quyền/mật khẩu, xoá tài khoản — không mật khẩu/token. Bằng
  chứng: `scripts/lab-test.sh`.
- Giao diện đăng nhập/thiết lập đầu tiên, trạng thái người dùng/đăng xuất,
  quản trị tài khoản tối thiểu cho admin, tiếng đời thường, desktop/điện
  thoại sáng/tối, DEMO tách rõ. Bằng chứng: ảnh chụp Chromium headless lưu
  kèm hồ sơ lab tại `docs/screenshots/`, sổ lệch `docs/UI-LEDGER.md`.
- Kiểm chứng lab dùng cổng động và tự dọn tiến trình/cổng, tránh flake cổng
  cố định. Bằng chứng: `scripts/verify.sh` (9 bước).
- Thu nhỏ binary Phase 1: release profile tối ưu kích thước + LTO + strip,
  cắt feature dependency thừa; release+strip edge 1.458.528 B, controller
  1.553.768 B, ngân sách siết còn 1.560.000/1.665.000 B, vượt là FAIL.
  Không đổi tính năng hay hành vi bảo mật. Bằng chứng:
  `docs/LAB-MEASUREMENTS.md`, `scripts/verify.sh`.

Chưa có / chưa chứng minh: TLS tích hợp cho console (hiện HTTP localhost
lab, phơi mạng cần reverse proxy TLS), pilot mạng thật, áp overlay và QoS
lên interface thật của thiết bị, kiểm thử bảo mật (pentest) độc lập. Pilot
vẫn BLOCK chờ interface thật, pentest theo Rules of Engagement và phê duyệt
riêng.

## [0.1.0] — lab preview (2026-12-26)

Bản xem trước đầu tiên, chạy trong lab, chưa pilot mạng chi nhánh thật.

Đã có, kèm bằng chứng:

- Đo và chọn đường theo ngưỡng chất lượng, chống dao động: chuyển đường
  trung vị 314 ms khi một đường chết hẳn, 540 ms khi suy thoái (5 lần mỗi
  trường hợp, lab hai đường suy hao kiểm soát); 0 lần nhảy đường khi chất
  lượng dao động quanh ngưỡng. Bằng chứng: `docs/LAB-MEASUREMENTS.md`,
  test trong `crates/core`.
- Ưu tiên thoại trong mô hình lab: điểm chất lượng thoại ước lượng (MOS)
  4,38 có ưu tiên so với 1,00 không ưu tiên dưới tải nặng (3 lần mỗi trường
  hợp). Bằng chứng: `docs/LAB-MEASUREMENTS.md`.
- Controller: đăng ký thiết bị chi nhánh bằng mã một lần (hết hạn 24 giờ,
  lưu dạng băm), cấp địa chỉ mạng riêng, sổ đăng ký bền qua khởi động lại,
  chính sách ba lớp lưu lượng. Bằng chứng: `scripts/lab-test.sh`.
- Kênh điều khiển TLS xác thực hai chiều bằng vân tay chứng chỉ; giả mạo
  danh tính bị chặn. Bằng chứng: `scripts/lab-test.sh`.
- Cấu hình ký số Ed25519 + tự rollback khi kiểm tra sức khoẻ thất bại,
  chống hạ cấp/phát lại phiên bản cũ. Bằng chứng: `scripts/lab-test.sh`.
- Console web lab chỉ đọc: trạng thái chi nhánh/thiết bị thật; đường/ứng
  dụng là DEMO xem trước (dữ liệu mẫu tĩnh gắn nhãn DEMO), chưa có site thật
  ghi rõ, chưa đăng nhập/phân quyền nên chỉ
  dùng lab/localhost. Bằng chứng: test trong `crates/controller`,
  `scripts/lab-test.sh`, ảnh chụp console lưu kèm hồ sơ lab tại
  `docs/screenshots/` trong cây làm việc.
- Logo gốc tự vẽ (`assets/`), README giới thiệu, phiên bản semver nhất quán
  được kiểm tra tự động trong `scripts/verify.sh` (9 bước).

Chưa có / chưa chứng minh: pilot mạng thật, áp overlay và QoS lên interface
thật của thiết bị, đăng nhập/phân quyền cho console, kiểm thử bảo mật
(pentest) độc lập.

## Quy tắc tăng số phiên bản (semver)

- **Patch** (0.1.1): sửa lỗi, không thêm tính năng, không đổi hành vi đã
  công bố.
- **Minor** (0.2.0): thêm tính năng tương thích ngược; trong giai đoạn 0.x,
  thay đổi phá vỡ tương thích cũng tăng minor và ghi rõ trong mục này.
- **Major** (1.0.0): chỉ khi đồng thời đạt cả hai điều kiện — pilot trên
  mạng chi nhánh thật thành công theo tiêu chí đo được, và kiểm thử bảo mật
  (pentest) độc lập đạt, không còn lỗi Critical/High chưa vá. Trước đó mọi
  bản phát hành đều ghi rõ trạng thái lab/preview tương ứng.
