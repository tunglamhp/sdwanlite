# Agent rules — SD-WAN product

- Không đọc/hiển thị/gửi secret, mật khẩu, khoá, token, `.env`, export gốc,
  whitelist IP của mạng thật. Ví dụ cấu hình chỉ dùng địa chỉ tài liệu
  RFC 5737/3849.
- Không tự chế mã hoá; overlay dùng WireGuard (hoặc thư viện chuẩn đã kiểm chứng).
- Không chạm router/máy thật ngoài phạm vi anh Lâm duyệt; cấu hình MikroTik
  thật đi qua Bé Sóng theo pha, backup/Safe Mode/counter/rollback.
- Kỷ luật tải máy lamqt-ev: kiểm tra load trước việc nặng, một việc nặng
  tại một thời điểm, `nice -n 10`, `CARGO_BUILD_JOBS=2`, không grep đệ quy
  toàn cây VeraCrypt.
- Mọi tuyên bố xong/đạt kèm bằng chứng: số test, kích thước + sha256,
  phần chưa chứng minh nói thẳng. Không phần trăm không mẫu số.
- Học nguyên tắc từ hãng lớn, ghi nguồn; không sao chép branding/UI/code.
- Cổng đội: mọi thay đổi qua `bash scripts/verify.sh` (fmt, clippy -D
  warnings, test, quét secret, quét tuyên bố vượt bằng chứng, nhất quán
  lộ trình) và QC độc lập chạy lại bằng chứng; xem
  `docs/TEAM-OPERATING-SYSTEM.md`. Lỗi lặp lại phải thành kiểm tra xác
  định trong cùng vòng sửa. Không tự merge/publish.
