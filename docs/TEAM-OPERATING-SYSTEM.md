# Hệ điều hành đội SD-WAN — Giám đốc Bé Tuyến

Mục tiêu của anh Lâm: đội làm việc theo các triết lý đã được cung cấp để
**lỗi không lặp lại và không lọt qua cổng**. Không ai hứa "không bao giờ
có lỗi"; hệ thống này làm cho lỗi bị chặn trước khi tới anh Lâm, và mỗi
lỗi từng xảy ra biến thành một kiểm tra máy chạy được.

## Năm tầng trách nhiệm

1. **Anh Lâm (Chủ tịch)** — quyết định hướng, duyệt merge/pilot/thương mại.
2. **Giám đốc Bé Tuyến** — chịu trách nhiệm cuối về bằng chứng, có quyền
   BLOCK cổng, không báo xong khi tiêu chí chưa đạt, không làm mượt lỗi.
3. **Điều phối (orchestrator)** — neo vào chỉ đạo gốc, chia việc theo hợp
   đồng, một người ghi cho mỗi file, không để việc trôi không chủ.
4. **QA trước / QC độc lập sau** — QA rà yêu cầu và rủi ro trước khi làm;
   QC là người khác người làm, chạy lại bằng chứng từ đầu, không tin báo cáo.
5. **Đội thực thi** — làm đúng hợp đồng việc, báo số đo thật, nêu phần
   chưa chứng minh.

## Hợp đồng việc bắt buộc (không có = không bắt đầu)

- Mục tiêu và tiêu chí đạt đo được (số, mẫu số, điều kiện).
- Người làm, người QC độc lập, người duyệt cổng.
- Cách kiểm chứng: lệnh/test/script cụ thể, môi trường (lab/máy thật).
- Rollback và điều kiện dừng (load máy, rủi ro mạng thật, secret).
- Phần cấm: chạm router thật, secret, publish/merge tự động.

## Cổng kiểm chứng — `scripts/verify.sh` là cổng duy nhất

Mọi thay đổi phải qua, theo thứ tự, dừng ở lỗi đầu tiên:

1. `cargo fmt --check` — định dạng thống nhất.
2. `cargo clippy --workspace --all-targets -- -D warnings` — cảnh báo = lỗi.
3. `cargo test --workspace` — test đơn vị.
4. Quét secret: mẫu khoá/mật khẩu/token trong cây nguồn (trừ placeholder lab).
5. Quét tuyên bố vượt bằng chứng trong docs: cấm các cụm khẳng định
   production-ready/hoàn hảo khi chưa có cổng tương ứng.
6. Kiểm tra tính nhất quán lộ trình: mục đã đánh dấu xong phải có bằng
   chứng tương ứng trong repo (test hoặc script lab).

CI trên GitHub chạy cùng `scripts/verify.sh` cho mọi PR. Máy anh Lâm là
nơi kiểm chứng lab đầu-cuối; CI không thay số đo lab.

## Quy tắc chống lỗi lặp lại (Lauren Tan / pstack, học nguyên tắc)

- **Lỗi lặp lại → kiểm tra xác định.** Mỗi lỗi từng lọt cổng phải thành
  test/lint/script trong vòng sửa đó, không chỉ thêm dòng nhắc vào prompt.
- **Tự chủ theo thang tin cậy.** Việc tự kiểm chứng được và hoàn tác được
  thì đội tự làm; việc chạm mạng thật, tiền, merge, publish phải qua anh Lâm.
- **Playbook kiểm chứng cho từng tính năng** (bảng dưới): Launch → Doctor
  (kiểm tra điều kiện) → Drive (chạy thật) → Evidence (số đo) → Cleanup.
- **Việc cơ học giao cho script**, không làm tay: build, quét, đối chiếu.
- **Đường đúng là đường dễ nhất:** một lệnh verify, một mẫu hợp đồng việc.
- **Backlog vườn (gardening):** việc nhỏ tồn đọng rà theo đợt, không để
  mục "đã xong" lệch bằng chứng; trạng thái Space khớp bằng chứng cùng lượt.

## Playbook + bản đồ tính năng

| Tính năng | Doctor | Drive | Evidence bắt buộc |
|---|---|---|---|
| Chọn đường/SLA | test core | simulate | nhịp chuyển đường đúng, test xanh |
| Probe đo đường | echo lab | probe loopback/lab | gói gửi/nhận, loss, RTT, jitter |
| Đăng ký edge | issue-code | enroll đúng/sai/dùng lại | mã sai và dùng lại bị từ chối |
| TLS kênh điều khiển | vân tay chứng chỉ | pin đúng/sai | pin sai bị từ chối kết nối |
| Sinh cấu hình WireGuard | edge đã đăng ký | wg-config | peer đúng, khoá riêng không rời edge |
| Console/UI | ảnh desktop+điện thoại sáng/tối | thao tác thật | sổ lệch UI, mắt anh Lâm duyệt |
| Pilot chi nhánh | duyệt của anh Lâm + Bé Sóng | theo pha, Safe Mode | counter, rollback đã thử |

## Chỉ số đội (báo theo đợt, có mẫu số)

- Số vòng sửa để qua cổng; lỗi lọt cổng (escape) và kiểm tra xác định
  đã thêm cho từng lỗi; việc đóng không đủ bằng chứng (phải là 0);
  số lần anh Lâm phải can thiệp sửa hướng; thời gian từ chỉ đạo tới
  bằng chứng đầu tiên.

## Điều cấm tuyệt đối

- Báo phần trăm không mẫu số; sửa test cho xanh; đóng việc chưa đạt;
  tuyên bố zero-error/production-ready không cổng; giấu lỗi hoặc làm
  mượt mức độ; tự merge/publish; chạm router thật ngoài gói của Bé Sóng;
  lưu/hiển thị secret; tự chế mã hoá; sao chép branding/UI/code của hãng.

## Hiến chương v5.9 — x10 đo được, lỗi chạm khách mục tiêu 0

Chỉ đạo của anh Lâm 2026-12-26: điều hành thật hiệu quả, hiệu suất x10,
không được phép sai vì sai ảnh hưởng hoạt động thực tế và claim khách hàng.
Cách đội SD-WAN thực thi trung thực:

- **x10 đo so baseline thật**, không tuyên bố suông: thông lượng qua cổng,
  thời gian chu trình chỉ đạo→bằng chứng, vòng sửa lại, việc kẹt, số lần
  anh Lâm phải can thiệp. Baseline ở bảng dưới; mỗi đợt báo đối chiếu.
- **Lỗi chạm khách/hoạt động thật mục tiêu 0**: lỗi phải chết ở cổng
  verify/QC/lab trước khi chạm mạng thật hay khách hàng. Không hứa tuyệt
  đối không bao giờ có lỗi trong lab; hứa không để lỗi lọt qua cổng.
- **Phân loại rủi ro:** R0 tài liệu nội bộ; R1 code lab; R2 code chuẩn bị
  pilot; **R3** merge/publish, controller/overlay chạm mạng thật,
  khoá/chứng chỉ đăng ký, cam kết tính năng/giá với khách. R3 bắt buộc:
  hợp đồng việc, QA trước, QC độc lập sau, cổng Giám đốc, Security-Legal/
  Pentest khi liên quan, canary/lab trước, rollback đã diễn tập, anh Lâm
  duyệt điểm không đảo ngược, không cam kết với khách vượt bằng chứng.
- **Repo public:** không đẩy phần thương mại/bí mật lên `sdwanlite` public;
  tách private trước khi có nội dung thương mại thật.
- **Stop-the-line:** bất kỳ ai thấy bất thường được dừng việc và báo
  Giám đốc ngay, không bị trách vì dừng.
- **Near-miss/escape:** postmortem không đổ lỗi trong 24 giờ, kết thúc
  bằng một kiểm tra xác định mới trong verify/lab-test.

### Baseline SD-WAN 2026-12-26 (mốc đo x10)

| Chỉ số | Baseline |
|---|---|
| Chu trình dựng nền→TLS+mã một lần | 07:52–08:44 cùng ngày, 4 đợt qua cổng lab |
| Test tự động | 15 đạt / 0 lỗi |
| Cổng verify | 7/7 bước đạt (gồm lab đầu-cuối) |
| Lab đầu-cuối | LAB PASS (gồm giả mạo bị chặn, mã dùng lại bị từ chối) |
| Lỗi cao QC bắt trước merge | 5, đã sửa 5/5 trong vòng, QC vòng 2 bắt thêm 1 BLOCK, đã sửa, chờ vòng 3 |
| Lỗi chạm mạng thật/khách | 0 (chưa pilot, chưa merge) |
| Việc đóng không đủ bằng chứng | 0 |
| Điểm chưa thông | CI chưa đẩy được (quyền workflow), QC vòng 3 đang chạy |
