# Sổ lệch UI — console lab

Ảnh chụp lại ngày 2026-12-26 (Phase 3 dễ dùng) bằng Chromium headless
(Chrome for Testing, qua puppeteer-core) từ console thật của controller
bản release: dựng lab hai site (hub, branch-a) bằng enroll thật, tạo
admin bằng mã thiết lập một lần qua chính form giao diện, tạo thêm tài
khoản chỉ xem, chụp bảng điều khiển rồi đăng xuất chụp màn đăng nhập.
Ảnh lưu tại `docs/screenshots/` (8 ảnh, tổng 583588 byte sau khi nén
bảng màu, đã vào repo): màn đăng nhập + bảng điều khiển sau đăng nhập,
desktop 1280px + điện thoại 390px, sáng + tối. Endpoint và phân quyền
được kiểm riêng trong `scripts/lab-test.sh`.

| # | Điểm kiểm | Kết quả | Đã sửa |
|---|---|---|---|
| 1 | Lưới thẳng hàng desktop 1280px: header, cảnh báo, thẻ DEMO, bảng cùng mép trái/phải | Đạt, 3 thẻ DEMO bằng chiều cao, mép thẳng | — |
| 2 | Điện thoại 390px: không tràn ngang, thẻ xếp một cột, nút bấm chia đều | Đạt sau sửa (mục 11) | Xem mục 11 |
| 3 | Bảng ứng dụng trên điện thoại: cột số chật, tiêu đề cột xuống dòng | Chấp nhận được sau sửa | Giảm padding ô 12px → 8px, chữ bảng 15px ở màn nhỏ |
| 4 | Mục tiêu chạm ≥ 44px | Nút "Sáng / Tối" và "Tải lại trạng thái" cao tối thiểu 44px | — |
| 5 | Tương phản WCAG AA (tính từ mã màu) | Sáng: chữ chính 16,46; chữ phụ 7,37; nút chính 6,67; nhãn tốt 5,68; cảnh báo 8,74; DEMO 8,58. Tối: chữ chính 14,85; chữ phụ 9,71; nhãn tốt 7,34; cảnh báo 10,07; DEMO 9,20 | Nút chính chế độ tối ban đầu 4,24 (dưới AA 4,5) → đậm màu nền, đạt 4,68 |
| 6 | Một hành động chính mỗi màn | Chỉ một nút chính "Tải lại trạng thái"; nút sáng/tối là phụ | — |
| 7 | Số đo dùng chữ tabular | Cột độ trễ/mất gói căn phải, `tabular-nums` | — |
| 8 | Sáng/tối theo hệ thống + nút chuyển | `prefers-color-scheme` mặc định, nút chuyển ghi đè, logo đổi bản sáng/tối | — |
| 9 | DEMO tách rõ, dữ liệu thật trống ghi rõ | Nhãn DEMO ở tiêu đề mục, từng thẻ và bảng; mục thật ghi "Chưa có site thật nào", không giả lập trực tiếp | — |
| 10 | Logo ở 16/32/128px | Favicon rõ ở 16px nhờ nền đậm; logo rõ ở 32/128px cả sáng/tối | Đường dự phòng chấm thưa trông rời nút đích → đổi nét đứt rõ hơn |
| 11 | Logo điện thoại 390px rơi một mình một hàng trên tiêu đề (QC độc lập phát hiện) | Đã sửa, chụp lại kiểm chứng: logo cùng hàng tiêu đề | Gom logo + tiêu đề vào khối `.brand` flex, điện thoại logo 40px |
| 12 | Caption bảng lệch mép so với tiêu đề mục (thụt 16px, QC độc lập phát hiện) | Đã sửa, chụp lại kiểm chứng: caption thẳng mép trái tiêu đề mục | `caption` padding trái 16px → 0 |
| 13 | Màn đăng nhập desktop/điện thoại sáng/tối (0.2.0) | Thẻ đăng nhập căn giữa desktop, tràn đủ chiều ngang điện thoại, một nút chính, nhãn trường rõ | — |
| 14 | Badge phiên bản ở màn đăng nhập thiếu số (0.2.0, tự phát hiện khi xem ảnh) | Đã sửa, chụp lại: badge hiện đúng số phiên bản trước khi đăng nhập | `/api/me` trả kèm `version` cả khi 401, giao diện đọc số từ đó |
| 15 | Caption "Tài khoản hiện có" bị cắt nét chữ đầu (0.2.0) | Đã sửa, chụp lại kiểm chứng | `caption` thêm padding trái 2px |
| 16 | Cột quyền bảng tài khoản quá rộng, badge trôi giữa cột (0.2.0) | Đã sửa, chụp lại: cột tên 55%, cột quyền cân đối | `table.users th:first-child{width:55%}` |
| 17 | Header sau đăng nhập: tên người dùng + nhãn quyền + 3 nút | Desktop xếp hàng thứ hai căn phải, thẳng mép; điện thoại nút chia đều, "Tải lại trạng thái" xuống hai dòng nhưng cao bằng nhau | Chấp nhận: giữ nhãn rõ nghĩa thay vì rút ngắn |
| 18 | Chữ kỹ thuật đứng trước (Phase 3) | Đã sửa: nhãn DEMO → DỮ LIỆU MẪU/MẪU, "chưa có site thật" → "chưa có chi nhánh thật", cảnh báo localhost/TLS/BLOCK viết lại tiếng đời thường (kỹ thuật trong ngoặc sau), footer ms/MOS → mili-giây/điểm thoại trên 5, "Tải lại" → "Cập nhật trạng thái", badge "lab preview" → "bản lab dùng thử" | console.html; test/lab-test cập nhật assertion theo chữ mới |
| 19 | Focus rơi về BODY khi mở trang/sau đăng nhập (đo bằng Chromium) | Đã sửa, đo lại: focus tiêu đề màn (Đăng nhập / Chi nhánh của bạn); Tab tới ô đầu đăng nhập 2→1 | h2 tabindex=-1 + focus khi đổi màn |
| 20 | Không mốc main, không liên kết bỏ qua, 0 vùng aria-live, nút sáng/tối thiếu aria-pressed, gợi ý trường chưa gắn aria-describedby | Đã sửa, đo lại: main + skip link + 1 vùng aria-live polite (đọc tóm tắt trạng thái), aria-pressed đồng bộ, 5 aria-describedby; thông báo thành công role=status thay role=alert | Kiểm xác định trong test controller |
| 21 | Nút cập nhật trạng thái ở header, xa bàn phím sau khi focus tiêu đề | Đã sửa: nút vào mục Chi nhánh ngay dưới phần giới thiệu; Tab sau đăng nhập tới nút 2→1, tới ô tạo tài khoản 4→2 | Di chuyển nút, một hành động chính mỗi mục giữ nguyên |
| 22 | Viền ô nhập/nút phụ tương phản thấp (sáng 1,50; tối 1,86 — dưới 3:1 cho thành phần giao diện) | Đã sửa: viền mạnh riêng cho ô nhập/nút phụ, sáng #6e869c đạt 3,78 trên nền trắng, tối #6b8299 đạt 4,14 trên nền thẻ; chữ vẫn AA như mục 5 | --border-strong |
| 23 | Tiêu đề cột "Địa chỉ trong mạng riêng" lệch trái so với giá trị căn phải (xem ảnh desktop) | Đã sửa, chụp lại: tiêu đề cột căn phải cùng giá trị, số tabular | th.num cho cột địa chỉ |
| 24 | Đo tác vụ chính trước/sau (Chromium + máy chủ giả lập API, trung vị 3 lần) | Bước Tab giảm như mục 19/21; thời gian tự động hoá không đổi đáng kể: đăng nhập gửi→trạng thái 370→417 ms, cập nhật 66→74 ms, tạo tài khoản 194→210 ms (nhiễu đo, không tuyên bố nhanh hơn); mục tiêu chạm <44px: 0 cả trước/sau; tràn ngang 390px: không | Không sửa luồng để ép số đẹp |

Chưa kiểm: trình duyệt trên điện thoại thật, trình đọc màn hình thật, máy
người dùng cuối, người dùng thật thao tác. Ảnh Chromium headless và đo
tự động hoá không thay các kiểm tra đó; mắt người dùng cuối vẫn là cổng
cuối cho hài hoà giao diện.

## Đợt cảnh báo chủ động (0.6.0, 2026-12-26)

Ảnh chụp lại bằng Chrome headless trên máy vận hành từ console release
thật: lab 3 chi nhánh (hub thông suốt, branch-a báo trễ 220 mili-giây/
mất gói 2,5% nên "Đường đang chậm", branch-b lùi liên lạc 12 phút nên
"Mất kết nối"), tạo admin qua form thật, chụp dashboard rồi đăng xuất
chụp đăng nhập; desktop 1280px + điện thoại 390px, sáng + tối, 8 ảnh
tổng 391673 byte sau nén bảng màu.

| # | Điểm kiểm | Kết quả | Đã sửa |
|---|---|---|---|
| 25 | Mục "Cần chú ý" đầu dashboard: cảnh báo thật tách khỏi dữ liệu mẫu, tiếng đời thường, mép thẳng hàng desktop/điện thoại sáng/tối | Đạt, xem ảnh; cảnh báo thấy ngay 0 click, tự cập nhật 30 giây | Focus sau đăng nhập chuyển từ "Chi nhánh của bạn" sang tiêu đề "Cần chú ý" để trình đọc màn hình không bỏ qua cảnh báo |
| 26 | Bảng chi nhánh thật thêm cột Trạng thái: điện thoại 390px chữ bị bóp (branch-a xuống dòng, badge vỡ) | Đã sửa, chụp lại: bảng thật tối thiểu 540px cuộn ngang trong khung, badge không xuống dòng, trang không tràn ngang (scrollWidth 390) | table.real min-width + badge nowrap |
| 27 | Trợ năng cảnh báo: vùng aria-live assertive riêng chỉ đọc khi tập cảnh báo đổi, vùng polite cũ giữ tóm tắt; mục tiêu chạm <44px | Đo bằng Chrome: 0 nút <44px cả 8 ảnh; test xác định token aria-live assertive trong controller | — |

Chưa kiểm: trình đọc màn hình thật, điện thoại thật, người dùng thật;
mắt người dùng cuối vẫn là cổng cuối.

## Đợt lịch sử chất lượng đường (0.7.0, 2026-12-26)

Ảnh chụp lại bằng Chromium headless trên máy lab từ console release
thật: lab 3 chi nhánh (hub thông suốt 2 đường, branch-a đường đang
chậm, branch-b mất kết nối), lịch sử đo lab 10 mẫu hub wan-main +
10 mẫu branch-a wan-main + 1 mẫu wan-backup, tạo admin qua API thật,
chụp dashboard toàn trang rồi đăng xuất chụp đăng nhập; desktop
viewport 1280px + điện thoại 390px, sáng + tối, 8 ảnh tổng 785.682
byte sau nén bảng màu. Không tràn ngang trang (scrollWidth 390 ở điện
thoại), mục tiêu chạm <44px: 0.

| # | Điểm kiểm | Kết quả | Đã sửa |
|---|---|---|---|
| 28 | Mục "Chất lượng đường 7 ngày qua" sau mục chi nhánh thật, trước dữ liệu mẫu: tỉ lệ kèm mẫu số (30,0% 3/10 lần đo), khoảng thời gian, trung bình trễ/chao đảo/mất gói, tiếng đời thường | Đạt, xem ảnh desktop sáng/tối; mép thẳng hàng, cột số căn phải tabular | — |
| 29 | Bảng SLA 6 cột điện thoại 390px chữ bị bóp (branch-a vỡ dòng, tiêu đề cột vỡ từng chữ) | Đã sửa, chụp lại: bảng SLA tối thiểu 640px cuộn ngang trong khung như bảng chi nhánh thật, trang không tràn ngang; caption cuộn cùng bảng | table.sla min-width 640px ở màn hẹp |
| 30 | Trạng thái trống/hỏng của SLA | Chưa có mẫu: "Chưa có số đo nào trong 7 ngày qua"; lịch sử hỏng: "Chưa đọc được lịch sử đo", không tỉ lệ thay thế; kiểm xác định bằng test controller + token trong console test | — |

Chưa kiểm: trình đọc màn hình thật, điện thoại thật, người dùng thật;
mắt người dùng cuối vẫn là cổng cuối.

## Đợt sao lưu mã hoá + đo độc lập (0.8.0, 2026-12-26)

Ảnh chụp lại bằng Chromium headless trên máy lab từ console release
thật: lab 3 chi nhánh (hub thông suốt, branch-a đường đang chậm,
branch-b mất kết nối), lịch sử đo lab gồm mẫu edge tự báo (hub
wan-main 10, branch-a wan-main 10, wan-backup 1) và mẫu controller
tự đo (hub kênh điều khiển 3, gồm 1 lần MEASURE thật), tạo admin qua
API thật, chụp dashboard toàn trang rồi đăng xuất chụp đăng nhập;
desktop viewport 1280px + điện thoại 390px, sáng + tối, 8 ảnh tổng
807.394 byte sau nén bảng màu. Không tràn ngang trang (scrollWidth
390 ở điện thoại), mục tiêu chạm <44px: 0.

| # | Điểm kiểm | Kết quả | Đã sửa |
|---|---|---|---|
| 31 | Bảng SLA thêm cột "Nguồn đo": Controller tự đo (kênh điều khiển) tách khỏi Edge tự báo, caption nêu nguồn đo, cảnh báo ghi nguồn số đo | Đạt, xem ảnh desktop sáng/tối; hai nguồn không trộn mẫu số | Cột chi nhánh/đường/nguồn không xuống dòng (nowrap) sau ảnh đầu bị vỡ "Controller tự / đo" |
| 32 | Bảng SLA 7 cột điện thoại 390px | Bảng tối thiểu 720px cuộn ngang trong khung, trang không tràn ngang; cột nguồn thấy một phần, cuộn để xem đủ như bảng chi nhánh thật | table.sla min-width 640px → 720px |

Chưa kiểm: trình đọc màn hình thật, điện thoại thật, người dùng thật;
mắt người dùng cuối vẫn là cổng cuối.
