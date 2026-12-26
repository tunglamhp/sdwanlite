# Số đo lab: failover và QoS thoại

Trạng thái: số đo lab loopback ngày 2026-12-26, lặp lại được bằng
`bash scripts/lab-measure.sh`. Đây không phải số đo đường Internet thật,
thiết bị thật hay cuộc gọi thật.

## Phương pháp

- Hai đường giả lập là proxy UDP userspace trong chính dự án
  (`crates/edge/src/bin/lab-measure.rs`), suy hao kiểm soát được:
  delay, jitter, mất gói, băng thông tuần tự hoá, seed cố định cho từng
  lần lặp. Không đổi cấu hình mạng của máy đo, chỉ dùng loopback.
- Luồng thoại giả lập: UDP 50 gói/giây, gói 160 byte, đi qua bộ chọn
  đường thật của SDWANLITE (làm mượt EWMA, biên chuyển đường 15,
  xác nhận 3 lần đo, nhịp đo 100ms). Số đo đường lấy từ gói probe echo
  qua chính proxy của đường đó, chỉ tính probe đã đến hạn trả lời
  (loại gói còn đang bay khỏi mẫu số mất gói); latency probe là độ trễ
  một chiều qua proxy vì gói trả lời đi thẳng về máy đo. Hàng đợi proxy
  có trần drop-tail 200KB cho lưu lượng thường như thiết bị thật.
  Thời điểm sự cố lệch pha theo seed từng lần lặp.
- MOS ước lượng theo E-model rút gọn cho codec G.711: độ trễ miệng-tai
  `d = latency một chiều + jitter buffer 40ms`;
  `Id = 0,024d + 0,11·max(0, d−177,3)`;
  `Ie = 95·Ppl/(Ppl+25,1)` với `Ppl` là phần trăm mất gói;
  `R = 93,2 − Id − Ie`, đổi R sang MOS theo công thức chuẩn.
  Đây là ước lượng so sánh trước/sau, không thay nghe thử thật.

## Tiêu chí đặt trước khi đo

| Tiêu chí | Ngưỡng |
|---|---|
| Hội tụ failover (chết hẳn và suy thoái) | trung vị < 2.000 ms |
| Mất gói thoại trong cửa sổ chuyển | trung vị < 50 gói (tương đương 1 giây thoại) |
| MOS thoại dưới tải bulk khi có QoS | trung vị ≥ 3,6 |
| Chống dao động đường chập chờn 12 giây | ≤ 2 lần chuyển đường |

## Kết quả

### Failover — đường A 20ms, đường B 45ms, sự cố tại t=2s, 5 lần mỗi ca

| Ca | Hội tụ trung vị (min–max) | Mất gói trung vị (min–max) |
|---|---|---|
| A chết hẳn | 314 ms (267–351) | 12 (10–14) |
| A suy thoái 280ms/jitter 40ms/mất 25% | 540 ms (484–592) | 2 (1–4) |

Hội tụ tính từ lúc sự cố tới gói thoại đầu tiên qua đường B mà 10 gói
kế tiếp đều qua B; bộ chọn đường chuyển tại trung vị khoảng 256ms
(chết hẳn) và 237ms (suy thoái), phần còn lại là gói cũ trên đường A
xả hết. Cả hai ca đạt tiêu chí hội tụ và mất gói.

### QoS thoại dưới tải — một đường 2 Mbps, bulk ~5 Mbps bão hoà, 3 lần mỗi ca

| Ca | Latency thoại trung vị (min–max) | Jitter trung vị | Mất gói trung vị | MOS trung vị (min–max) |
|---|---|---|---|---|
| Không ưu tiên (FIFO) | 822 ms (820–823) | 0,5 ms | 0,5% | 1,00 (1,00–1,00) |
| Ưu tiên thoại (hàng đợi ưu tiên) | 15,1 ms (15,1–15,2) | 1,4 ms | 0% | 4,38 (4,38–4,38) |

Không ưu tiên, thoại xếp sau hàng đợi bulk đầy trần 200KB nên trễ
khoảng 0,8 giây — MOS chạm sàn dù mất gói thấp. Có ưu tiên, thoại giữ
gần độ trễ nền của đường và MOS vượt tiêu chí 3,6. Ưu tiên không xoá
được mất gói nền của đường; nó chỉ bảo vệ thoại khỏi hàng đợi của lưu
lượng thường.

### Chống dao động

Đường A chập chờn 40↔72 ms mỗi 0,6 giây quanh đường B ổn định 55 ms,
đo 12 giây sau 2 giây khởi động, 3 lần lặp: **0 lần chuyển đường**
(median/min/max đều 0). Biên chuyển đường + xác nhận 3 lần đo giữ
đường ổn định khi chất lượng dao động quanh ngưỡng. Đạt tiêu chí
không flap.

## Giới hạn và phần chưa chứng minh

- Proxy userspace loopback không có nhiễu thật của đường Internet,
  không có NAT, MTU, bufferbloat của thiết bị thật hay tranh chấp
  Wi-Fi/LTE; số tuyệt đối sẽ khác trên mạng thật.
- Hàng đợi ưu tiên trong lab là mô hình phân lớp của SDWANLITE, chưa
  phải QoS áp trên interface thật của edge.
- Thoại giả lập là gói UDP đều 50pps, chưa phải codec thật, jitter
  buffer thật hay đánh giá nghe của người dùng; MOS là ước lượng.
- Chưa đo: hai đường cùng suy thoái, mất controller giữa failover,
  tải nhiều cuộc gọi đồng thời, đường có băng thông thay đổi nhanh.
- Pilot mạng thật vẫn cần phê duyệt riêng và số đo nền tại chi nhánh.

## Baseline dung lượng/RAM/khởi động (Phase 0, 2026-12-26)

Đo trên máy vận hành trong lab, binary 0.2.0. RAM là VmRSS lúc rỗi sau
khởi động, trung vị 3 lần đo; khởi động là thời gian tới khi tiến trình in
dòng sẵn sàng.

| Hạng mục | Controller (gồm console) | Edge |
|---|---|---|
| Binary debug | 30.720.544 B | 27.567.512 B |
| Binary release | 2.795.360 B | 2.672.840 B |
| Binary release + strip | 2.236.240 B | 2.135.072 B |
| Ngân sách release + strip | tối đa 2.750.000 B | tối đa 2.500.000 B |
| RAM rỗi (VmRSS) | controller 3.808 KiB, console 3.052 KiB | echo 2.708 KiB |
| Khởi động | controller khoảng 2 ms, console khoảng 54 ms | simulate chạy xong khoảng 1 ms |

Giới hạn: số đo một máy lab, chưa phải số trên thiết bị chi nhánh thật;
lúc kiểm tra mật khẩu Argon2id dùng thêm khoảng 19 MiB tạm thời mỗi lần
kiểm tra. Ngân sách được kiểm xác định trong `scripts/verify.sh` qua
`scripts/size-budget.sh` khi đã build release, kèm kiểm âm.
