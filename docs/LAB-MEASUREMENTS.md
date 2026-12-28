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

## Thu nhỏ Phase 1 (2026-12-26)

Đo lại baseline trên cùng máy vận hành trước khi sửa: release + strip
edge 2.135.072 B, controller 2.236.240 B — khớp số Phase 0 ở trên.
RAM rỗi đo lại (VmRSS, trung vị 3 lần, binary đã strip, sau 0,5 giây):
controller 3.748 KiB, console 2.948 KiB, edge echo 2.708 KiB; khởi động
tới dòng sẵn sàng: controller khoảng 1–3 ms, console khoảng 29 ms,
edge simulate chạy xong khoảng 1–3 ms (nhiễu thang mili-giây giữa các
lần đo).

Biện pháp đã áp, đo đóng góp từng bước (release + strip):

| Biện pháp | Edge | Controller |
|---|---|---|
| Baseline Phase 0 | 2.135.072 B | 2.236.240 B |
| `opt-level = "s"` | 1.847.896 B | 1.945.384 B |
| Thêm `lto = "fat"` | 1.492.432 B | 1.584.632 B |
| Thêm `codegen-units = 1` | 1.464.024 B | 1.558.296 B |
| Cắt feature thừa (rcgen bỏ PEM, argon2 bỏ rand, sha2/ed25519-dalek bỏ std) | 1.458.528 B | 1.553.768 B |

`opt-level = "z"` đo được lớn hơn `"s"` ở cây này (kèm LTO: edge
1.474.272 B, controller 1.563.216 B) nên không chọn. LTO thin cũng lớn
hơn fat. Cắt feature bỏ `pem` + `base64` khỏi cây dependency; phần size
giảm ít vì LTO đã loại mã chết, nhưng bề mặt dependency nhỏ hơn.
`panic = "abort"` đo thử giảm thêm khoảng 86–89 KB nhưng bị loại:
controller chạy mỗi kết nối một thread, panic trong handler phải chỉ
đóng kết nối đó chứ không giết cả tiến trình. TLS, Argon2id, Ed25519
giữ nguyên; không bỏ tính năng.

Kết quả cuối và ngân sách mới (chừa khoảng 7% trên số đo, vượt là FAIL
trong verify kèm kiểm âm):

| Hạng mục | Controller (gồm console) | Edge |
|---|---|---|
| Release + strip trước → sau | 2.236.240 → 1.553.768 B (−30,5%) | 2.135.072 → 1.458.528 B (−31,7%) |
| Ngân sách release + strip mới | tối đa 1.665.000 B | tối đa 1.560.000 B |
| RAM rỗi trước → sau | controller 3.748 → 3.312 KiB, console 2.948 → 2.904 KiB | echo 2.708 → 2.416 KiB |
| Khởi động trước → sau | controller khoảng 1–3 ms cả hai; console khoảng 29 → 37 ms | simulate khoảng 1–3 ms cả hai |

Giới hạn: số đo một máy lab; khởi động ở thang mili-giây có nhiễu lớn
giữa các lần đo nên chỉ kết luận không thay đổi đáng kể, trừ console
chậm hơn khoảng 8 ms. Chưa đo trên thiết bị chi nhánh thật hay kiến
trúc khác.

## Phase 2 an toàn (2026-12-26)

Đo release + strip trên cùng máy vận hành sau khi thêm console TLS tích
hợp, neo tin cậy/xoay khoá, validate ngữ nghĩa và các trần an toàn:

| Hạng mục | Controller (gồm console) | Edge |
|---|---|---|
| Release + strip Phase 1 → Phase 2 | 1.553.768 → 1.601.920 B (+3,1%, đo lại sau vòng sửa QC) | 1.458.528 → 1.500.512 B (+2,9%) |
| Ngân sách (không đổi) | tối đa 1.665.000 B | tối đa 1.560.000 B |
| Biên còn lại | 63.080 B | 59.488 B |

Ngân sách Phase 1 giữ nguyên, không nới. Bằng chứng:
`scripts/size-budget.sh` trong `scripts/verify.sh` bước 8 kèm kiểm âm.

## Phase 3 dễ dùng (2026-12-26)

Console tiếng đời thường + trợ năng (docs/UI-LEDGER.md mục 18-24) làm
controller tăng 4.096 B: release + strip 1.601.920 → 1.606.016 B (biên
còn 58.984 B so với ngân sách 1.665.000 B); edge giữ nguyên 1.500.512 B
(ngân sách 1.560.000 B). Đo tác vụ bằng Chromium trên máy lab (trung vị
3 lần, máy chủ giả lập API cho đo trước/sau cùng điều kiện): bước Tab
đăng nhập 2→1, cập nhật trạng thái 2→1, tạo tài khoản 4→2; thời gian
tự động hoá đăng nhập 370→417 ms, cập nhật 66→74 ms, tạo tài khoản
194→210 ms — không đổi đáng kể trong nhiễu đo, không tuyên bố nhanh
hơn. Chưa đo với người dùng thật, điện thoại thật hay trình đọc màn
hình thật.

## Phase 4 mở rộng lab cách ly (2026-12-26)

Điều kiện đo: máy vận hành, `scripts/lab-netns.sh` chạy trong
`unshare -rn` (user + network namespace, không quyền root, không chạm
mạng thật/router). Topology 4 network namespace thật: hub, branch và
hai máy LAN (192.168.50.10/24, 192.168.60.10/24); hai WAN veth giả lập
172.16.10.0/30 và 172.16.20.0/30; wg0 overlay 10.77.0.1/32 ↔
10.77.0.2/32, MTU 1420, AllowedIPs gồm LAN đối phương, chuyển tiếp IP
bật ở hai phía. WireGuard kernel cấu hình qua generic netlink (máy lab
không có công cụ wg), khoá sinh trong bộ nhớ, không ghi đĩa. Tổng cộng
đã chạy thật 6 lần trên máy vận hành (đội 3 lần, QC độc lập 1 lần —
bộ kiểm cũ PASS 22/22 — vòng sửa QC chạy lại 1 lần PASS 24/24 với
2 kiểm mới về script sản phẩm/fwmark, và QC vòng 2 độc lập 1 lần
PASS 24/24: failover 61 ms, thoại 400,35 ms → 0,52 ms). Số dưới là lần chạy vòng sửa QC
(lần chạy thứ hai của đội ghi trong ngoặc khi khác đáng kể; máy bận hơn
ở lần mới nên một số độ trễ nền cao hơn, ghi nguyên trạng).

Phạm vi tích hợp sản phẩm, ghi tách bạch: QoS trong lab là nguyên văn
output `sdwan-edge qos-script wg0 10` của binary release (filter fw
theo fwmark), fwmark gán bằng nft trong namespace branch trước egress
wg0 (UDP cổng đích 16384 → mark 10, TCP cổng đích 443 → mark 20, còn
lại → mark 30); health trong lab gọi thật
`sdwan-edge health <tuổi handshake> <rx_delta> <tx_delta>` và lấy
verdict/exit code của sản phẩm. Ngược lại, `render_site_wireguard_config`
(bản dựng cấu hình site-to-site) mới có ở `sdwan-core` kèm test, chưa
tích hợp vào controller/edge; topology lab dựng bằng netlink viết tay
theo cùng thông số (LAN/MTU 1420/AllowedIPs), không phải do bản dựng
cấu hình của sản phẩm sinh ra.

| Hạng mục | Số đo lab |
|---|---|
| Overlay ping | mất 0%, trung bình 0,27 ms (lần đội: 0,77 ms) |
| LAN ↔ LAN qua tunnel (route, trước NAT) | ping hai chiều mất 0% (branch→hub trung bình 0,76 ms, hub→branch 2,52 ms), phía hub thấy địa chỉ nguồn LAN thật |
| NAT masquerade (nft trong namespace) | phía hub thấy nguồn 10.77.0.2, counter 3 gói/108 B sau traffic kiểm chứng, ping từ branch qua NAT mất 0% |
| Failover đa WAN (hạ WAN chính, chuyển endpoint sang WAN dự phòng) | ping overlay phục hồi sau 165 ms (lần đội: 62 ms, lần đầu 56 ms), ping LAN mất 0%; phiên sống roam nên handshake không đổi |
| Handshake mới qua WAN dự phòng (xoá + thêm lại peer) | hoàn tất 175 ms, tuổi handshake 0,11 s (lần đội: 136 ms) |
| QoS thoại không ưu tiên (FIFO 10 Mbit/s, bulk bão hoà) | RTT trung bình 400,13 ms, p95 402,97 ms, mất 0% (250 gói, 50 pps) |
| QoS thoại có script sản phẩm `qos-script wg0 10` + fwmark nft | RTT trung bình 1,19 ms, p95 3,56 ms, lớn nhất 8,06 ms, mất 0%; counter tc lớp thoại 45.000 B/250 gói, nghiệp vụ 282 B/5 gói, bulk 11.230.060 B/9.145 gói; counter nft mark 10/20/30 = 250/5/38.010 gói |
| DNS qua tunnel (stub phía LAN hub) | trả lời đúng địa chỉ LAN hub, RTT 14,9 ms (lần đội: 0,24 ms; chênh lệch do tải máy lúc đo) |
| Health: netlink GET_DEVICE + `sdwan-edge health` thật | verdict `healthy`, exit 0 cả hub lẫn branch; tuổi handshake 19 s, delta hub rx +23.301.748 B/tx +121.612 B, branch rx +117.936 B/tx +23.298.048 B |

Dung lượng Phase 4 (release + strip, máy vận hành, đo lại ở vòng sửa
QC bằng bước ngân sách của `scripts/verify.sh`): edge 1.508.768 B,
controller 1.606.336 B (ngân sách 1.560.000/1.665.000 B).

Giới hạn trung thực: QoS đặt trên egress wg0 (trước mã hoá) vì cổng
nội bộ bị ẩn sau mã hoá ở phía WAN; mất gói thoại 0% cả hai ca nên
khác biệt chứng minh được là độ trễ, không phải mất gói; sau NAT,
traffic khởi tạo từ phía hub tới LAN branch không còn đường về đúng
nguồn (hành vi NAT thật) nên ping LAN hai chiều chỉ kiểm chứng trước
NAT. Chưa chứng minh: thiết bị/interface chi nhánh thật, NAT traversal
qua Internet thật, MTU/path thật, tải giờ cao điểm thật, và cấp phát
cấu hình site-to-site từ controller/edge (bản dựng mới ở core + test).
Pilot mạng thật vẫn BLOCK chờ phê duyệt riêng và pentest độc lập.

## Tích hợp mạng site controller/edge (0.5.0, 2026-12-26)

Điều kiện đo: máy vận hành, `scripts/lab-netns.sh` trong `unshare -rn`
như Phase 4, nhưng đường cấp phát là đường sản phẩm thật: controller
release khai mạng site hub 192.168.50.0/24 và branch 192.168.60.0/24
(MTU 1420, DNS 192.168.50.10) qua `set-site-network`, phát mã một lần,
hai edge enroll mTLS (hub kèm endpoint WAN chính), controller ký gói
chứa dòng SITE, mỗi edge kiểm chữ ký + health-check ngữ nghĩa + áp và
sinh `wg0.conf` (0600); interface wg0, địa chỉ, MTU, peer, AllowedIPs,
endpoint, keepalive và route trong namespace lấy nguyên văn từ
`wg0.conf` đó. Gói bị sửa dòng SITE bị từ chối và bản đang chạy giữ
nguyên (kiểm trong lab). Giàn vật lý (veth WAN/LAN, NAT nft, gán fwmark,
chuyển endpoint khi failover bằng netlink) vẫn là giàn lab.

| Hạng mục | Số đo lab (lần chạy tích hợp đầu, PASS 28/28; lần hai cũng 28/28) |
|---|---|
| Provisioning | enroll hub 10.77.0.1 / branch 10.77.0.2, áp gói phiên bản 1/2, `wg0.conf` quyền 0600 hai phía |
| Handshake + overlay ping | tuổi handshake 0,11 s; ping mất 0%, trung bình 0,317 ms |
| LAN ↔ LAN qua tunnel (trước NAT) | mất 0% hai chiều, trung bình 1,065 ms / 1,165 ms |
| NAT masquerade (nft) | phía hub thấy nguồn 10.77.0.2, counter 3 gói/108 B, ping mất 0% |
| Failover đa WAN | hội tụ 61 ms, LAN ping mất 0%; handshake mới qua WAN dự phòng 104 ms |
| DNS qua tunnel | máy chủ lấy từ dòng DNS trong `wg0.conf`, trả lời đúng, RTT 0,72 ms |
| QoS thoại dưới bulk bão hoà 10 Mbit/s | RTT trung bình 399,83 ms → 0,58 ms, p95 402,61 → 1,61 ms, mất 0,4% → 0% |
| Health sản phẩm | verdict healthy, exit 0 hai phía; delta hub rx +23.220.628 B/tx +121.372 B, branch rx +117.664 B/tx +23.216.928 B |

Dung lượng release+strip trên máy vận hành: edge 1.530.688 B (ngân sách
1.560.000 B), controller 1.635.456 B (ngân sách 1.665.000 B).

Giới hạn trung thực: hai lần chạy tích hợp trên máy vận hành, cả hai
PASS 28/28 (lần hai: failover 74 ms, handshake mới 117 ms, thoại
399,39 → 0,52 ms; cộng các
lần chạy Phase 4 trước đó cho cùng topology/QoS); chuyển endpoint khi
failover vẫn do giàn lab cập nhật netlink trên peer đã render, chưa
phải controller cấp lại cấu hình; chưa chứng minh thiết bị/interface
chi nhánh thật, NAT traversal Internet thật, nhiều edge chung một site.
Pilot mạng thật vẫn BLOCK.

## Cảnh báo chủ động + advisory + ARM (0.6.0, 2026-12-26, máy vận hành)

- Test: 68/68 (controller 30 + core 34 + edge 4), lab đầu-cuối PASS,
  pentest lab hệ thống 34/34 + console 23/23.
- cargo audit 0.23.0: trước vá 1 lỗ hổng RUSTSEC-2026-0620
  (curve25519-dalek 4.1.3); sau nâng ed25519/x25519-dalek 3.0.0 +
  curve25519-dalek 5.1.0: 0 lỗ hổng/75 dependency.
- Dung lượng release+strip cuối đợt: edge 1.547.192 B (ngân sách
  1.560.000 B), controller 1.656.624 B (ngân sách 1.665.000 B), ngân
  sách không nới. Đường tới số này: opt-level "s" controller
  1.664.680 B (chỉ còn 320 B biên), sha2 0.11 hợp nhất làm controller
  1.671.912 B vượt ngân sách nên loại; opt-level "z" nhỏ hơn ở cây này
  nên đổi profile.
- ARM: sdwan-core cross-build aarch64-unknown-linux-musl tại máy vận
  hành đạt, rlib 633.076 B. Edge/controller aarch64-musl tại máy chặn
  ở thiếu `aarch64-linux-musl-gcc` cho thư viện C của ring; CI thêm job
  cross-build aarch64-unknown-linux-gnu + đo dung lượng. Chưa chạy trên
  thiết bị ARM thật, chưa đo hiệu năng ARM.
- Console: cảnh báo thấy ngay 0 click sau đăng nhập, tự cập nhật 30
  giây, focus vào tiêu đề "Cần chú ý"; ảnh 8 tấm desktop 1280px/điện
  thoại 390px sáng/tối, không tràn ngang, mục tiêu chạm <44px: 0.

## Lịch sử chất lượng đường + sao lưu/khôi phục (0.7.0, 2026-12-26, máy lab)

- Test: 71/71 (controller 33 + core 34 + edge 4), lab đầu-cuối PASS,
  lab network namespace trên máy vận hành PASS 28/28 (failover hội tụ
  50 ms, thoại 400,82 → 0,75 ms), cargo audit sạch 0 lỗ hổng/70
  dependency trên máy vận hành,
  (gồm vòng backup → phá sổ/xoá tài khoản/lịch sử/khoá ký → restore →
  enroll/report/đăng nhập), pentest lab hệ thống 44/44 + console 24/24
  (gồm TLS 1.2 bị từ chối, gói sao lưu sửa/quyền rộng bị chặn).
- Lịch sử đo: retention tối đa 30 ngày và 50.000 mẫu mới nhất, gộp mẫu
  cùng đường trong 10 giây; SLA console 7 ngày kèm mẫu số. Số mẫu trong
  ảnh chụp là dữ liệu lab ghi trực tiếp + REPORT thật, không phải đo
  mạng thật.
- Dung lượng release+strip: edge 1.547.192 → 1.476.584 B (ngân sách
  1.560.000 B), controller 1.656.624 → 1.655.592 B (ngân sách
  1.665.000 B), ngân sách không nới dù thêm tính năng. Thu nhỏ bù đo
  từng bước trên cây này: bỏ tls12 của rustls (TLS 1.3 duy nhất)
  controller −47.608 B/edge −59.672 B; console thu nhỏ lúc build
  39.937 → 35.097 byte nhúng, controller −4.096 B; khoá file std thay
  fs2 controller −1.432 B; SHA-256 ring thay crate sha2 riêng
  controller −6.232 B/edge −5.984 B. SBOM 75 → 70 package.
- Console: 8 ảnh Chromium headless desktop viewport 1280px/điện thoại
  390px sáng/tối, không tràn ngang, mục tiêu chạm <44px: 0; sổ lệch
  docs/UI-LEDGER.md mục 28-30.
- Chưa chứng minh: đo độc lập từ controller (số đo edge tự báo), sao
  lưu mã hoá tích hợp, khôi phục khi tiến trình đang chạy, trình duyệt
  cũ chỉ TLS 1.2, thiết bị thật, pilot mạng thật vẫn BLOCK.

## Sao lưu mã hoá + đo độc lập từ controller (0.8.0, 2026-12-26, máy vận hành)

- Test: 73/73 (controller 34 + core 35 + edge 4), verify 9/9 PASS,
  lab đầu-cuối PASS (gồm đo thật 10/10, giới hạn tần suất, giả mạo
  MEASURE bị chặn, SLA API tách nguồn, backup mật khẩu env + stdin,
  vòng hỏng → khôi phục gói mã hoá → enroll/report/đăng nhập),
  pentest lab hệ thống 56/56 + console 24/24, lab network namespace
  PASS 28/28 (failover hội tụ 64 ms, thoại 400,35 → 0,57 ms),
  cargo audit sạch 0 lỗ hổng/70 dependency.
- Sao lưu mã hoá: gói bản 2 AES-256-GCM + Argon2id m=64 MiB/t=3/p=1,
  muối/nonce ngẫu nhiên, header là AAD; sai mật khẩu/sửa byte/cụt gói
  fail-closed (test + pentest), gói rõ bản 1 cũ đọc kèm cảnh báo.
  Đo loopback MEASURE: 10/10 thử thách nhận được, mất gói 0%, RTT
  trung bình làm tròn 0 mili-giây trên loopback (dưới 0,5 mili-giây);
  đây là kênh điều khiển, không phải đường dữ liệu.
- Dung lượng release+strip: edge 1.476.584 → 1.385.592 B (ngân sách
  1.560.000 B), controller 1.655.592 → 1.583.344 B (ngân sách
  1.665.000 B), ngân sách không nới. Thu nhỏ bù: provider TLS thu hẹp
  (TLS 1.3 + AES-128-GCM + X25519 + xác minh ECDSA P-256, khoá nạp
  chỉ ECDSA) bỏ RSA/Ed25519/P-384/ChaCha/AES-256 khỏi binary, bù cả
  phần tăng của mã hoá sao lưu + đo độc lập. SBOM giữ 70 package
  (rustls-webpki/ring đã có sẵn trong cây dependency).
- Console: 8 ảnh Chromium headless desktop viewport 1280px/điện thoại
  390px sáng/tối, tổng 807.394 byte sau nén bảng màu, không tràn
  ngang trang (scrollWidth 390 ở điện thoại), mục tiêu chạm <44px: 0;
  sổ lệch docs/UI-LEDGER.md mục 31-32.
- Chưa chứng minh: đo độc lập đường dữ liệu overlay/WAN (số đo mới là
  kênh điều khiển), khôi phục khi tiến trình đang chạy, trình duyệt
  cũ không TLS 1.3/X25519/AES-GCM, thiết bị thật, pilot mạng thật
  vẫn BLOCK.

## Khôi phục khi đang chạy + đo đường dữ liệu lab (0.9.0, 2026-12-27, máy vận hành)

- Khôi phục fail-closed khi đang chạy: khoá chia sẻ flock theo vai
  controller/console, restore cần khoá độc quyền cả hai vai; lab-test
  chứng minh restore bị chặn khi controller chạy và khi console chạy
  (sổ/tài khoản/khoá ký không lệch byte, audit
  `controller_restore_blocked`, hướng dẫn dừng rõ), dừng tiến trình →
  khôi phục → enroll/report/đăng nhập còn chạy. Giới hạn: chỉ phát
  hiện tiến trình bản 0.9.0 trở đi cùng máy/hệ file hỗ trợ flock.
- Đo đường dữ liệu lab độc lập (data-plane-lab): UDP echo 300 gói/chiều
  ở 100 gói/giây, payload 152 byte, LAN-LAN qua overlay WireGuard thật
  trong namespace cách ly, trước NAT/QoS/tải nền. Kết quả lần chạy đạt trên máy vận hành:
  branch-lan→hub-lan nhận 300/300 gói, mất gói 0%, RTT min 0,19 /
  trung bình 0,51 / p50 0,35 / p95 1,76 / max 2,77 mili-giây, jitter
  0,36 mili-giây; hub-lan→branch-lan nhận 300/300 gói, mất gói 0%,
  RTT min 0,16 / trung bình 0,57 / p50 0,35 / p95 2,76 / max 3,84
  mili-giây, jitter 0,45 mili-giây.
  Đây là veth trong một máy lab, tách nhãn khỏi kênh điều khiển
  MEASURE và số edge tự báo; không phải đo WAN/LAN thật, không
  chạm/quét mạng thật.
- Test: 74/74 (controller 35 + core 35 + edge 4), verify 9/9 PASS
  (gồm lab đầu-cuối restore bị chặn cả hai vai), pentest lab hệ thống
  58/58 + console 24/24, lab network namespace PASS 30/30 (failover
  hội tụ 54 mili-giây, thoại QoS 399,32 → 0,53 mili-giây; lần chạy
  đầu 29/30 do delta health âm khi peer re-add reset counter nhân —
  lab sửa cách tính delta sau reset rồi chạy lại đạt 30/30), cargo
  audit sạch 0 lỗ hổng/70 dependency.
- Dung lượng release+strip: edge 1.385.592 B (không đổi so 0.8.0,
  ngân sách 1.560.000 B), controller 1.583.344 → 1.587.200 B (ngân
  sách 1.665.000 B), ngân sách không nới. SBOM giữ 70 package.
- Chưa chứng minh: phát hiện tiến trình bản cũ đang chạy, đo WAN/LAN
  thật, trình duyệt cũ không TLS 1.3/X25519/AES-GCM, thiết bị thật,
  pentest độc lập ngoài đội, pilot mạng thật vẫn BLOCK.

## Hardening lab sau 0.9.0 (0.10.0, 2026-12-27, máy vận hành)

- Khôi phục khi tiến trình bản cũ đang chạy: restore quét /proc sau
  flock, lab-test chứng minh tiến trình giả lập bản cũ (không giữ
  khoá đang chạy, dòng lệnh controller cùng sổ) bị chặn fail-closed
  kèm pid (sổ không lệch byte, audit controller_restore_blocked),
  dừng → khôi phục → enroll/report/đăng nhập còn chạy; test matcher
  lệnh ngắn hạn cùng sổ không chặn oan. Giới hạn: sổ mặc định không
  ghi trong dòng lệnh/khác máy/dòng lệnh bị che vẫn dừng thủ công.
- Trình duyệt cũ/TLS: pentest lab chứng minh bốn hồ sơ thiếu khả
  năng bắt buộc bị từ chối (chỉ TLS 1.2; TLS 1.3 chỉ P-256; chỉ
  ChaCha20-Poly1305; chỉ AES-256-GCM), đối chứng dương
  AES-128-GCM+X25519 bắt tay được, console còn phục vụ sau bắt tay
  hỏng. Không hạ cấp TLS.
- Đo đường dữ liệu lab hai profile (data-plane-lab, UDP echo 300
  gói/chiều ở 100 gói/giây, LAN-LAN qua overlay WireGuard thật trong
  namespace cách ly, trước NAT/QoS/tải nền): payload 152 byte
  branch-lan→hub-lan nhận 300/300, mất gói 0%, RTT min 0,21 / trung
  bình 0,61 / p50 0,37 / p95 3,00 / max 5,14 mili-giây, jitter 0,49
  mili-giây; hub-lan→branch-lan nhận 300/300, mất gói 0%, RTT min
  0,23 / trung bình 0,68 / p50 0,40 / p95 2,31 / max 5,62 mili-giây,
  jitter 0,37 mili-giây. Payload 1200 byte branch-lan→hub-lan nhận
  300/300, mất gói 0%, RTT min 0,17 / trung bình 0,49 / p50 0,28 /
  p95 2,12 / max 3,36 mili-giây, jitter 0,43 mili-giây;
  hub-lan→branch-lan nhận 300/300, mất gói 0%, RTT min 0,21 / trung
  bình 0,73 / p50 0,68 / p95 1,60 / max 4,01 mili-giây, jitter 0,30
  mili-giây. Đây là veth trong một máy lab, tách nhãn khỏi kênh điều
  khiển MEASURE và số edge tự báo; không phải đo WAN/LAN thật, không
  chạm/quét mạng thật.
- Fuzz thêm parser xác định theo hạt giống (gói sao lưu rõ, JSON
  phẳng console, seen, history, dòng SITE, tham số CLI edge), không
  thêm dependency.
- Test: 78/78 (controller 37 + core 36 + edge 5), verify 9/9 PASS
  (gồm lab đầu-cuối chặn tiến trình bản cũ), pentest lab hệ thống
  58/58 + console 29/29, lab network namespace PASS 32/32 (failover
  hội tụ 51 mili-giây, thoại QoS 401,31 → 0,84 mili-giây), cargo
  audit sạch 0 lỗ hổng/70 dependency.
- Dung lượng release+strip: edge 1.385.592 B (không đổi so 0.9.0,
  ngân sách 1.560.000 B), controller 1.587.200 → 1.596.880 B (ngân
  sách 1.665.000 B, còn dư 68.120 B), ngân sách không nới. SBOM giữ
  70 package.
- Chưa chứng minh: tiến trình sổ mặc định/khác máy khi khôi phục, đo
  WAN/LAN thật, trình duyệt thật ngoài hồ sơ TLS giả lập, thiết bị
  thật, pentest độc lập ngoài đội, pilot mạng thật vẫn BLOCK.

## Hardening lab sau 0.10.0 (0.11.0, 2026-12-27, máy này)

- Audit log trần 4 MiB + một thế hệ xoay `.1` dưới khoá file audit:
  test xoay/trần/quyền 0600, ghi đồng thời 8 luồng không xé dòng,
  xoay lỗi fail-closed giữ nguyên file hiện tại; pentest lab audit
  chạm trần hai lần tổng hai thế hệ vẫn bị chặn khoảng 8 MiB;
  lab-test thế hệ xoay vào gói sao lưu (`audit-prev`) khôi phục
  nguyên vẹn và gói cũ không có thành phần này xoá `.1` trên đĩa.
- Trần việc mật khẩu console: tối đa 4 việc Argon2id đồng thời,
  vượt trần 429 `busy` không xếp hàng; test dispatch đầy trần rồi
  nhả chỗ, pentest lab lũ 12 đăng nhập song song không 500 và đăng
  nhập đúng còn chạy sau lũ.
- Fuzz parser mở rộng xác định theo hạt giống: sổ đăng ký
  controller, cookie phiên, CIDR, hex, sổ neo tin cậy, base64 khoá
  WireGuard; hex/base64 siết dạng chuẩn duy nhất.
- Tài liệu vận hành rollback docs/OPERATIONS.md.
- Test: 87/87 (controller 44 + core 37 + edge 6), verify 9/9 PASS
  (gồm lab đầu-cuối audit-prev), pentest lab hệ thống
  63/63 + console 29/29. Lab network namespace
  không chạy lại đợt này (không đổi đường dữ liệu/cấu hình mạng);
  số đo data-plane-lab của 0.10.0 giữ nguyên giá trị lịch sử.
- Dung lượng release+strip: edge 1.388.688 B (ngân sách
  1.560.000 B), controller 1.604.376 B (ngân sách 1.665.000 B),
  ngân sách không nới. Số đo trên máy này; máy khác/CI có thể lệch
  ít byte theo toolchain.
- Chưa chứng minh: giữ audit dài hơn hai thế hệ trên đĩa, đo
  WAN/LAN thật, thiết bị thật, pentest độc lập ngoài đội, pilot
  mạng thật vẫn BLOCK.
