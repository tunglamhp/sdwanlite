# SD-WAN product (working name TBD)

Sản phẩm SD-WAN của riêng anh Lâm, xây lại từ đầu ngày 2026-12-26.
Giám đốc: Bé Tuyến. Tên sản phẩm/thương hiệu chưa chốt — kiểm tra nhãn hiệu
và tên miền trước khi thương mại hoá.

Học nguyên tắc từ Cisco, HPE Aruba, Fortinet, Arista VeloCloud, Palo Alto
Prisma. Không sao chép thương hiệu, giao diện, trade dress hay mã nguồn
của hãng nào. Không tự chế thuật toán mã hoá.

## Cấu trúc

- `crates/core` — mô hình đường truyền, chấm điểm SLA, chọn đường (thuần logic, có test)
- `crates/edge` — agent tại chi nhánh (đang dựng)
- `crates/controller` — bộ điều phối trung tâm (đang dựng)
- `docs/` — kiến trúc, phân tầng Free/Commercial, lộ trình, bảo mật, bài học từ hãng lớn

## Kiểm chứng

```sh
cargo test --workspace
```
