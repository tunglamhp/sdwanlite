# Bài học từ nền tảng SD-WAN lớn

Học nguyên tắc/mẫu sản phẩm, không sao chép thương hiệu, giao diện hay mã.
Nguồn chính thức, kiểm chứng 2026-12-26.

- **HPE Aruba EdgeConnect**: Business Intent Overlays — mỗi overlay theo
  ứng dụng có QoS/transport/failover/bảo mật riêng; tunnel bonding;
  path conditioning (FEC, sửa thứ tự gói); WAN Boost là gói tối ưu tuỳ chọn.
  https://arubanetworking.hpe.com/techdocs/VSG/docs/070-sd-branch-design/esp-sd-branch-design-060-ec-overlay-design/
  https://arubanetworking.hpe.com/techdocs/sdwan/docs/orch/configuration/overlays/bios/
- **Cisco Catalyst SD-WAN**: application-aware routing theo SLA
  latency/jitter/loss, chính sách tập trung, phân đoạn mạng.
  https://www.cisco.com/c/en/us/td/docs/routers/sdwan/26x-later/policies/policies-configuration-guide/AAR/sla-aar.html
- **Fortinet Secure SD-WAN**: Performance SLA đo chất lượng đường, chọn
  đường theo ứng dụng/chất lượng/chi phí; gộp NGFW + SD-WAN một thiết bị;
  SD-WAN cơ bản không licence bổ sung, tính năng nâng cao/quản trị tốn phí.
  https://docs.fortinet.com/document/fortigate/7.6.0/sd-wan-architecture-for-enterprise/166334/sd-wan-configuration
- **Arista VeloCloud** (Arista mua từ Broadcom 7/2025): DMPO theo dõi chất
  lượng đường, tối ưu ứng dụng quan trọng, orchestrator tập trung.
  https://blogs.arista.com/blog/next-generation-sd-wan-in-the-ai-era
- **Palo Alto Prisma SD-WAN**: chính sách theo App-ID + SLA ứng dụng/mạng,
  FEC và nhân bản gói, hướng SASE.
  https://docs.paloaltonetworks.com/prisma-sd-wan/administration/performance-policy-with-forward-error-correction-fec/add-performance-policy-rules
- **Cisco Meraki MX**: đơn giản cho SME, cloud-managed, Auto VPN, chọn
  đường động, theo dõi sức khoẻ VoIP/web.
  https://www.cisco.com/c/en/us/products/collateral/security/meraki-cloud-managed-security-appliances/mx-family-ds.html

## Áp dụng / hoãn / loại bỏ

- Áp dụng: ý định nghiệp vụ thay cấu hình route thủ công; đo SLA liên tục;
  failover + chống dao động; QoS thoại/ERP; zero-touch; rollback cấu hình.
- Hoãn tới Commercial: FEC/nhân bản gói, WAN optimization, NGFW/IPS sâu, SASE.
- Loại bỏ: khoá cloud bắt buộc cho bản Free; licence theo băng thông gây
  khó đoán chi phí; tuyên bố chất lượng không kèm số đo.
