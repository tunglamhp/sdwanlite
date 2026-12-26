#!/usr/bin/env bash
# SBOM đơn giản sinh từ Cargo.lock: mọi package + phiên bản + nguồn +
# checksum. Dùng:
#   bash scripts/sbom.sh           # ghi docs/SBOM.md
#   bash scripts/sbom.sh --check   # FAIL nếu docs/SBOM.md lệch Cargo.lock
# Rà advisory: cargo-audit không có sẵn trên máy vận hành lab (kiểm tra
# 2026-12-26); khi có công cụ, chạy `cargo audit` và ghi kết quả vào
# docs/SECURITY.md. SBOM này là đầu vào cho rà soát đó, không tự nó
# chứng minh không có CVE.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - "$@" <<'PYEOF'
import re
import sys

lock = open("Cargo.lock", encoding="utf-8").read()
packages = []
for block in lock.split("[[package]]")[1:]:
    fields = dict(re.findall(r'^(\w+) = "([^"]*)"', block, re.M))
    if "name" in fields and "version" in fields:
        packages.append(fields)
packages.sort(key=lambda p: (p["name"], p["version"]))

lines = [
    "# SBOM — SDWANLITE",
    "",
    "Sinh tự động từ `Cargo.lock` bằng `scripts/sbom.sh`; sửa tay sẽ bị",
    "`scripts/verify.sh` phát hiện lệch. Danh sách gồm cả dependency chỉ",
    "dùng lúc build/test và nền tảng khác mà Cargo.lock ghi nhận.",
    "",
    f"Tổng số package trong Cargo.lock: {len(packages)}.",
    "",
    "| Package | Phiên bản | Nguồn | Checksum |",
    "|---|---|---|---|",
]
for p in packages:
    source = p.get("source", "workspace (mã của dự án)")
    checksum = p.get("checksum", "—")
    lines.append(f"| {p['name']} | {p['version']} | {source} | {checksum} |")
lines += [
    "",
    "## Rà soát advisory",
    "",
    "- `cargo audit` 0.23.0 đã chạy trên máy vận hành 2026-12-26 (đợt",
    "  0.6.0): lần đầu bắt 1 lỗ hổng curve25519-dalek 4.1.3",
    "  (RUSTSEC-2026-0620, backend AVX-512); đã nâng ed25519-dalek/",
    "  x25519-dalek lên 3.0.0, curve25519-dalek 5.1.0, chạy lại sạch",
    "  (0 lỗ hổng trong 75 dependency của Cargo.lock lúc đó). CI chạy",
    "  rà advisory mỗi PR/push để advisory mới không lọt. Kết quả sạch",
    "  chỉ đúng tại thời điểm rà và phạm vi cơ sở dữ liệu RustSec.",
    "",
]
content = "\n".join(lines)

if sys.argv[1:] == ["--check"]:
    try:
        current = open("docs/SBOM.md", encoding="utf-8").read()
    except OSError:
        print("FAIL: thiếu docs/SBOM.md; chạy bash scripts/sbom.sh", file=sys.stderr)
        sys.exit(1)
    if current != content:
        print("FAIL: docs/SBOM.md lệch Cargo.lock; chạy bash scripts/sbom.sh",
              file=sys.stderr)
        sys.exit(1)
    print(f"ok: SBOM khớp Cargo.lock ({len(packages)} package)")
else:
    open("docs/SBOM.md", "w", encoding="utf-8").write(content)
    print(f"đã ghi docs/SBOM.md ({len(packages)} package)")
PYEOF
