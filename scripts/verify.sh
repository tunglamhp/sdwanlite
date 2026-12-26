#!/usr/bin/env bash
# Cổng kiểm chứng duy nhất của đội SD-WAN. Dừng ở lỗi đầu tiên.
# Chạy: bash scripts/verify.sh
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== 1/8 cargo fmt --check"
cargo fmt --check

echo "== 2/8 cargo clippy -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "== 3/8 cargo test --workspace"
cargo test --workspace

echo "== 4/8 quét secret trong cây nguồn"
# Mẫu secret thật; placeholder lab (LAB-...) và ví dụ RFC được phép.
if grep -RInE --exclude-dir=target \
  -e 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' \
  -e '(password|passwd|secret|token)[[:space:]]*=[[:space:]]*"[^"]{8,}"' \
  crates docs README.md scripts | grep -v 'LAB-'; then
  echo "FAIL: nghi secret trong cây nguồn" >&2
  exit 1
fi
echo "ok: 0 mẫu secret"

echo "== 5/8 quét tuyên bố vượt bằng chứng"
if grep -RInE --exclude-dir=target \
  -e 'production[- ]ready' -e 'zero[- ]error' -e 'không bao giờ lỗi' \
  -e 'hoàn hảo tuyệt đối' \
  crates docs README.md | grep -v 'SECURITY.md'; then
  echo "FAIL: tuyên bố vượt bằng chứng trong docs/code" >&2
  exit 1
fi
echo "ok: 0 tuyên bố vượt bằng chứng"

echo "== 6/8 nhất quán lộ trình"
# Mỗi mục đã đánh dấu [x] trong ROADMAP phải nhắc tới bằng chứng kiểm được.
if grep -E '^- \[x\]' docs/ROADMAP.md | grep -vqE 'test|lab|simulate|probe|enroll|TLS|WireGuard|controller|overlay|EWMA'; then
  echo "FAIL: mục lộ trình đã xong nhưng không nêu bằng chứng" >&2
  grep -E '^- \[x\]' docs/ROADMAP.md >&2
  exit 1
fi
echo "ok: lộ trình nhất quán"

echo "== 7/8 quét nội dung công khai: chỉ giới thiệu sdwanlite"
# Tài liệu/mã công khai không nhắc hãng, sản phẩm hay nguồn tham khảo bên
# ngoài để tránh vấn đề bản quyền/thương hiệu.
if grep -RInEi --exclude-dir=target \
  -e 'cisco|fortinet|aruba|velocloud|prisma|palo alto|meraki|draytek' \
  -e 'mikrotik|lauren tan|pstack|học từ|bài học từ' \
  crates docs README.md scripts | grep -v 'verify.sh'; then
  echo "FAIL: nội dung công khai nhắc nguồn/hãng bên ngoài" >&2
  exit 1
fi
echo "ok: nội dung công khai chỉ về sdwanlite"

echo "== 8/8 lab đầu-cuối"
bash scripts/lab-test.sh

echo "VERIFY PASS"
