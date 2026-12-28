#!/usr/bin/env bash
# Cổng kiểm chứng duy nhất của đội SD-WAN (9 bước). Dừng ở lỗi đầu tiên.
# Chạy: bash scripts/verify.sh
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== 1/9 cargo fmt --check"
cargo fmt --check

echo "== 2/9 cargo clippy -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "== 3/9 cargo test --workspace"
cargo test --workspace

echo "== 4/9 quét secret trong cây nguồn"
# Mẫu secret thật; placeholder lab (LAB-...) và ví dụ RFC được phép.
if grep -RInE --exclude-dir=target \
  -e 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' \
  -e '(password|passwd|secret|token)[[:space:]]*=[[:space:]]*"[^"]{8,}"' \
  crates docs assets deploy README.md CHANGELOG.md scripts | grep -v 'LAB-'; then
  echo "FAIL: nghi secret trong cây nguồn" >&2
  exit 1
fi
echo "ok: 0 mẫu secret"

echo "== 5/9 quét tuyên bố vượt bằng chứng"
if grep -RInE --exclude-dir=target \
  -e 'production[- ]ready' -e 'zero[- ]error' -e 'không bao giờ lỗi' \
  -e 'hoàn hảo tuyệt đối' \
  crates docs assets deploy README.md CHANGELOG.md | grep -v 'SECURITY.md'; then
  echo "FAIL: tuyên bố vượt bằng chứng trong docs/code" >&2
  exit 1
fi
echo "ok: 0 tuyên bố vượt bằng chứng"

echo "== 6/9 nhất quán lộ trình"
# Mỗi mục đã đánh dấu [x] trong ROADMAP phải nhắc tới bằng chứng kiểm được.
if grep -E '^- \[x\]' docs/ROADMAP.md | grep -vqE 'test|lab|simulate|probe|enroll|TLS|WireGuard|controller|overlay|EWMA|console'; then
  echo "FAIL: mục lộ trình đã xong nhưng không nêu bằng chứng" >&2
  grep -E '^- \[x\]' docs/ROADMAP.md >&2
  exit 1
fi
echo "ok: lộ trình nhất quán"

echo "== 7/9 quét nội dung công khai: chỉ giới thiệu SDWANLITE"
# Tài liệu/mã công khai không nhắc hãng, sản phẩm hay nguồn tham khảo bên
# ngoài để tránh vấn đề bản quyền/thương hiệu.
if grep -RInEi --exclude-dir=target \
  -e 'cisco|fortinet|aruba|velocloud|prisma|palo alto|meraki|draytek' \
  -e 'mikrotik|lauren tan|pstack|học từ|bài học từ' \
  crates docs assets deploy README.md CHANGELOG.md scripts | grep -v 'verify.sh'; then
  echo "FAIL: nội dung công khai nhắc nguồn/hãng bên ngoài" >&2
  exit 1
fi
echo "ok: nội dung công khai chỉ về SDWANLITE"
# Nội dung thuộc phạm vi riêng tư không nằm trong cây công khai:
# nhắc gói/giá/tính năng thuộc phạm vi đó ở file công khai nào là FAIL.
PRIVATE_PATTERN='commercia[l]|thương mạ[i]|trả ph[í]|product-tier[s]|multi-tenan[t]|gói fre[e]|bản fre[e]|bảng gi[á]|giá bá[n]'
if grep -RInEi --exclude-dir=target --exclude-dir=screenshots \
  -e "$PRIVATE_PATTERN" \
  crates docs assets deploy README.md CHANGELOG.md scripts | grep -v 'verify.sh'; then
  echo "FAIL: cây công khai chứa nội dung thuộc phạm vi riêng tư" >&2
  exit 1
fi
# Kiểm âm: chèn thử một dòng vi phạm vào file tạm, quét phải bắt đúng;
# file tạm bị xoá ngay, cây công khai không đổi.
NEG_TMP="$(mktemp)"
printf 'noi dung thu nghiem: com%s\n' 'mercial' >"$NEG_TMP"
if ! grep -qiE -e "$PRIVATE_PATTERN" "$NEG_TMP"; then
  rm -f "$NEG_TMP"
  echo "FAIL: kiểm âm quét nội dung riêng tư không bắt được dòng chèn thử" >&2
  exit 1
fi
rm -f "$NEG_TMP"
echo "ok: cây công khai không chứa nội dung thuộc phạm vi riêng tư (kiểm âm bắt đúng dòng chèn thử)"
# Quy ước tên: hiển thị sản phẩm viết hoa SDWANLITE; dạng thường sdwanlite
# chỉ dành cho tên kỹ thuật (repo/crate/binary/lệnh/đường dẫn/chuỗi giao
# thức). Tài liệu hiển thị và console UI không được còn dạng thường.
if grep -RIn --exclude-dir=target --exclude-dir=screenshots \
  -e 'sdwanlite' README.md CHANGELOG.md assets docs \
  crates/controller/src/console.html; then
  echo "FAIL: tên hiển thị phải viết hoa SDWANLITE (dạng thường chỉ cho tên kỹ thuật)" >&2
  exit 1
fi
echo "ok: tên hiển thị SDWANLITE viết hoa, dạng thường chỉ còn ở tên kỹ thuật"

echo "== 8/9 nhất quán phiên bản + ngân sách dung lượng"
VERSION="$(sed -n '/^\[workspace\.package\]/,/^\[/ s/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
if [ -z "$VERSION" ]; then
  echo "FAIL: không đọc được version trong [workspace.package] của Cargo.toml" >&2
  exit 1
fi
# Mọi crate phải lấy version từ workspace, không ghi cứng lệch nhau.
if grep -RInE '^version = "' crates/*/Cargo.toml; then
  echo "FAIL: crate ghi cứng version thay vì version.workspace = true" >&2
  exit 1
fi
if ! grep -qF "## [$VERSION]" CHANGELOG.md; then
  echo "FAIL: CHANGELOG.md thiếu mục ## [$VERSION]" >&2
  exit 1
fi
# Badge phiên bản ở đầu README phải đúng vị trí và đúng số, không chỉ
# xuất hiện đâu đó trong file.
if ! grep -qF "<strong>Phiên bản $VERSION — lab preview</strong>" README.md; then
  echo "FAIL: README.md thiếu badge <strong>Phiên bản $VERSION — lab preview</strong>" >&2
  exit 1
fi
# Console không ghi cứng phiên bản: badge/footer lấy từ /api/status lúc
# chạy, nên mọi số dạng x.y.z trong console.html đều là ghi cứng lệch tiềm ẩn.
if grep -nE '[0-9]+\.[0-9]+\.[0-9]+' crates/controller/src/console.html; then
  echo "FAIL: console.html ghi cứng số phiên bản; phải lấy từ /api/status" >&2
  exit 1
fi
echo "ok: phiên bản $VERSION khớp Cargo.toml, CHANGELOG.md, badge README.md; console.html không ghi cứng"
# Ngân sách dung lượng binary release+strip: vượt là FAIL. Kiểm âm bằng
# file tạm lớn hơn ngân sách, checker phải bắt đúng rồi xoá file tạm.
bash scripts/size-budget.sh
NEG_TMP="$(mktemp)"
head -c 3000000 /dev/zero >"$NEG_TMP"
if bash scripts/size-budget.sh check "$NEG_TMP" 1560000 >/dev/null 2>&1; then
  rm -f "$NEG_TMP"
  echo "FAIL: kiểm âm ngân sách dung lượng không bắt được file vượt ngân sách" >&2
  exit 1
fi
rm -f "$NEG_TMP"
echo "ok: ngân sách dung lượng (kiểm âm bắt đúng file vượt ngân sách)"
# SBOM phải khớp Cargo.lock (dependency đổi mà SBOM cũ là FAIL).
bash scripts/sbom.sh --check

echo "== 9/9 lab đầu-cuối + gói tự host"
bash scripts/selfhost-check.sh
bash scripts/lab-test.sh

echo "VERIFY PASS (9/9)"
