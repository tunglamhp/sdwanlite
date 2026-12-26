#!/usr/bin/env bash
# Ngân sách dung lượng binary release đã strip (Phase 0 baseline 2026-12-26).
# Vượt ngân sách là FAIL như lỗi chức năng; không hy sinh bảo mật/dễ dùng
# để nhỏ — muốn nới ngân sách phải ghi lý do + số đo vào docs/ROADMAP.md.
#
# Dùng:
#   bash scripts/size-budget.sh
#     Kiểm target/release/sdwan-edge và sdwan-controller (strip bản sao tạm).
#     Chưa build release thì báo rõ và bỏ qua; build bằng:
#       cargo build --release -p sdwan-edge -p sdwan-controller
#   bash scripts/size-budget.sh check <file> <ngân-sách-byte>
#     Kiểm một file bất kỳ (dùng cho kiểm âm trong verify.sh).
set -euo pipefail
cd "$(dirname "$0")/.."

EDGE_BUDGET=2500000
CONTROLLER_BUDGET=2750000

check_file() {
  local file="$1" budget="$2" size
  size="$(stat -c %s "$file")"
  if [ "$size" -gt "$budget" ]; then
    echo "FAIL: $file $size byte vượt ngân sách $budget byte" >&2
    return 1
  fi
  echo "ok: $file $size byte <= ngân sách $budget byte"
}

if [ "${1:-}" = "check" ]; then
  check_file "$2" "$3"
  exit 0
fi

missing=0
for bin in sdwan-edge sdwan-controller; do
  if [ ! -x "target/release/$bin" ]; then
    echo "bỏ qua $bin: chưa có binary release (cargo build --release để kiểm ngân sách)"
    missing=1
  fi
done
if [ "$missing" = 1 ]; then
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cp target/release/sdwan-edge "$TMP/sdwan-edge"
cp target/release/sdwan-controller "$TMP/sdwan-controller"
strip "$TMP/sdwan-edge" "$TMP/sdwan-controller"
check_file "$TMP/sdwan-edge" "$EDGE_BUDGET"
check_file "$TMP/sdwan-controller" "$CONTROLLER_BUDGET"
