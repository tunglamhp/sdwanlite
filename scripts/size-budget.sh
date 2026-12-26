#!/usr/bin/env bash
# Ngân sách dung lượng binary release đã strip (ngân sách đặt ở Phase 1
# thu nhỏ 2026-12-26, giữ nguyên qua Phase 2; số đo Phase 2 edge
# 1.500.512 B, controller 1.601.920 B, ngân sách chừa
# khoảng 7% biên — xem docs/LAB-MEASUREMENTS.md).
# Vượt ngân sách là FAIL như lỗi chức năng; không hy sinh bảo mật/dễ dùng
# để nhỏ — muốn nới ngân sách phải ghi lý do + số đo vào docs/ROADMAP.md.
#
# Dùng:
#   bash scripts/size-budget.sh
#     Kiểm target/release/sdwan-edge và sdwan-controller (strip bản sao tạm).
#     Luôn cargo build --release trước khi đo (incremental nên rẻ khi
#     không đổi): thiếu binary thì build mới, binary cũ hơn mã nguồn thì
#     build lại — không đo bản stale rồi tuyên bố đạt ngân sách. Build
#     lỗi hoặc vẫn thiếu binary là FAIL rõ, không bỏ qua im lặng.
#   bash scripts/size-budget.sh check <file> <ngân-sách-byte>
#     Kiểm một file bất kỳ (dùng cho kiểm âm trong verify.sh).
set -euo pipefail
cd "$(dirname "$0")/.."

EDGE_BUDGET=1560000
CONTROLLER_BUDGET=1665000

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

echo "build release để đo dung lượng bản hiện tại (không bỏ qua, không đo bản stale)"
if ! cargo build --release -p sdwan-edge -p sdwan-controller; then
  echo "FAIL: build release lỗi, không kiểm được ngân sách dung lượng" >&2
  exit 1
fi
for bin in sdwan-edge sdwan-controller; do
  if [ ! -x "target/release/$bin" ]; then
    echo "FAIL: vẫn thiếu target/release/$bin sau build, không kiểm được ngân sách" >&2
    exit 1
  fi
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cp target/release/sdwan-edge "$TMP/sdwan-edge"
cp target/release/sdwan-controller "$TMP/sdwan-controller"
strip "$TMP/sdwan-edge" "$TMP/sdwan-controller"
check_file "$TMP/sdwan-edge" "$EDGE_BUDGET"
check_file "$TMP/sdwan-controller" "$CONTROLLER_BUDGET"
