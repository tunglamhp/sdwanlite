#!/usr/bin/env bash
# Kiểm chứng lab đầu-cuối controller+edge. Không chạm mạng thật.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q -p sdwan-controller -p sdwan-edge
TMP="$(mktemp -d)"
trap 'kill ${CTRL_PID:-} 2>/dev/null || true; rm -rf "$TMP"' EXIT
STORE="$TMP/reg.tsv"
./target/debug/sdwan-controller 127.0.0.1:51822 "$STORE" >"$TMP/ctrl.log" 2>&1 &
CTRL_PID=$!
sleep 1
PIN="$(awk '/cert-sha256/{print $2}' "$TMP/ctrl.log")"
test "${#PIN}" = 64
# Phát mã trong lúc controller đang chạy (lỗi đồng bộ cũ phải hết).
CODE1="$(./target/debug/sdwan-controller issue-code "$STORE" hub edge-1)"
CODE2="$(./target/debug/sdwan-controller issue-code "$STORE" branch-a edge-2)"
EDGE="./target/debug/sdwan-edge"
# Khoá sai không được đốt mã đúng.
OUT="$(SDWAN_ENROLL_CODE="$CODE1" $EDGE enroll 127.0.0.1:51822 "$PIN" hub edge-1 bad-key "$TMP/hub.cert" "$TMP/hub.key" || true)"
test "$OUT" = "ERR invalid-public-key"
OUT="$(SDWAN_ENROLL_CODE="$CODE1" $EDGE enroll 127.0.0.1:51822 "$PIN" hub edge-1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= "$TMP/hub.cert" "$TMP/hub.key" 203.0.113.10:51820)"
test "$OUT" = "OK 10.77.0.1"
OUT="$(SDWAN_ENROLL_CODE="$CODE2" $EDGE enroll 127.0.0.1:51822 "$PIN" branch-a edge-2 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB= "$TMP/br.cert" "$TMP/br.key")"
test "$OUT" = "OK 10.77.0.2"
# Dùng lại mã bị từ chối.
OUT="$(SDWAN_ENROLL_CODE="$CODE1" $EDGE enroll 127.0.0.1:51822 "$PIN" hub edge-1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= "$TMP/hub.cert" "$TMP/hub.key" || true)"
test "$OUT" = "ERR invalid-or-expired-code"
# Enroll bị từ chối phải thoát khác 0 để tự động hoá không tưởng thành công.
if SDWAN_ENROLL_CODE=wrong $EDGE enroll 127.0.0.1:51822 "$PIN" hub edge-1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= "$TMP/hub.cert" "$TMP/hub.key" >/dev/null; then
  echo "FAIL: enroll sai mã vẫn thoát 0" >&2
  exit 1
fi
echo LAB-PRIVATE >"$TMP/wg.key"
$EDGE wg-config 127.0.0.1:51822 "$PIN" hub edge-1 "$TMP/wg.key" "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/wg.conf"
grep -q 'AllowedIPs = 10.77.0.2/32' "$TMP/wg.conf"
# Giả mạo danh tính: chứng chỉ khác xin PEERS của hub phải bị từ chối.
if $EDGE wg-config 127.0.0.1:51822 "$PIN" hub edge-1 "$TMP/wg.key" "$TMP/fake.cert" "$TMP/fake.key" >"$TMP/fake.conf" 2>/dev/null; then
  echo "FAIL: giả mạo PEERS không bị chặn" >&2
  exit 1
fi
# Khởi động lại controller: sổ bền, mã chờ còn dùng được, enroll đồng thời.
CODE3="$(./target/debug/sdwan-controller issue-code "$STORE" branch-b edge-3)"
CODE4="$(./target/debug/sdwan-controller issue-code "$STORE" branch-c edge-4)"
kill $CTRL_PID; wait $CTRL_PID 2>/dev/null || true
./target/debug/sdwan-controller 127.0.0.1:51822 "$STORE" >"$TMP/ctrl2.log" 2>&1 &
CTRL_PID=$!
sleep 1
SDWAN_ENROLL_CODE="$CODE3" $EDGE enroll 127.0.0.1:51822 "$PIN" branch-b edge-3 CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC= "$TMP/b.cert" "$TMP/b.key" >"$TMP/o3" &
P3=$!
SDWAN_ENROLL_CODE="$CODE4" $EDGE enroll 127.0.0.1:51822 "$PIN" branch-c edge-4 DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD= "$TMP/c.cert" "$TMP/c.key" >"$TMP/o4" &
P4=$!
wait $P3; wait $P4
grep -q '^OK 10.77.0.' "$TMP/o3"
grep -q '^OK 10.77.0.' "$TMP/o4"
test "$(cat "$TMP/o3")" != "$(cat "$TMP/o4")"
echo "LAB PASS"
