#!/usr/bin/env bash
# Kiểm chứng lab đầu-cuối controller+edge. Không chạm mạng thật.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q -p sdwan-controller -p sdwan-edge
TMP="$(mktemp -d)"
# Cổng động trống thay vì cổng cố định: không flake khi cổng cũ còn bị giữ,
# và trap luôn dọn mọi tiến trình lab kể cả khi kiểm tra thất bại giữa chừng.
free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}
CTRL_PORT="$(free_port)"
CONSOLE_PORT="$(free_port)"
CONSOLE2_PORT="$(free_port)"
cleanup() {
  kill ${CTRL_PID:-} ${CONSOLE_PID:-} ${CONSOLE2_PID:-} 2>/dev/null || true
  wait ${CTRL_PID:-} ${CONSOLE_PID:-} ${CONSOLE2_PID:-} 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
STORE="$TMP/reg.tsv"
./target/debug/sdwan-controller "127.0.0.1:$CTRL_PORT" "$STORE" >"$TMP/ctrl.log" 2>&1 &
CTRL_PID=$!
for _ in $(seq 1 50); do grep -q 'cert-sha256' "$TMP/ctrl.log" && break; sleep 0.2; done
PIN="$(awk '/cert-sha256/{print $2}' "$TMP/ctrl.log")"
test "${#PIN}" = 64
# Phát mã trong lúc controller đang chạy (lỗi đồng bộ cũ phải hết).
CODE1="$(./target/debug/sdwan-controller issue-code "$STORE" hub edge-1)"
CODE2="$(./target/debug/sdwan-controller issue-code "$STORE" branch-a edge-2)"
EDGE="./target/debug/sdwan-edge"
# --help hai binary: thoát 0, có hướng dẫn tự host, không tác dụng phụ.
./target/debug/sdwan-controller --help >"$TMP/controller-help.txt"
grep -q 'issue-code' "$TMP/controller-help.txt"
$EDGE --help >"$TMP/edge-help.txt"
grep -q 'wg-keygen' "$TMP/edge-help.txt"
grep -q 'apply-interface' "$TMP/edge-help.txt"
# Lệnh gõ sai ở controller phải thoát 2, không lặng lẽ chạy máy chủ.
if ./target/debug/sdwan-controller lenh-sai >/dev/null 2>&1; then
  echo "FAIL: controller lệnh sai vẫn thoát 0" >&2; exit 1
fi
# wg-keygen: sinh khoá 0600, in khoá công khai, không ghi đè.
KEYGEN_PUB="$($EDGE wg-keygen "$TMP/keygen.key" 2>/dev/null)"
test "${#KEYGEN_PUB}" = 44
test "$(stat -c %a "$TMP/keygen.key")" = 600
test "$($EDGE wg-pubkey "$TMP/keygen.key")" = "$KEYGEN_PUB"
if $EDGE wg-keygen "$TMP/keygen.key" >/dev/null 2>&1; then
  echo "FAIL: wg-keygen ghi đè khoá đã có" >&2; exit 1
fi
# apply-interface --check trên cấu hình mẫu: đạt, không chạm mạng;
# cấu hình chứa lệnh lạ (PostUp) bị từ chối.
mkdir -p "$TMP/iface-state"
cat >"$TMP/iface-state/wg0.conf" <<'WGCONF'
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.77.0.2/32
ListenPort = 51820
MTU = 1420
[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
AllowedIPs = 10.77.0.1/32, 192.168.50.0/24
Endpoint = 172.16.10.1:51820
PersistentKeepalive = 25
WGCONF
chmod 600 "$TMP/iface-state/wg0.conf"
$EDGE apply-interface "$TMP/iface-state" wg0 --check >"$TMP/iface-check.txt"
grep -q 'kiểm tra đạt' "$TMP/iface-check.txt"
printf 'PostUp = echo hacked\n' >>"$TMP/iface-state/wg0.conf"
if $EDGE apply-interface "$TMP/iface-state" wg0 --check >/dev/null 2>&1; then
  echo "FAIL: apply-interface nhận khoá lạ PostUp" >&2; exit 1
fi
echo AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= >"$TMP/wg.key"
HUBPUB="$($EDGE wg-pubkey "$TMP/wg.key")"
# Khoá sai không được đốt mã đúng.
OUT="$(SDWAN_ENROLL_CODE="$CODE1" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 bad-key "$TMP/hub.cert" "$TMP/hub.key" || true)"
test "$OUT" = "ERR invalid-public-key"
OUT="$(SDWAN_ENROLL_CODE="$CODE1" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$HUBPUB" "$TMP/hub.cert" "$TMP/hub.key" 203.0.113.10:51820)"
test "$OUT" = "OK 10.77.0.1"
OUT="$(SDWAN_ENROLL_CODE="$CODE2" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" branch-a edge-2 AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= "$TMP/br.cert" "$TMP/br.key")"
test "$OUT" = "OK 10.77.0.2"
# Dùng lại mã bị từ chối.
OUT="$(SDWAN_ENROLL_CODE="$CODE1" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$HUBPUB" "$TMP/hub.cert" "$TMP/hub.key" || true)"
test "$OUT" = "ERR invalid-or-expired-code"
# Enroll bị từ chối phải thoát khác 0 để tự động hoá không tưởng thành công.
if SDWAN_ENROLL_CODE=wrong $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$HUBPUB" "$TMP/hub.cert" "$TMP/hub.key" >/dev/null; then
  echo "FAIL: enroll sai mã vẫn thoát 0" >&2
  exit 1
fi
$EDGE wg-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/wg.key" "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/wg.conf"
grep -q 'AllowedIPs = 10.77.0.2/32' "$TMP/wg.conf"
# Giả mạo danh tính: chứng chỉ khác xin PEERS của hub phải bị từ chối.
if $EDGE wg-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/wg.key" "$TMP/fake.cert" "$TMP/fake.key" >"$TMP/fake.conf" 2>/dev/null; then
  echo "FAIL: giả mạo PEERS không bị chặn" >&2
  exit 1
fi
# --- Cảnh báo chủ động: REPORT số đo + lần liên lạc xác thực ---
OUT="$($EDGE report 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" 40 2 25 wan-main)"
test "$OUT" = "OK reported"
OUT="$($EDGE report 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" 30 0 10 wan-backup)"
test "$OUT" = "OK reported"
# Lịch sử đo bền, quyền 0600, đủ jitter/đường.
test "$(stat -c %a "$STORE.history.tsv")" = 600
grep -qP '^hub\tedge-1\twan-main\t40\t25\t2\tedge$' <(cut -f2- "$STORE.history.tsv")
grep -qP '^hub\tedge-1\twan-backup\t30\t10\t0\tedge$' <(cut -f2- "$STORE.history.tsv")
OUT="$($EDGE report 127.0.0.1:$CTRL_PORT "$PIN" branch-a edge-2 "$TMP/br.cert" "$TMP/br.key" 220 5)"
test "$OUT" = "OK reported"
test "$(stat -c %a "$STORE.seen.tsv")" = 600
grep -qP '^branch-a\tedge-2\t[0-9]+\t220\t5\tedge$' "$STORE.seen.tsv"
# Số đo ngoài trần/dạng lạ bị từ chối ở edge, thoát khác 0.
if $EDGE report 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" 10001 0 >/dev/null 2>&1; then
  echo "FAIL: report rtt vượt trần vẫn thoát 0" >&2; exit 1
fi
if $EDGE report 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" 040 0 >/dev/null 2>&1; then
  echo "FAIL: report rtt dạng lạ vẫn thoát 0" >&2; exit 1
fi
# Giả mạo danh tính báo số đo cho hub bị chặn.
if $EDGE report 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/fake.cert" "$TMP/fake.key" 10 0 >/dev/null 2>&1; then
  echo "FAIL: giả mạo REPORT không bị chặn" >&2; exit 1
fi
# --- Đo độc lập từ controller: ECHO nonce qua mTLS, nhãn nguồn riêng ---
OUT="$($EDGE measure 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key")"
echo "$OUT" | grep -q '^OK measured .*samples=10 received=10 source=controller-measured$'
grep -qP '^hub\tedge-1\tcontrol\t[0-9]+\t[0-9]+\t0\tcontroller$' <(cut -f2- "$STORE.history.tsv")
grep -qP '^hub\tedge-1\t[0-9]+\t[0-9]+\t0\tcontroller$' "$STORE.seen.tsv"
# Đo lại ngay bị giới hạn tần suất; giả mạo danh tính đo bị chặn.
OUT="$($EDGE measure 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" || true)"
test "$OUT" = "ERR rate-limited"
if $EDGE measure 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/fake.cert" "$TMP/fake.key" >/dev/null 2>&1; then
  echo "FAIL: giả mạo MEASURE không bị chặn" >&2; exit 1
fi

# Khởi động lại controller: sổ bền, mã chờ còn dùng được, enroll đồng thời.
CODE3="$(./target/debug/sdwan-controller issue-code "$STORE" branch-b edge-3)"
CODE4="$(./target/debug/sdwan-controller issue-code "$STORE" branch-c edge-4)"
kill $CTRL_PID; wait $CTRL_PID 2>/dev/null || true
./target/debug/sdwan-controller 127.0.0.1:$CTRL_PORT "$STORE" >"$TMP/ctrl2.log" 2>&1 &
CTRL_PID=$!
sleep 1
SDWAN_ENROLL_CODE="$CODE3" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" branch-b edge-3 AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM= "$TMP/b.cert" "$TMP/b.key" >"$TMP/o3" &
P3=$!
SDWAN_ENROLL_CODE="$CODE4" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" branch-c edge-4 BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ= "$TMP/c.cert" "$TMP/c.key" >"$TMP/o4" &
P4=$!
wait $P3; wait $P4
grep -q '^OK 10.77.0.' "$TMP/o3"
grep -q '^OK 10.77.0.' "$TMP/o4"
test "$(cat "$TMP/o3")" != "$(cat "$TMP/o4")"

# --- Cấu hình ký số + rollback ---
PUBKEY="$(./target/debug/sdwan-controller signing-pubkey "$STORE")"
test "${#PUBKEY}" = 64
# Khoá riêng ký cấu hình quyền 0600.
test "$(stat -c %a "$STORE.signing.key")" = 600
STATE="$TMP/edge-state"
# Áp cấu hình ký đúng thành công.
OUT="$($EDGE apply-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" "$PUBKEY" "$STATE" "$TMP/wg.key")"
echo "$OUT" | grep -q '^OK applied version '
V1="$(awk '/^version/{print $2}' "$STATE/current.bundle")"
# Gói cũ không mạng site: wg0.conf dạng overlay, quyền 0600, không MTU/DNS.
grep -q 'AllowedIPs = 10.77.0.2/32$' "$STATE/wg0.conf"
if grep -q '^MTU = ' "$STATE/wg0.conf"; then
  echo "FAIL: gói overlay vẫn sinh MTU" >&2; exit 1
fi
test "$(stat -c %a "$STATE/wg0.conf")" = 600
# --- Mạng site: khai LAN/MTU/DNS từng site qua file máy chủ, có audit ---
CTRLBIN="./target/debug/sdwan-controller"
# Khai sai bị từ chối ngay: chồng LAN site khác, CIDR hỏng, MTU/DNS sai,
# LAN chồng overlay.
$CTRLBIN set-site-network "$STORE" hub 192.168.50.0/24 1420 192.168.50.10 >/dev/null
for bad in "branch-x 192.168.50.128/25 - -" "branch-x 192.168.60.1/24 - -" \
           "branch-x 192.168.60.0/24 100 -" "branch-x 192.168.60.0/24 - 0.0.0.0" \
           "branch-x 10.77.9.0/24 - -" "branch-x 127.0.0.0/8 - -"; do
  # shellcheck disable=SC2086
  if $CTRLBIN set-site-network "$STORE" $bad >/dev/null 2>&1; then
    echo "FAIL: khai mạng site sai vẫn được: $bad" >&2; exit 1
  fi
done
$CTRLBIN set-site-network "$STORE" branch-a 192.168.60.0/24 >/dev/null
$CTRLBIN set-site-network "$STORE" branch-b 192.168.70.0/24 1400 - >/dev/null
$CTRLBIN set-site-network "$STORE" branch-c 192.168.80.0/24 - 1.1.1.1 >/dev/null
$CTRLBIN list-site-networks "$STORE" | grep -q '^SITE hub 192.168.50.0/24 1420 192.168.50.10$'
grep -q 'site_network_set' "$STORE.audit.log"
# wg-config qua PEERS nay dựng site-to-site đầy đủ.
$EDGE wg-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/wg.key" "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/wg-site.conf"
grep -q 'Address = 10.77.0.1/32' "$TMP/wg-site.conf"
grep -q '^MTU = 1420$' "$TMP/wg-site.conf"
grep -q '^DNS = 192.168.50.10$' "$TMP/wg-site.conf"
grep -q 'AllowedIPs = 10.77.0.2/32, 192.168.60.0/24' "$TMP/wg-site.conf"
# Lấy gói mới để thử các ca từ chối bằng file.
$EDGE fetch-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/bundle2.txt"
V2="$(awk '/^version/{print $2}' "$TMP/bundle2.txt")"
test "$V2" -gt "$V1"
# Sửa nội dung sau ký bị từ chối, thoát khác 0.
sed 's/10.77.0.2/10.77.0.99/' "$TMP/bundle2.txt" >"$TMP/bundle-tampered.txt"
if $EDGE apply-config-file "$TMP/bundle-tampered.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: gói bị sửa vẫn áp được" >&2; exit 1
fi
grep -q '^SITE branch-a 192.168.60.0/24 - -$' "$TMP/bundle2.txt"
# Sửa LAN trong dòng SITE sau khi ký bị từ chối (chữ ký + render đều chặn).
sed 's|192.168.60.0/24|10.0.0.0/8|' "$TMP/bundle2.txt" >"$TMP/bundle-site-tampered.txt"
if $EDGE apply-config-file "$TMP/bundle-site-tampered.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: gói bị sửa dòng SITE vẫn áp được" >&2; exit 1
fi
if $EDGE render-config-file "$TMP/bundle-site-tampered.txt" hub edge-1 "$PUBKEY" "$TMP/wg.key" >/dev/null 2>&1; then
  echo "FAIL: render gói bị sửa dòng SITE vẫn được" >&2; exit 1
fi
$EDGE render-config-file "$TMP/bundle2.txt" hub edge-1 "$PUBKEY" "$TMP/wg.key" >"$TMP/rendered2.conf"
grep -q 'AllowedIPs = 10.77.0.2/32, 192.168.60.0/24' "$TMP/rendered2.conf"
# Khoá ghim sai bị từ chối.
WRONGKEY="$(printf 'ab%.0s' $(seq 32))"
if $EDGE apply-config-file "$TMP/bundle2.txt" hub edge-1 "$WRONGKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: khoá ghim sai vẫn áp được" >&2; exit 1
fi
# Health-check thất bại: tự rollback về bản trước, thoát khác 0.
if SDWAN_HEALTH_FAIL=1 $EDGE apply-config-file "$TMP/bundle2.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>"$TMP/health.err"; then
  echo "FAIL: health-check thất bại vẫn thoát 0" >&2; exit 1
fi
grep -q 'rollback' "$TMP/health.err"
test "$(awk '/^version/{print $2}' "$STATE/current.bundle")" = "$V1"
# Health fail giữ nguyên wg0.conf đang chạy (vẫn overlay, chưa có MTU).
if grep -q '^MTU = ' "$STATE/wg0.conf"; then
  echo "FAIL: health fail vẫn ghi wg0.conf mới" >&2; exit 1
fi
# Hạ cấp/phát lại gói cũ bị từ chối (mốc đã lên V2 dù đã rollback).
if $EDGE apply-config-file "$TMP/bundle2.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: phát lại phiên bản cũ vẫn áp được" >&2; exit 1
fi
# Áp gói mới hơn thành công, rồi rollback thủ công khôi phục bản trước.
OUT="$($EDGE apply-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" "$PUBKEY" "$STATE" "$TMP/wg.key")"
V3="$(awk '/^version/{print $2}' "$STATE/current.bundle")"
test "$V3" -gt "$V2"
# Áp gói site thành công: wg0.conf đầy đủ LAN/MTU/DNS.
grep -q '^MTU = 1420$' "$STATE/wg0.conf"
grep -q '^DNS = 192.168.50.10$' "$STATE/wg0.conf"
grep -q 'AllowedIPs = 10.77.0.2/32, 192.168.60.0/24' "$STATE/wg0.conf"
OUT="$($EDGE rollback "$STATE" hub edge-1 "$PUBKEY" "$TMP/wg.key")"
test "$OUT" = "OK rolled-back version $V1"
# Rollback đưa wg0.conf về bản dựng overlay của gói trước.
if grep -q '^MTU = ' "$STATE/wg0.conf"; then
  echo "FAIL: rollback không đưa wg0.conf về bản trước" >&2; exit 1
fi
test "$(awk '/^version/{print $2}' "$STATE/current.bundle")" = "$V1"
# Phiên bản tăng qua khởi động lại controller.
kill $CTRL_PID; wait $CTRL_PID 2>/dev/null || true
./target/debug/sdwan-controller 127.0.0.1:$CTRL_PORT "$STORE" >"$TMP/ctrl3.log" 2>&1 &
CTRL_PID=$!
sleep 1
grep -q "config-pubkey $PUBKEY" "$TMP/ctrl3.log"
$EDGE fetch-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/bundle4.txt"
V4="$(awk '/^version/{print $2}' "$TMP/bundle4.txt")"
test "$V4" -gt "$V3"

# Hồi quy QC: mốc hỏng fail-closed, trùng trường, nội dung sau END, sai người nhận.
cp "$STATE/highest.version" "$TMP/highest.bak"
echo hong >"$STATE/highest.version"
if $EDGE apply-config-file "$TMP/bundle4.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: mốc hỏng vẫn áp được" >&2; exit 1
fi
cp "$TMP/highest.bak" "$STATE/highest.version"
{ echo "version 999"; cat "$TMP/bundle4.txt"; } >"$TMP/bundle-dup.txt"
if $EDGE apply-config-file "$TMP/bundle-dup.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: trùng trường version vẫn áp được" >&2; exit 1
fi
{ cat "$TMP/bundle4.txt"; echo "PEER x y z 10.77.0.9 -"; } >"$TMP/bundle-after-end.txt"
if $EDGE apply-config-file "$TMP/bundle-after-end.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: nội dung sau END vẫn áp được" >&2; exit 1
fi
if $EDGE apply-config-file "$TMP/bundle4.txt" branch-a edge-2 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: gói sai người nhận vẫn áp được" >&2; exit 1
fi

# Hồi quy crash giữa commit: current cao hơn mốc, gói trung gian bị từ chối.
cp "$STATE/current.bundle" "$TMP/current.bak"
cp "$STATE/highest.version" "$TMP/highest2.bak"
cp "$TMP/bundle4.txt" "$STATE/current.bundle"
echo 1 >"$STATE/highest.version"
touch "$STATE/pending.bundle"
if $EDGE apply-config-file "$TMP/bundle4.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: trạng thái lệch sau crash vẫn hạ cấp được" >&2; exit 1
fi
test ! -e "$STATE/pending.bundle"
cp "$TMP/current.bak" "$STATE/current.bundle"
cp "$TMP/highest2.bak" "$STATE/highest.version"

# --- Phase 2: neo tin cậy, xoay/thu hồi khoá ký, trần gói, đổi danh tính ---
# Neo tin cậy đã ghim bền từ lần áp đầu tiên, quyền 0600.
test -f "$STATE/trust-anchor.tsv"
grep -q "^$PUBKEY[[:space:]]active" "$STATE/trust-anchor.tsv"
test "$(stat -c %a "$STATE/trust-anchor.tsv")" = 600
test "$(stat -c %a "$TMP/hub.key")" = 600
$EDGE trust-status "$STATE" | grep -q "^$PUBKEY active"
# Gói vượt trần 256 KiB bị từ chối trước khi parse.
head -c 300000 /dev/zero >"$TMP/bundle-big.txt"
if $EDGE apply-config-file "$TMP/bundle-big.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: gói vượt trần vẫn áp được" >&2; exit 1
fi
# Lấy gói ký bằng khoá cũ, rồi xoay khoá ký ở controller.
$EDGE fetch-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/bundle5.txt"
./target/debug/sdwan-controller rotate-signing-key "$STORE" >"$TMP/rotate.log"
NEWKEY="$(awk '/new-pubkey/{print $2}' "$TMP/rotate.log")"
test "${#NEWKEY}" = 64
test "$NEWKEY" != "$PUBKEY"
test "$(stat -c %a "$STORE.signing.key")" = 600
test "$(stat -c %a "$STORE.signing.key.prev")" = 600
test -f "$STORE.signing-rotation.txt"
# Tuyên bố xoay khoá giả (sửa khoá mới) bị edge từ chối.
sed "s/$NEWKEY/$WRONGKEY/" "$STORE.signing-rotation.txt" >"$TMP/rotation-fake.txt"
if $EDGE trust-rotate "$STATE" "$TMP/rotation-fake.txt" 2>/dev/null; then
  echo "FAIL: tuyên bố xoay khoá giả vẫn được nhận" >&2; exit 1
fi
# Tuyên bố thật: khoá cũ superseded, khoá mới active.
$EDGE trust-rotate "$STATE" "$STORE.signing-rotation.txt" | grep -q '^OK'
$EDGE trust-status "$STATE" | grep -q "^$PUBKEY superseded"
$EDGE trust-status "$STATE" | grep -q "^$NEWKEY active"
# Gói mới ký bằng khoá cũ bị neo tin cậy từ chối.
if $EDGE apply-config-file "$TMP/bundle5.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: gói ký bằng khoá đã superseded vẫn áp được" >&2; exit 1
fi
# Khởi động lại controller dùng khoá mới; áp gói ký khoá mới thành công.
kill $CTRL_PID; wait $CTRL_PID 2>/dev/null || true
./target/debug/sdwan-controller 127.0.0.1:$CTRL_PORT "$STORE" >"$TMP/ctrl4.log" 2>&1 &
CTRL_PID=$!
sleep 1
grep -q "config-pubkey $NEWKEY" "$TMP/ctrl4.log"
OUT="$($EDGE apply-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" "$NEWKEY" "$STATE" "$TMP/wg.key")"
echo "$OUT" | grep -q '^OK applied version '
# Thu hồi khoá cũ hẳn: rollback bằng khoá cũ cũng bị chặn từ nay.
$EDGE trust-revoke "$STATE" "$PUBKEY" | grep -q '^OK'
$EDGE trust-status "$STATE" | grep -q "^$PUBKEY revoked"
# Không thu hồi được khoá active cuối cùng.
if $EDGE trust-revoke "$STATE" "$NEWKEY" 2>/dev/null; then
  echo "FAIL: thu hồi khoá active cuối cùng vẫn được" >&2; exit 1
fi
# Khai một phần (xoá mạng một site): gói ký vẫn phát nhưng health-check
# ngữ nghĩa từ chối toàn phần, bản đang chạy + wg0.conf giữ nguyên.
CUR_BEFORE="$(awk '/^version/{print $2}' "$STATE/current.bundle")"
WG_BEFORE="$(sha256sum "$STATE/wg0.conf" | awk '{print $1}')"
./target/debug/sdwan-controller clear-site-network "$STORE" branch-c >/dev/null
grep -q 'site_network_clear' "$STORE.audit.log"
$EDGE fetch-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/bundle-partial.txt"
if $EDGE apply-config-file "$TMP/bundle-partial.txt" hub edge-1 "$NEWKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: gói mạng site một phần vẫn áp được" >&2; exit 1
fi
test "$(awk '/^version/{print $2}' "$STATE/current.bundle")" = "$CUR_BEFORE"
test "$(sha256sum "$STATE/wg0.conf" | awk '{print $1}')" = "$WG_BEFORE"
# Khai đủ lại thì áp gói mới thành công.
./target/debug/sdwan-controller set-site-network "$STORE" branch-c 192.168.80.0/24 - 1.1.1.1 >/dev/null
OUT="$($EDGE apply-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" "$NEWKEY" "$STATE" "$TMP/wg.key")"
echo "$OUT" | grep -q '^OK applied version '
grep -q 'AllowedIPs = 10.77.0.2/32, 192.168.60.0/24' "$STATE/wg0.conf"
# Xoay tiếp khi còn .prev bị chặn; purge xong mới xoay được (sổ phụ lab).
STORE2="$TMP/reg2.tsv"
KEY_A="$(./target/debug/sdwan-controller signing-pubkey "$STORE2")"
./target/debug/sdwan-controller rotate-signing-key "$STORE2" >/dev/null
if ./target/debug/sdwan-controller rotate-signing-key "$STORE2" 2>/dev/null; then
  echo "FAIL: xoay khi còn khoá dự phòng vẫn được" >&2; exit 1
fi
# Rollback khoá ký quay về khoá gốc.
./target/debug/sdwan-controller rollback-signing-key "$STORE2" >/dev/null
test "$(./target/debug/sdwan-controller signing-pubkey "$STORE2")" = "$KEY_A"
./target/debug/sdwan-controller purge-previous-signing-key "$STORE2" >/dev/null
test ! -e "$STORE2.signing.key.prev"
# Thu hồi không giữ bản dự phòng.
./target/debug/sdwan-controller revoke-signing-key "$STORE2" >"$TMP/revoke.log"
grep -q 'new-pubkey' "$TMP/revoke.log"
test ! -e "$STORE2.signing.key.prev"
# Hồi quy QC Phase 2: rotate (prev=A, cur=B) rồi revoke khi còn .prev
# (cur=C) phải purge .prev; rollback sau đó bị từ chối và không hồi
# sinh được A hay B.
STORE3="$TMP/reg3.tsv"
KEY3_A="$(./target/debug/sdwan-controller signing-pubkey "$STORE3")"
./target/debug/sdwan-controller rotate-signing-key "$STORE3" >/dev/null
KEY3_B="$(./target/debug/sdwan-controller signing-pubkey "$STORE3")"
test -f "$STORE3.signing.key.prev"
./target/debug/sdwan-controller revoke-signing-key "$STORE3" >"$TMP/revoke3.log"
KEY3_C="$(./target/debug/sdwan-controller signing-pubkey "$STORE3")"
test "$KEY3_C" != "$KEY3_A"
test "$KEY3_C" != "$KEY3_B"
grep -q "^old $KEY3_B\$" "$STORE3.signing-rotation.txt"
grep -q '^kind revoke-old$' "$STORE3.signing-rotation.txt"
test ! -e "$STORE3.signing.key.prev"
if ./target/debug/sdwan-controller rollback-signing-key "$STORE3" 2>/dev/null; then
  echo "FAIL: rollback sau revoke khi từng có .prev vẫn được" >&2; exit 1
fi
test "$(./target/debug/sdwan-controller signing-pubkey "$STORE3")" = "$KEY3_C"
grep -q 'signing_key_revoke' "$STORE3.audit.log"
# Audit fail-closed: audit log không ghi được (là thư mục) thì
# rotate/revoke/recover-admin bị từ chối TRƯỚC khi đổi trạng thái.
STORE4="$TMP/reg4.tsv"
KEY4="$(./target/debug/sdwan-controller signing-pubkey "$STORE4")"
mkdir "$STORE4.audit.log"
if ./target/debug/sdwan-controller rotate-signing-key "$STORE4" 2>/dev/null; then
  echo "FAIL: rotate khi audit không ghi được vẫn được" >&2; exit 1
fi
if ./target/debug/sdwan-controller revoke-signing-key "$STORE4" 2>/dev/null; then
  echo "FAIL: revoke khi audit không ghi được vẫn được" >&2; exit 1
fi
test "$(./target/debug/sdwan-controller signing-pubkey "$STORE4")" = "$KEY4"
test ! -e "$STORE4.signing.key.prev"
if SDWAN_RECOVERY_PASSWORD=lab-recovery-failclosed-1 ./target/debug/sdwan-controller recover-admin "$STORE4" admin 2>/dev/null; then
  echo "FAIL: recover-admin khi audit không ghi được vẫn được" >&2; exit 1
fi
test ! -e "$STORE4.auth.tsv"
rmdir "$STORE4.audit.log"
# Sổ cụt thiếu #codes/#config-version bị từ chối khi nạp (issue-code);
# file rỗng khởi tạo vẫn hợp lệ.
STORE5="$TMP/reg5.tsv"
printf 'hub\tedge-1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t10.77.0.1\t-\t-\n' >"$STORE5"
if ./target/debug/sdwan-controller issue-code "$STORE5" hub edge-1 2>/dev/null; then
  echo "FAIL: sổ cụt thiếu mục vẫn nạp được" >&2; exit 1
fi
: >"$STORE5"
./target/debug/sdwan-controller issue-code "$STORE5" hub edge-1 >/dev/null
# Đổi danh tính edge bắt buộc mã mới: không mã bị từ chối (đã kiểm ở trên),
# có mã mới thì đổi được và ghi audit identity-changed, rồi đổi lại như cũ.
CODE5="$(./target/debug/sdwan-controller issue-code "$STORE" hub edge-1)"
OUT="$(SDWAN_ENROLL_CODE="$CODE5" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk= "$TMP/hub.cert" "$TMP/hub.key")"
test "$OUT" = "OK 10.77.0.1"
grep -q 'edge_enroll.*identity-changed' "$STORE.audit.log"
CODE6="$(./target/debug/sdwan-controller issue-code "$STORE" hub edge-1)"
OUT="$(SDWAN_ENROLL_CODE="$CODE6" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$HUBPUB" "$TMP/hub.cert" "$TMP/hub.key")"
test "$OUT" = "OK 10.77.0.1"
# Khoá đang thuộc edge khác không đăng ký cho edge mới được; mã không bị đốt.
CODE7="$(./target/debug/sdwan-controller issue-code "$STORE" branch-x edge-9)"
OUT="$(SDWAN_ENROLL_CODE="$CODE7" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" branch-x edge-9 "$HUBPUB" "$TMP/x.cert" "$TMP/x.key" || true)"
test "$OUT" = "ERR identity-in-use"
OUT="$(SDWAN_ENROLL_CODE="$CODE7" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" branch-x edge-9 BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= "$TMP/x.cert" "$TMP/x.key")"
echo "$OUT" | grep -q '^OK 10.77.0.'
# Dò mã đăng ký: 10 lần sai thì khoá tạm cho site/edge đó.
for _ in $(seq 1 10); do
  SDWAN_ENROLL_CODE=wrong-code $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" branch-y edge-10 BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= "$TMP/y.cert" "$TMP/y.key" >/dev/null 2>&1 || true
done
OUT="$(SDWAN_ENROLL_CODE=wrong-code $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" branch-y edge-10 BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= "$TMP/y.cert" "$TMP/y.key" || true)"
test "$OUT" = "ERR too-many-attempts"
# Console HTTP ngoài loopback bị từ chối khởi động.
if timeout 5 ./target/debug/sdwan-controller console "$STORE" "0.0.0.0:$CONSOLE_PORT" --http 2>/dev/null; then
  echo "FAIL: console HTTP ngoài loopback vẫn khởi động" >&2; exit 1
fi

# --- Console lab có đăng nhập/phân quyền ---
# Khoá dò mật khẩu rút còn 3 giây cho lab; mặc định vận hành là 300 giây.
SDWAN_LOCK_SECS=3 ./target/debug/sdwan-controller console "$STORE" "127.0.0.1:$CONSOLE_PORT" >"$TMP/console.log" 2>&1 &
# Chờ vân tay chứng chỉ console in ra và khoá console quyền 0600.
for _ in $(seq 1 50); do grep -q 'console-cert-sha256' "$TMP/console.log" && break; sleep 0.2; done
grep -q 'https://' "$TMP/console.log"
test "$(stat -c %a "$STORE.console.key.der")" = 600
CONSOLE_PID=$!
CONSOLE_PORT="$CONSOLE_PORT" STORE="$STORE" CONSOLE_LOG="$TMP/console.log" python3 - <<'PYEOF'
import hashlib, http.client, json, os, re, socket, ssl, stat, time

PORT = int(os.environ["CONSOLE_PORT"])
STORE = os.environ["STORE"]
LOG = os.environ["CONSOLE_LOG"]
PW_ADMIN = "lab-admin-pass-123"
PW_ADMIN_NEW = "lab-admin-pass-456"
PW_VIEWER = "lab-viewer-pass-123"

TLS_CTX = ssl._create_unverified_context()
def req(method, path, body=None, cookie=None, csrf=None, headers=None):
    conn = http.client.HTTPSConnection("127.0.0.1", PORT, timeout=10, context=TLS_CTX)
    hdrs = {"Accept": "application/json"}
    payload = None
    if body is not None:
        payload = json.dumps(body)
        hdrs["Content-Type"] = "application/json"
    if cookie:
        hdrs["Cookie"] = cookie
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    if headers:
        hdrs.update(headers)
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", "replace")
    out_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    return resp.status, out_headers, raw, data

def session_cookie(headers):
    raw = headers.get("set-cookie", "")
    assert "HttpOnly" in raw and "SameSite=Strict" in raw, f"cookie thiếu cờ: {raw}"
    return raw.split(";")[0], raw

# Chờ console sẵn sàng.
for _ in range(50):
    try:
        status, _, html, _ = req("GET", "/")
        break
    except OSError:
        time.sleep(0.2)
else:
    raise SystemExit("FAIL: console không khởi động")
assert status == 200 and "DỮ LIỆU MẪU" in html and "Đăng nhập" in html, "HTML thiếu nhãn mẫu/đăng nhập"
# Vân tay chứng chỉ TLS thật phải khớp vân tay console máy chủ in ra (ghim).
log_text = open(LOG, encoding="utf-8").read()
m = re.search(r"console-cert-sha256 ([0-9a-f]{64})", log_text)
assert m, "console không in vân tay chứng chỉ"
with socket.create_connection(("127.0.0.1", PORT), timeout=5) as raw:
    with TLS_CTX.wrap_socket(raw, server_hostname="localhost") as tls:
        der = tls.getpeercert(True)
assert hashlib.sha256(der).hexdigest() == m.group(1), "vân tay TLS không khớp bản in"
assert "Chưa có đăng nhập" not in html, "HTML còn cảnh báo cũ chưa đăng nhập"

# Chưa đăng nhập: API dữ liệu bị chặn, /api/me báo cần thiết lập đầu tiên.
assert req("GET", "/api/status")[0] == 401, "chưa đăng nhập vẫn xem được status"
assert req("GET", "/api/users")[0] == 401, "chưa đăng nhập vẫn xem được users"
status, _, _, data = req("GET", "/api/me")
assert status == 200 and data.get("setup_required") is True, f"me chưa báo setup: {data}"

# Mã thiết lập một lần in ở console máy chủ; mã sai bị từ chối.
log_text = open(LOG, encoding="utf-8").read()
m = re.search(r"Ma thiet lap mot lan \(het han sau 60 phut\): ([0-9a-f-]+)", log_text)
assert m, "console máy chủ không in mã thiết lập"
setup_code = m.group(1)
status, _, _, _ = req("POST", "/api/setup",
                      {"code": "sai-ma-0000", "username": "admin", "password": PW_ADMIN})
assert status == 403, f"mã thiết lập sai trả {status}, chờ 403"
status, headers, raw, data = req(
    "POST", "/api/setup",
    {"code": setup_code, "username": "admin", "password": PW_ADMIN})
assert status == 200 and data["role"] == "admin" and data["csrf"], f"setup hỏng: {status} {raw}"
admin_cookie, cookie_raw = session_cookie(headers)
assert "; Secure" in cookie_raw, "TLS phải gắn Secure mặc định"
admin_csrf = data["csrf"]
# Thiết lập lần hai bị chặn; mã đã dùng không dùng lại được.
assert req("POST", "/api/setup",
           {"code": setup_code, "username": "admin2", "password": PW_ADMIN})[0] == 409

# Đã đăng nhập: status thật, không lộ khoá/băm.
status, _, raw, data = req("GET", "/api/status", cookie=admin_cookie)
assert status == 200, f"status sau đăng nhập trả {status}"
sites = {e["site"] for e in data["edges"]}
assert {"hub", "branch-a"} <= sites, f"api/status thiếu site: {sites}"
assert "AAAAAAAA" not in raw and "$argon2" not in raw, "status lộ khoá/băm"
# Cảnh báo chủ động từ số đo thật: hub thông suốt, branch-a suy thoái.
states = {e["site"]: e["state"] for e in data["edges"]}
assert states.get("hub") == "ok", f"hub phải ok: {states}"
assert states.get("branch-a") == "degraded", f"branch-a phải degraded: {states}"
br = [e for e in data["edges"] if e["site"] == "branch-a"][0]
assert br["rtt_ms"] == 220 and br["loss_x10"] == 5, br
# SLA 7 ngày từ lịch sử thật: tỉ lệ kèm mẫu số, tách theo đường.
sla = data["sla"]
assert sla["window_days"] == 7 and sla["retention_days"] == 30, sla
assert sla["history_unreadable"] is False, sla
paths = {(x["site"], x["path"]): x for x in sla["paths"]}
main = paths[("hub", "wan-main")]
assert main["samples"] == 1 and main["ok_samples"] == 1, main
assert main["sla_percent"] == 100.0 and main["avg_jitter_ms"] == 2.5, main
assert paths[("hub", "wan-backup")]["samples"] == 1, paths
assert main["source"] == "edge-reported", main
ctrl = paths[("hub", "control")]
assert ctrl["source"] == "controller-measured" and ctrl["samples"] == 1, ctrl
assert ctrl["avg_loss_percent"] == 0.0, ctrl
bra = paths[("branch-a", "-")]
assert bra["samples"] == 1 and bra["ok_samples"] == 0 and bra["sla_percent"] == 0.0, bra
# Mất kết nối: lùi thời điểm liên lạc của branch-b quá 5 phút trong file
# seen (giả lập lab), API phải báo lost; file seen hỏng -> unknown.
import os, time
seen_path = os.environ["STORE"] + ".seen.tsv"
lines = open(seen_path).read().splitlines()
out = []
for ln in lines:
    f = ln.split("\t")
    if f[0] == "branch-b":
        f[2] = str(int(time.time()) - 301)
    out.append("\t".join(f))
open(seen_path, "w").write("\n".join(out) + "\n")
status, _, raw, data = req("GET", "/api/status", cookie=admin_cookie)
states = {e["site"]: e["state"] for e in data["edges"]}
assert states.get("branch-b") == "lost", f"branch-b phải lost: {states}"
open(seen_path, "w").write("hong\n")
status, _, raw, data = req("GET", "/api/status", cookie=admin_cookie)
states = {e["site"]: e["state"] for e in data["edges"]}
assert states.get("hub") == "unknown", f"seen hỏng phải unknown: {states}"
status, _, raw, data = req("GET", "/api/users", cookie=admin_cookie)
assert status == 200 and [u["username"] for u in data["users"]] == ["admin"], raw
assert "$argon2" not in raw and "password" not in raw, "users lộ băm/mật khẩu"

# Thao tác ghi thiếu CSRF bị chặn; có CSRF tạo được viewer.
status, _, _, _ = req("POST", "/api/users", cookie=admin_cookie,
                      body={"username": "nguoi-xem", "password": PW_VIEWER, "role": "viewer"})
assert status == 403, f"thiếu CSRF trả {status}, chờ 403"
status, _, raw, _ = req("POST", "/api/users", cookie=admin_cookie, csrf=admin_csrf,
                        body={"username": "nguoi-xem", "password": PW_VIEWER, "role": "viewer"})
assert status == 200, f"tạo viewer hỏng: {status} {raw}"

# Sai mật khẩu và tài khoản không tồn tại: cùng mã lỗi, cùng câu lỗi.
s1, _, _, d1 = req("POST", "/api/login", {"username": "nguoi-xem", "password": "sai-mat-khau-dai"})
s2, _, _, d2 = req("POST", "/api/login", {"username": "khong-ton-tai", "password": "sai-mat-khau-dai"})
assert s1 == s2 == 401 and d1["message"] == d2["message"], "lỗi đăng nhập lộ tài khoản tồn tại"

# Viewer chỉ đọc: xem được status, không ghi/quản trị được.
status, headers, _, data = req("POST", "/api/login",
                               {"username": "nguoi-xem", "password": PW_VIEWER})
assert status == 200 and data["role"] == "viewer", f"viewer đăng nhập hỏng: {status}"
viewer_cookie, _ = session_cookie(headers)
viewer_csrf = data["csrf"]
assert req("GET", "/api/status", cookie=viewer_cookie)[0] == 200
assert req("GET", "/api/users", cookie=viewer_cookie)[0] == 403, "viewer xem được users"
status, _, _, _ = req("POST", "/api/users", cookie=viewer_cookie, csrf=viewer_csrf,
                      body={"username": "ke-xau", "password": PW_VIEWER, "role": "admin"})
assert status == 403, f"viewer ghi được, trả {status}"

# Origin lạ bị chặn; phương thức sai 405; đường lạ 404.
status, _, _, _ = req("POST", "/api/login",
                      {"username": "admin", "password": PW_ADMIN},
                      headers={"Origin": "https://evil.example"})
assert status == 403, f"Origin lạ trả {status}, chờ 403"
assert req("POST", "/api/status", {}, cookie=admin_cookie, csrf=admin_csrf)[0] == 405
assert req("GET", "/khong-co", cookie=admin_cookie)[0] == 404

# TLS tích hợp: cookie luôn Secure, kể cả khi client tự gửi X-Forwarded-Proto.
status, headers, _, _ = req("POST", "/api/login",
                            {"username": "admin", "password": PW_ADMIN},
                            headers={"X-Forwarded-Proto": "https"})
assert status == 200 and "; Secure" in headers.get("set-cookie", ""), "thiếu Secure sau TLS"

# Đăng xuất huỷ phiên ngay.
status, _, _, _ = req("POST", "/api/logout", {}, cookie=viewer_cookie, csrf=viewer_csrf)
assert status == 200
assert req("GET", "/api/status", cookie=viewer_cookie)[0] == 401, "đăng xuất xong phiên còn dùng được"

# Đổi mật khẩu huỷ mọi phiên của tài khoản, mật khẩu cũ hết hiệu lực.
status, _, raw, _ = req("POST", "/api/password", cookie=admin_cookie, csrf=admin_csrf,
                        body={"current_password": PW_ADMIN, "new_password": PW_ADMIN_NEW})
assert status == 200, f"đổi mật khẩu hỏng: {status} {raw}"
assert req("GET", "/api/status", cookie=admin_cookie)[0] == 401, "phiên cũ còn sống sau đổi mật khẩu"
assert req("POST", "/api/login", {"username": "admin", "password": PW_ADMIN})[0] == 401
status, headers, _, data = req("POST", "/api/login",
                               {"username": "admin", "password": PW_ADMIN_NEW})
assert status == 200, "mật khẩu mới không đăng nhập được"
admin_cookie, _ = session_cookie(headers)
admin_csrf = data["csrf"]

# Chống dò mật khẩu: 5 lần sai thì khoá tạm, đúng mật khẩu cũng bị 429,
# hết thời gian khoá (lab 3 giây) đăng nhập lại được.
req("POST", "/api/users", cookie=admin_cookie, csrf=admin_csrf,
    body={"username": "khoa-tam", "password": PW_VIEWER, "role": "viewer"})
for i in range(5):
    s, _, _, _ = req("POST", "/api/login",
                     {"username": "khoa-tam", "password": "do-mat-khau-sai"})
    assert s == 401, f"lần sai {i + 1} trả {s}"
s, _, _, _ = req("POST", "/api/login",
                 {"username": "khoa-tam", "password": PW_VIEWER})
assert s == 429, f"đang khoá mà đăng nhập đúng trả {s}, chờ 429"
time.sleep(3.5)
s, _, _, _ = req("POST", "/api/login",
                 {"username": "khoa-tam", "password": PW_VIEWER})
assert s == 200, f"hết khoá vẫn không đăng nhập được: {s}"

# Host lạ khi nghe loopback 403 kèm header bảo mật; Host loopback qua;
# quá 32 dòng header 431.
def raw_req(text):
    with socket.create_connection(("127.0.0.1", PORT), timeout=5) as raw:
        sk = TLS_CTX.wrap_socket(raw, server_hostname="localhost")
        sk.sendall(text.encode())
        chunks = []
        while True:
            chunk = sk.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", "replace")

resp = raw_req("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n")
assert " 403 " in resp.splitlines()[0], f"Host lạ không bị 403: {resp.splitlines()[0]}"
assert "Content-Security-Policy:" in resp and "X-Content-Type-Options: nosniff" in resp
resp = raw_req(f"GET / HTTP/1.1\r\nHost: localhost:{PORT}\r\n\r\n")
assert " 200 " in resp.splitlines()[0], f"Host loopback bị chặn oan: {resp.splitlines()[0]}"
many = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n" + "".join(
    f"X-Test-{i}: 1\r\n" for i in range(32)) + "\r\n"
resp = raw_req(many)
assert " 431 " in resp.splitlines()[0], f"33 header không bị 431: {resp.splitlines()[0]}"

# File tài khoản: Argon2id, quyền 0600, không mật khẩu rõ.
accounts_path = STORE + ".auth.tsv"
accounts_text = open(accounts_path, encoding="utf-8").read()
assert "$argon2id$" in accounts_text, "mật khẩu không băm Argon2id"
for pw in (PW_ADMIN, PW_ADMIN_NEW, PW_VIEWER):
    assert pw not in accounts_text, "mật khẩu rõ trong file tài khoản"
assert stat.S_IMODE(os.stat(accounts_path).st_mode) == 0o600, "file tài khoản không phải 0600"

# Audit log: đủ sự kiện, không mật khẩu/token/mã thiết lập/băm.
audit = open(STORE + ".audit.log", encoding="utf-8").read()
for event in ("setup_admin", "login_ok", "login_fail", "user_create",
              "password_change", "logout"):
    assert event in audit, f"audit thiếu {event}"
for secret in (PW_ADMIN, PW_ADMIN_NEW, PW_VIEWER, setup_code, "$argon2",
               admin_cookie.split("=")[1]):
    assert secret not in audit, "audit log lộ secret"
assert stat.S_IMODE(os.stat(STORE + ".audit.log").st_mode) == 0o600
print("console auth lab ok")
PYEOF
kill $CONSOLE_PID; wait $CONSOLE_PID 2>/dev/null || true
CONSOLE_PID=""

# Khôi phục admin duy nhất qua truy cập file máy chủ, có audit, không lộ mật khẩu.
RECOVER_OUT="$(SDWAN_RECOVERY_PASSWORD='lab-recovered-pass-789' ./target/debug/sdwan-controller recover-admin "$STORE" admin)"
echo "$RECOVER_OUT" | grep -q '^OK'
grep -q 'admin_recovery' "$STORE.audit.log"
if grep -q 'lab-recovered-pass-789' "$STORE.audit.log"; then
  echo "FAIL: audit lộ mật khẩu khôi phục" >&2; exit 1
fi
# Phiên hết hạn: console thứ hai cùng sổ qua HTTP loopback (--http),
# TTL phiên 2 giây cho lab, đăng nhập bằng mật khẩu đã khôi phục.
SDWAN_SESSION_TTL_SECS=2 ./target/debug/sdwan-controller console "$STORE" "127.0.0.1:$CONSOLE2_PORT" --http >"$TMP/console2.log" 2>&1 &
CONSOLE2_PID=$!
CONSOLE2_PORT="$CONSOLE2_PORT" python3 - <<'PYEOF'
import http.client, json, os, time
PORT = int(os.environ["CONSOLE2_PORT"])
def req(method, path, body=None, cookie=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    hdrs = {"Accept": "application/json"}
    payload = None
    if body is not None:
        payload = json.dumps(body)
        hdrs["Content-Type"] = "application/json"
    if cookie:
        hdrs["Cookie"] = cookie
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", "replace")
    headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, headers, raw
for _ in range(50):
    try:
        status, headers, _ = req("POST", "/api/login",
                                 {"username": "admin", "password": "lab-recovered-pass-789"})
        break
    except OSError:
        time.sleep(0.2)
assert status == 200, f"đăng nhập console 2 trả {status}"
cookie = headers["set-cookie"].split(";")[0]
assert req("GET", "/api/status", cookie=cookie)[0] == 200
time.sleep(3)
assert req("GET", "/api/status", cookie=cookie)[0] == 401, "phiên hết hạn vẫn dùng được"
print("console session expiry lab ok")
PYEOF
kill $CONSOLE2_PID; wait $CONSOLE2_PID 2>/dev/null || true
CONSOLE2_PID=""

# --- Sao lưu/khôi phục controller có kiểm chứng ---
# Sao lưu mã hoá khi controller đang chạy (khoá sổ), file 0600, không
# ghi đè, mật khẩu chỉ qua env, nội dung rõ không lộ trong gói.
SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN backup "$STORE" "$TMP/backup.bin" | grep -q '^OK backup-encrypted '
test "$(stat -c %a "$TMP/backup.bin")" = 600
head -1 "$TMP/backup.bin" | grep -q '^SDWANLITE-BACKUP-ENC 2$'
if grep -qP 'hub\tedge-1' "$TMP/backup.bin"; then
  echo "FAIL: gói mã hoá còn lộ nội dung rõ" >&2; exit 1
fi
SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN verify-backup "$TMP/backup.bin" | grep -q '^OK backup-valid .* backup-encrypted$'
# Thiếu mật khẩu / sai mật khẩu / mật khẩu qua stdin.
if $CTRLBIN verify-backup "$TMP/backup.bin" >/dev/null 2>&1; then
  echo "FAIL: verify gói mã hoá không mật khẩu vẫn được" >&2; exit 1
fi
if SDWAN_BACKUP_PASSWORD=LAB-wrong-pass-456 $CTRLBIN verify-backup "$TMP/backup.bin" >/dev/null 2>&1; then
  echo "FAIL: verify gói mã hoá sai mật khẩu vẫn được" >&2; exit 1
fi
printf '%s\n' 'LAB-backup-pass-123' | SDWAN_BACKUP_PASSWORD_STDIN=1 $CTRLBIN verify-backup "$TMP/backup.bin" | grep -q '^OK backup-valid '
if SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN backup "$STORE" "$TMP/backup.bin" >/dev/null 2>&1; then
  echo "FAIL: backup ghi đè file có sẵn" >&2; exit 1
fi
if $CTRLBIN backup "$STORE" "$TMP/backup-nopw.bin" >/dev/null 2>&1; then
  echo "FAIL: backup không mật khẩu vẫn tạo gói" >&2; exit 1
fi
grep -q 'controller_backup.*backup-encrypted' "$STORE.audit.log"
if grep -q 'LAB-backup-pass-123' "$STORE.audit.log"; then
  echo "FAIL: audit lộ mật khẩu sao lưu" >&2; exit 1
fi
# Khôi phục khi controller đang chạy: fail-closed qua khoá đang chạy,
# hướng dẫn rõ, sổ/tài khoản/khoá ký không lệch một byte, audit ghi vết
# bị chặn. (Controller giữ trạng thái bộ nhớ nên ghi đè lúc này là lệch.)
REG_SHA_RUNNING="$(sha256sum "$STORE" | awk '{print $1}')"
AUTH_SHA_RUNNING="$(sha256sum "$STORE.auth.tsv" | awk '{print $1}')"
SIGN_SHA_RUNNING="$(sha256sum "$STORE.signing.key" | awk '{print $1}')"
if SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN restore "$STORE" "$TMP/backup.bin" >"$TMP/restore-running.out" 2>&1; then
  echo "FAIL: restore khi controller đang chạy vẫn được" >&2; exit 1
fi
grep -q 'controller đang chạy' "$TMP/restore-running.out"
grep -q 'dừng controller/console' "$TMP/restore-running.out"
test "$(sha256sum "$STORE" | awk '{print $1}')" = "$REG_SHA_RUNNING"
test "$(sha256sum "$STORE.auth.tsv" | awk '{print $1}')" = "$AUTH_SHA_RUNNING"
test "$(sha256sum "$STORE.signing.key" | awk '{print $1}')" = "$SIGN_SHA_RUNNING"
grep -q 'controller_restore_blocked.*blocked-running' "$STORE.audit.log"
test "$(stat -c %a "$STORE.controller.running.lock")" = 600
echo "restore blocked while controller running lab ok"
# Gói bị sửa một byte: verify + restore đều từ chối, sổ không đổi.
cp "$TMP/backup.bin" "$TMP/backup-tampered.bin"
python3 - "$TMP/backup-tampered.bin" <<'PYEOF'
import sys
path = sys.argv[1]
data = bytearray(open(path, "rb").read())
data[-1] ^= 1
open(path, "wb").write(bytes(data))
PYEOF
chmod 600 "$TMP/backup-tampered.bin"
REG_SHA_BEFORE="$(sha256sum "$STORE" | awk '{print $1}')"
if SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN verify-backup "$TMP/backup-tampered.bin" >/dev/null 2>&1; then
  echo "FAIL: gói bị sửa vẫn verify được" >&2; exit 1
fi
if SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN restore "$STORE" "$TMP/backup-tampered.bin" >/dev/null 2>&1; then
  echo "FAIL: gói bị sửa vẫn restore được" >&2; exit 1
fi
# Gói cụt bị từ chối.
head -c 200 "$TMP/backup.bin" >"$TMP/backup-trunc.bin"; chmod 600 "$TMP/backup-trunc.bin"
if SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN verify-backup "$TMP/backup-trunc.bin" >/dev/null 2>&1; then
  echo "FAIL: gói cụt vẫn verify được" >&2; exit 1
fi
test "$(sha256sum "$STORE" | awk '{print $1}')" = "$REG_SHA_BEFORE"
# Gói quyền rộng hơn 0600 bị từ chối khôi phục.
cp "$TMP/backup.bin" "$TMP/backup-wide.bin"
chmod 644 "$TMP/backup-wide.bin"
if SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN restore "$STORE" "$TMP/backup-wide.bin" >/dev/null 2>&1; then
  echo "FAIL: gói quyền 0644 vẫn restore được" >&2; exit 1
fi
# Hỏng thật: dừng controller, phá sổ, xoá tài khoản/lịch sử/khoá ký,
# chèn rác vào audit; khôi phục phải đưa mọi thành phần về bản sao lưu.
AUTH_SHA="$(sha256sum "$STORE.auth.tsv" | awk '{print $1}')"
HIST_SHA="$(sha256sum "$STORE.history.tsv" | awk '{print $1}')"
SIGN_SHA="$(sha256sum "$STORE.signing.key" | awk '{print $1}')"
kill $CTRL_PID; wait $CTRL_PID 2>/dev/null || true
# Controller đã dừng nhưng console cùng sổ đang chạy: restore vẫn bị
# chặn fail-closed (console giữ tài khoản/phiên trong bộ nhớ), sổ
# không đổi; dừng console xong mới khôi phục được ở bước dưới.
./target/debug/sdwan-controller console "$STORE" "127.0.0.1:$CONSOLE2_PORT" --http >"$TMP/console-restore-block.log" 2>&1 &
CONSOLE2_PID=$!
for _ in $(seq 1 50); do grep -q 'console' "$TMP/console-restore-block.log" && break; sleep 0.2; done
sleep 0.5
if SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN restore "$STORE" "$TMP/backup.bin" >"$TMP/restore-console-running.out" 2>&1; then
  echo "FAIL: restore khi console đang chạy vẫn được" >&2; exit 1
fi
grep -q 'console đang chạy' "$TMP/restore-console-running.out"
test "$(sha256sum "$STORE" | awk '{print $1}')" = "$REG_SHA_BEFORE"
grep -q 'controller_restore_blocked.*blocked-running' "$STORE.audit.log"
kill $CONSOLE2_PID; wait $CONSOLE2_PID 2>/dev/null || true
CONSOLE2_PID=""
echo "restore blocked while console running lab ok"
# Tiến trình bản cũ giả lập: không giữ khoá đang chạy (flock trống)
# nhưng dòng lệnh đúng dạng controller cùng sổ (<addr> <store>) thì
# restore vẫn bị chặn fail-closed qua quét /proc, sổ không đổi.
python3 -c 'import time; time.sleep(30)' "127.0.0.1:$CTRL_PORT" "$STORE" &
LEGACY_PID=$!
sleep 0.5
if SDWAN_BACKUP_PASSWORD='LAB-backup-pass-123' $CTRLBIN restore "$STORE" "$TMP/backup.bin" >"$TMP/restore-legacy.out" 2>&1; then
  echo "FAIL: restore khi tiến trình bản cũ cùng sổ đang chạy vẫn được" >&2; exit 1
fi
grep -q 'bản cũ' "$TMP/restore-legacy.out"
grep -q "pid $LEGACY_PID" "$TMP/restore-legacy.out"
grep -q 'dừng controller/console' "$TMP/restore-legacy.out"
test "$(sha256sum "$STORE" | awk '{print $1}')" = "$REG_SHA_BEFORE"
grep -q 'controller_restore_blocked.*blocked-running' "$STORE.audit.log"
kill $LEGACY_PID; wait $LEGACY_PID 2>/dev/null || true
echo "restore blocked while legacy process running lab ok"
echo hong >"$STORE"
rm "$STORE.auth.tsv" "$STORE.history.tsv" "$STORE.signing.key"
echo "rac-khong-duoc-con" >>"$STORE.audit.log"
SDWAN_BACKUP_PASSWORD=LAB-backup-pass-123 $CTRLBIN restore "$STORE" "$TMP/backup.bin" | grep -q '^OK restored '
test "$(sha256sum "$STORE" | awk '{print $1}')" = "$REG_SHA_BEFORE"
test "$(sha256sum "$STORE.auth.tsv" | awk '{print $1}')" = "$AUTH_SHA"
test "$(sha256sum "$STORE.history.tsv" | awk '{print $1}')" = "$HIST_SHA"
test "$(sha256sum "$STORE.signing.key" | awk '{print $1}')" = "$SIGN_SHA"
test "$(stat -c %a "$STORE.auth.tsv")" = 600
test "$(stat -c %a "$STORE.signing.key")" = 600
grep -q 'controller_restore' "$STORE.audit.log"
if grep -q 'rac-khong-duoc-con' "$STORE.audit.log"; then
  echo "FAIL: audit chưa về bản sao lưu" >&2; exit 1
fi
# Sau khôi phục: controller chạy lại, enroll + report còn chạy.
./target/debug/sdwan-controller 127.0.0.1:$CTRL_PORT "$STORE" >"$TMP/ctrl5.log" 2>&1 &
CTRL_PID=$!
sleep 1
grep -q "cert-sha256 $PIN" "$TMP/ctrl5.log"
CODE8="$($CTRLBIN issue-code "$STORE" branch-z edge-8)"
OUT="$(SDWAN_ENROLL_CODE="$CODE8" $EDGE enroll 127.0.0.1:$CTRL_PORT "$PIN" branch-z edge-8 CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg= "$TMP/z.cert" "$TMP/z.key")"
echo "$OUT" | grep -q '^OK 10.77.0.'
OUT="$($EDGE report 127.0.0.1:$CTRL_PORT "$PIN" branch-z edge-8 "$TMP/z.cert" "$TMP/z.key" 35 1 12 wan-main)"
test "$OUT" = "OK reported"
kill $CTRL_PID; wait $CTRL_PID 2>/dev/null || true
CTRL_PID=""
# Đăng nhập console bằng tài khoản đã khôi phục còn chạy.
./target/debug/sdwan-controller console "$STORE" "127.0.0.1:$CONSOLE2_PORT" --http >"$TMP/console3.log" 2>&1 &
CONSOLE2_PID=$!
CONSOLE2_PORT="$CONSOLE2_PORT" python3 - <<'PYEOF'
import http.client, json, os, time
PORT = int(os.environ["CONSOLE2_PORT"])
for _ in range(50):
    try:
        conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
        conn.request("POST", "/api/login",
                     body=json.dumps({"username": "admin",
                                      "password": "lab-recovered-pass-789"}),
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse(); resp.read(); conn.close()
        break
    except OSError:
        time.sleep(0.2)
assert resp.status == 200, f"đăng nhập sau khôi phục trả {resp.status}"
print("login after restore lab ok")
PYEOF
kill $CONSOLE2_PID; wait $CONSOLE2_PID 2>/dev/null || true
CONSOLE2_PID=""

echo "LAB PASS"
