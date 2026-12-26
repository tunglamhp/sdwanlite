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
echo AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= >"$TMP/wg.key"
HUBPUB="$($EDGE wg-pubkey "$TMP/wg.key")"
# Khoá sai không được đốt mã đúng.
OUT="$(SDWAN_ENROLL_CODE="$CODE1" $EDGE enroll 127.0.0.1:51822 "$PIN" hub edge-1 bad-key "$TMP/hub.cert" "$TMP/hub.key" || true)"
test "$OUT" = "ERR invalid-public-key"
OUT="$(SDWAN_ENROLL_CODE="$CODE1" $EDGE enroll 127.0.0.1:51822 "$PIN" hub edge-1 "$HUBPUB" "$TMP/hub.cert" "$TMP/hub.key" 203.0.113.10:51820)"
test "$OUT" = "OK 10.77.0.1"
OUT="$(SDWAN_ENROLL_CODE="$CODE2" $EDGE enroll 127.0.0.1:51822 "$PIN" branch-a edge-2 AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI= "$TMP/br.cert" "$TMP/br.key")"
test "$OUT" = "OK 10.77.0.2"
# Dùng lại mã bị từ chối.
OUT="$(SDWAN_ENROLL_CODE="$CODE1" $EDGE enroll 127.0.0.1:51822 "$PIN" hub edge-1 "$HUBPUB" "$TMP/hub.cert" "$TMP/hub.key" || true)"
test "$OUT" = "ERR invalid-or-expired-code"
# Enroll bị từ chối phải thoát khác 0 để tự động hoá không tưởng thành công.
if SDWAN_ENROLL_CODE=wrong $EDGE enroll 127.0.0.1:51822 "$PIN" hub edge-1 "$HUBPUB" "$TMP/hub.cert" "$TMP/hub.key" >/dev/null; then
  echo "FAIL: enroll sai mã vẫn thoát 0" >&2
  exit 1
fi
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
SDWAN_ENROLL_CODE="$CODE3" $EDGE enroll 127.0.0.1:51822 "$PIN" branch-b edge-3 AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM= "$TMP/b.cert" "$TMP/b.key" >"$TMP/o3" &
P3=$!
SDWAN_ENROLL_CODE="$CODE4" $EDGE enroll 127.0.0.1:51822 "$PIN" branch-c edge-4 BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ= "$TMP/c.cert" "$TMP/c.key" >"$TMP/o4" &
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
OUT="$($EDGE apply-config 127.0.0.1:51822 "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" "$PUBKEY" "$STATE" "$TMP/wg.key")"
echo "$OUT" | grep -q '^OK applied version '
V1="$(awk '/^version/{print $2}' "$STATE/current.bundle")"
# Lấy gói mới để thử các ca từ chối bằng file.
$EDGE fetch-config 127.0.0.1:51822 "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/bundle2.txt"
V2="$(awk '/^version/{print $2}' "$TMP/bundle2.txt")"
test "$V2" -gt "$V1"
# Sửa nội dung sau ký bị từ chối, thoát khác 0.
sed 's/10.77.0.2/10.77.0.99/' "$TMP/bundle2.txt" >"$TMP/bundle-tampered.txt"
if $EDGE apply-config-file "$TMP/bundle-tampered.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: gói bị sửa vẫn áp được" >&2; exit 1
fi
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
# Hạ cấp/phát lại gói cũ bị từ chối (mốc đã lên V2 dù đã rollback).
if $EDGE apply-config-file "$TMP/bundle2.txt" hub edge-1 "$PUBKEY" "$STATE" "$TMP/wg.key" 2>/dev/null; then
  echo "FAIL: phát lại phiên bản cũ vẫn áp được" >&2; exit 1
fi
# Áp gói mới hơn thành công, rồi rollback thủ công khôi phục bản trước.
OUT="$($EDGE apply-config 127.0.0.1:51822 "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" "$PUBKEY" "$STATE" "$TMP/wg.key")"
V3="$(awk '/^version/{print $2}' "$STATE/current.bundle")"
test "$V3" -gt "$V2"
OUT="$($EDGE rollback "$STATE" hub edge-1 "$PUBKEY" "$TMP/wg.key")"
test "$OUT" = "OK rolled-back version $V1"
test "$(awk '/^version/{print $2}' "$STATE/current.bundle")" = "$V1"
# Phiên bản tăng qua khởi động lại controller.
kill $CTRL_PID; wait $CTRL_PID 2>/dev/null || true
./target/debug/sdwan-controller 127.0.0.1:51822 "$STORE" >"$TMP/ctrl3.log" 2>&1 &
CTRL_PID=$!
sleep 1
grep -q "config-pubkey $PUBKEY" "$TMP/ctrl3.log"
$EDGE fetch-config 127.0.0.1:51822 "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/bundle4.txt"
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

# --- Console lab chỉ đọc ---
./target/debug/sdwan-controller console "$STORE" 127.0.0.1:51823 >"$TMP/console.log" 2>&1 &
CONSOLE_PID=$!
# Dọn console kể cả khi kiểm tra phía dưới thất bại, tránh giữ cổng 51823.
trap 'kill $CONSOLE_PID 2>/dev/null || true' EXIT
sleep 1
python3 - <<'PYEOF'
import urllib.request, urllib.error, json, sys
def get(path):
    with urllib.request.urlopen("http://127.0.0.1:51823" + path, timeout=5) as r:
        return r.status, r.read().decode("utf-8")
status, html = get("/")
assert status == 200 and "DEMO" in html and "Chưa có đăng nhập" in html, "console HTML thiếu nhãn/cảnh báo"
status, body = get("/api/status")
data = json.loads(body)
sites = {e["site"] for e in data["edges"]}
assert {"hub", "branch-a"} <= sites, f"api/status thiếu site đã đăng ký: {sites}"
assert "AAAAAAAA" not in body, "api/status lộ khoá công khai"
# Chỉ đọc: POST phải bị từ chối 405.
req = urllib.request.Request("http://127.0.0.1:51823/api/status", data=b"x", method="POST")
try:
    urllib.request.urlopen(req, timeout=5)
    sys.exit("FAIL: console nhận POST")
except urllib.error.HTTPError as e:
    assert e.code == 405, f"POST trả {e.code}, chờ 405"
# Đường lạ 404.
try:
    get("/khong-co")
    sys.exit("FAIL: console trả 200 cho đường lạ")
except urllib.error.HTTPError as e:
    assert e.code == 404, f"đường lạ trả {e.code}, chờ 404"
# Host lạ khi nghe loopback phải bị 403 (chống DNS rebinding), Host
# loopback qua được; quá 32 dòng header phải bị 431, không xử lý tiếp.
import socket
def raw(req):
    with socket.create_connection(("127.0.0.1", 51823), timeout=5) as sk:
        sk.sendall(req.encode())
        chunks = []
        while True:
            chunk = sk.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", "replace")
resp = raw("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n")
assert " 403 " in resp.splitlines()[0], f"Host lạ không bị 403: {resp.splitlines()[0]}"
assert "Content-Security-Policy:" in resp and "X-Content-Type-Options: nosniff" in resp, "403 thiếu header bảo mật"
resp = raw("GET / HTTP/1.1\r\nHost: localhost:51823\r\n\r\n")
assert " 200 " in resp.splitlines()[0], f"Host loopback bị chặn oan: {resp.splitlines()[0]}"
many = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n" + "".join(
    f"X-Test-{i}: 1\r\n" for i in range(32)) + "\r\n"
resp = raw(many)
assert " 431 " in resp.splitlines()[0], f"33 header không bị 431: {resp.splitlines()[0]}"
print("console lab ok")
PYEOF
kill $CONSOLE_PID; wait $CONSOLE_PID 2>/dev/null || true
echo "LAB PASS"
