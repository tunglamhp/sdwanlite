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
# Lấy gói mới để thử các ca từ chối bằng file.
$EDGE fetch-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" >"$TMP/bundle2.txt"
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
OUT="$($EDGE apply-config 127.0.0.1:$CTRL_PORT "$PIN" hub edge-1 "$TMP/hub.cert" "$TMP/hub.key" "$PUBKEY" "$STATE" "$TMP/wg.key")"
V3="$(awk '/^version/{print $2}' "$STATE/current.bundle")"
test "$V3" -gt "$V2"
OUT="$($EDGE rollback "$STATE" hub edge-1 "$PUBKEY" "$TMP/wg.key")"
test "$OUT" = "OK rolled-back version $V1"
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

# --- Console lab có đăng nhập/phân quyền ---
# Khoá dò mật khẩu rút còn 3 giây cho lab; mặc định vận hành là 300 giây.
SDWAN_LOCK_SECS=3 ./target/debug/sdwan-controller console "$STORE" "127.0.0.1:$CONSOLE_PORT" >"$TMP/console.log" 2>&1 &
CONSOLE_PID=$!
CONSOLE_PORT="$CONSOLE_PORT" STORE="$STORE" CONSOLE_LOG="$TMP/console.log" python3 - <<'PYEOF'
import http.client, json, os, re, socket, stat, time

PORT = int(os.environ["CONSOLE_PORT"])
STORE = os.environ["STORE"]
LOG = os.environ["CONSOLE_LOG"]
PW_ADMIN = "lab-admin-pass-123"
PW_ADMIN_NEW = "lab-admin-pass-456"
PW_VIEWER = "lab-viewer-pass-123"

def req(method, path, body=None, cookie=None, csrf=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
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
assert status == 200 and "DEMO" in html and "Đăng nhập" in html, "HTML thiếu DEMO/đăng nhập"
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
assert "Secure" not in cookie_raw, "HTTP localhost không được gắn Secure"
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

# Sau reverse proxy TLS (X-Forwarded-Proto: https) cookie mang Secure.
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
    with socket.create_connection(("127.0.0.1", PORT), timeout=5) as sk:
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

# Phiên hết hạn: console thứ hai cùng sổ, TTL phiên 2 giây cho lab.
SDWAN_SESSION_TTL_SECS=2 ./target/debug/sdwan-controller console "$STORE" "127.0.0.1:$CONSOLE2_PORT" >"$TMP/console2.log" 2>&1 &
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
                                 {"username": "admin", "password": "lab-admin-pass-456"})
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
echo "LAB PASS"
