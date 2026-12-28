#!/usr/bin/env bash
# Kiểm gói self-host lab (deploy/selfhost): đủ file, unit có hardening,
# env mẫu chỉ placeholder/loopback/RFC 5737, không mẫu khoá riêng,
# dàn thử --stage + gỡ --uninstall giữ state. Không chạm systemd thật.
set -euo pipefail
cd "$(dirname "$0")/.."
D=deploy/selfhost
fail() { echo "FAIL: $1" >&2; exit 1; }

for f in install.sh README.md controller.env.example edge.env.example \
         systemd/sdwan-controller.service systemd/sdwan-console.service \
         systemd/sdwan-edge-apply.service systemd/sdwan-edge-apply.timer \
         systemd/sdwan-edge-interface.service systemd/sdwan-edge-echo.service; do
  [ -f "$D/$f" ] || fail "thiếu $D/$f"
done
bash -n "$D/install.sh"

# Mọi unit chạy tiến trình phải có hardening tối thiểu + user riêng.
for u in sdwan-controller sdwan-console; do
  grep -qF 'User=sdwanlite-ctrl' "$D/systemd/$u.service" || fail "$u phải chạy user controller riêng"
done
for u in sdwan-edge-apply sdwan-edge-echo; do
  grep -qF 'User=sdwanlite-edge' "$D/systemd/$u.service" || fail "$u phải chạy user edge riêng"
done
for u in sdwan-controller sdwan-console sdwan-edge-apply sdwan-edge-echo; do
  for k in 'NoNewPrivileges=true' 'ProtectSystem=strict' \
           'PrivateTmp=true' 'CapabilityBoundingSet=' 'UMask=0077'; do
    grep -qF -- "$k" "$D/systemd/$u.service" || fail "$u.service thiếu $k"
  done
done
grep -qF 'OnUnitActiveSec=5min' "$D/systemd/sdwan-edge-apply.timer" || fail "timer thiếu chu kỳ"
# Unit interface: root nhưng chỉ CAP_NET_ADMIN, kích hoạt sau apply-config.
for k in 'CapabilityBoundingSet=CAP_NET_ADMIN' 'NoNewPrivileges=true' \
         'ProtectSystem=strict' 'apply-interface' '--verify-bundle' 'ConditionPathExists'; do
  grep -qF -- "$k" "$D/systemd/sdwan-edge-interface.service" || fail "edge-interface thiếu $k"
done
grep -qF 'OnSuccess=sdwan-edge-interface.service' "$D/systemd/sdwan-edge-apply.service" \
  || fail "edge-apply chưa kích hoạt interface sau khi áp cấu hình"
# Mặc định loopback; địa chỉ minh hoạ duy nhất ngoài loopback là RFC 5737.
grep -qF 'CONTROLLER_ADDR=127.0.0.1:51822' "$D/controller.env.example" || fail "controller mặc định không loopback"
grep -qF 'CONSOLE_ADDR=127.0.0.1:51823' "$D/controller.env.example" || fail "console mặc định không loopback"
if grep -hE '^[A-Z_]+=' "$D"/*.env.example | grep -vE '127\.0\.0\.1|192\.0\.2\.|REPLACE_|=(branch-a|edge-1)$'; then
  fail "env mẫu chứa giá trị ngoài placeholder/loopback/RFC 5737"
fi
# Mã đăng ký một lần không được nằm trong env/unit (chỉ dùng lúc enroll;
# README hướng dẫn lệnh enroll thủ công là hợp lệ).
if grep -RIn 'ENROLL_CODE' "$D"/*.env.example "$D"/systemd; then fail "mã enroll bị ghi bền trong env/unit"; fi

# Quét mẫu khoá riêng trong gói; kiểm âm bằng file tạm phải bắt đúng.
KEY_PATTERN="$(printf 'BEGIN (RSA |EC |OPENSSH )?PRIVATE %s' 'KEY')"
scan_keys() { grep -RInE -e "$KEY_PATTERN" "$1"; }
if scan_keys "$D"; then fail "nghi khoá riêng trong gói self-host"; fi
NEG="$(mktemp)"; printf -- '-----BEGIN RSA PRIVATE %s-----\n' 'KEY' >"$NEG"
scan_keys "$NEG" >/dev/null || { rm -f "$NEG"; fail "kiểm âm quét khoá riêng không bắt được dòng chèn thử"; }
rm -f "$NEG"

# Dàn thử + gỡ: binary giả lập tối thiểu để kiểm đường cài/quyền/giữ state.
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"
for b in sdwan-controller sdwan-edge; do printf '#!/bin/sh\nexit 0\n' >"$TMP/bin/$b"; chmod +x "$TMP/bin/$b"; done
bash "$D/install.sh" --stage "$TMP/stage" --bin-dir "$TMP/bin" >/dev/null
[ -x "$TMP/stage/opt/sdwanlite/bin/sdwan-controller" ] || fail "stage thiếu controller"
[ -f "$TMP/stage/etc/systemd/system/sdwan-edge-apply.timer" ] || fail "stage thiếu timer"
[ "$(stat -c %a "$TMP/stage/etc/sdwanlite/edge.env")" = 600 ] || fail "edge.env dàn thử không phải 600"
[ "$(stat -c %a "$TMP/stage/var/lib/sdwanlite/controller")" = 700 ] || fail "state controller không phải 700"
# Cài lại không ghi đè env người vận hành đã sửa.
printf 'CONTROLLER=192.0.2.99:51822\n' >>"$TMP/stage/etc/sdwanlite/edge.env"
bash "$D/install.sh" --stage "$TMP/stage" --bin-dir "$TMP/bin" >/dev/null
grep -qF '192.0.2.99' "$TMP/stage/etc/sdwanlite/edge.env" || fail "cài lại ghi đè env đã sửa"
bash "$D/install.sh" --stage "$TMP/stage" --uninstall >/dev/null
[ ! -e "$TMP/stage/opt/sdwanlite" ] || fail "gỡ xong vẫn còn binary"
[ -d "$TMP/stage/var/lib/sdwanlite/controller" ] || fail "gỡ làm mất state"
[ -f "$TMP/stage/etc/sdwanlite/edge.env" ] || fail "gỡ làm mất env thật"

if command -v systemd-analyze >/dev/null 2>&1; then
  # --root dàn thử thiếu unit hệ thống nền nên verify trực tiếp bản sao
  # unit đã trỏ đường dẫn vào cây dàn thử (binary giả lập thực thi được).
  bash "$D/install.sh" --stage "$TMP/stage2" --bin-dir "$TMP/bin" >/dev/null
  mkdir -p "$TMP/units"
  for u in "$D"/systemd/*; do
    sed -e "s|/opt/sdwanlite/bin|$TMP/stage2/opt/sdwanlite/bin|g" \
        -e "s|/etc/sdwanlite|$TMP/stage2/etc/sdwanlite|g" \
        -e "s|/var/lib/sdwanlite|$TMP/stage2/var/lib/sdwanlite|g" \
        "$u" >"$TMP/units/$(basename "$u")"
  done
  systemd-analyze verify "$TMP/units"/* 2>"$TMP/analyze.log" \
    || { cat "$TMP/analyze.log" >&2; fail "systemd-analyze verify không đạt"; }
  if grep -E '^sdwan-' "$TMP/analyze.log"; then fail "systemd-analyze báo lỗi unit SDWANLITE"; fi
  echo "ok: systemd-analyze verify đạt (unit trỏ vào cây dàn thử)"
else
  echo "lưu ý: máy này không có systemd-analyze, bỏ qua bước đó"
fi
echo "SELFHOST CHECK PASS"
