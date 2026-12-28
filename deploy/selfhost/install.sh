#!/usr/bin/env bash
# Cài gói self-host lab SDWANLITE (controller + console + edge) bằng systemd.
# Không dùng dịch vụ ngoài, không tải gì từ mạng: binary lấy từ bản build
# tại chỗ (target/release) hoặc --bin-dir do người vận hành chỉ định.
#
#   sudo bash deploy/selfhost/install.sh [--bin-dir DIR] [--enable]
#   bash deploy/selfhost/install.sh --stage DIR [--bin-dir DIR]   # dàn thử, không cần root
#   sudo bash deploy/selfhost/install.sh --uninstall             # gỡ unit/binary, GIỮ state + env thật
#
# Mặc định chỉ cài file, không tự bật/chạy dịch vụ. --enable mới
# systemctl enable --now controller+console (edge timer bật thủ công sau
# khi enroll xong, xem README.md cùng thư mục).
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"
BIN_DIR="$ROOT/target/release"
STAGE=""
ENABLE=0
UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --stage) STAGE="$2"; shift 2 ;;
    --enable) ENABLE=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    *) echo "tham số lạ: $1" >&2; exit 2 ;;
  esac
done
PREFIX="${STAGE}"
OPT="$PREFIX/opt/sdwanlite/bin"
ETC="$PREFIX/etc/sdwanlite"
UNITS="$PREFIX/etc/systemd/system"
STATE="$PREFIX/var/lib/sdwanlite"

if [ "$UNINSTALL" = 1 ]; then
  [ -n "$STAGE" ] || [ "$(id -u)" = 0 ] || { echo "cần root để gỡ bản cài thật" >&2; exit 1; }
  if [ -z "$STAGE" ]; then
    systemctl disable --now sdwan-controller sdwan-console sdwan-edge-apply.timer sdwan-edge-echo 2>/dev/null || true
  fi
  rm -f "$UNITS"/sdwan-controller.service "$UNITS"/sdwan-console.service \
        "$UNITS"/sdwan-edge-apply.service "$UNITS"/sdwan-edge-apply.timer \
        "$UNITS"/sdwan-edge-interface.service "$UNITS"/sdwan-edge-echo.service
  rm -rf "$PREFIX/opt/sdwanlite"
  rm -f "$ETC/controller.env.example" "$ETC/edge.env.example"
  [ -n "$STAGE" ] || systemctl daemon-reload
  echo "đã gỡ unit + binary. GIỮ NGUYEN (xoá tay nếu chắc chắn): $STATE, $ETC/controller.env, $ETC/edge.env"
  exit 0
fi

for b in sdwan-controller sdwan-edge; do
  [ -x "$BIN_DIR/$b" ] || { echo "thiếu binary $BIN_DIR/$b — build trước: cargo build --release --workspace" >&2; exit 1; }
done
if [ -z "$STAGE" ]; then
  [ "$(id -u)" = 0 ] || { echo "cần root (sudo) hoặc dùng --stage DIR để dàn thử" >&2; exit 1; }
  # Tách đặc quyền: controller/console một user, edge một user khác;
  # edge không đọc được state controller (khoá ký) và ngược lại.
  for u in sdwanlite-ctrl sdwanlite-edge; do
    id "$u" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$u"
  done
fi

install -d -m 0755 "$OPT" "$UNITS"
install -d -m 0750 "$ETC"
install -d -m 0700 "$STATE/controller" "$STATE/edge" "$STATE/edge/state"
install -m 0755 "$BIN_DIR/sdwan-controller" "$OPT/sdwan-controller"
install -m 0755 "$BIN_DIR/sdwan-edge" "$OPT/sdwan-edge"
for u in sdwan-controller.service sdwan-console.service sdwan-edge-apply.service \
         sdwan-edge-apply.timer sdwan-edge-interface.service \
         sdwan-edge-echo.service; do
  install -m 0644 "deploy/selfhost/systemd/$u" "$UNITS/$u"
done
install -m 0640 deploy/selfhost/controller.env.example "$ETC/controller.env.example"
install -m 0640 deploy/selfhost/edge.env.example "$ETC/edge.env.example"
# Env thật: tạo từ mẫu nếu chưa có, không bao giờ ghi đè bản người vận hành đã sửa.
for e in controller edge; do
  if [ ! -e "$ETC/$e.env" ]; then
    install -m 0600 "deploy/selfhost/$e.env.example" "$ETC/$e.env"
    echo "đã tạo $ETC/$e.env từ mẫu — sửa giá trị REPLACE_* trước khi bật edge"
  else
    echo "giữ nguyên $ETC/$e.env đã có"
  fi
done
if [ -z "$STAGE" ]; then
  chown -R sdwanlite-ctrl:sdwanlite-ctrl "$STATE/controller"
  chown -R sdwanlite-edge:sdwanlite-edge "$STATE/edge"
  chown root:sdwanlite-ctrl "$ETC/controller.env"
  chown root:sdwanlite-edge "$ETC/edge.env"
  chmod 0640 "$ETC/controller.env" "$ETC/edge.env"
  systemctl daemon-reload
  if [ "$ENABLE" = 1 ]; then
    systemctl enable --now sdwan-controller.service sdwan-console.service sdwan-edge-interface.service
    echo "đã bật controller+console. Vân tay/mã thiết lập: journalctl -u sdwan-controller -u sdwan-console"
  else
    echo "chưa bật dịch vụ nào. Bật tay: systemctl enable --now sdwan-controller sdwan-console"
  fi
else
  echo "đã dàn thử vào $STAGE (không chạm systemd/user hệ thống)"
fi
echo "Bước tiếp theo (enroll edge, timer, sao lưu, gỡ): deploy/selfhost/README.md"
