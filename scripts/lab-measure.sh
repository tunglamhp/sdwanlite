#!/usr/bin/env bash
# Đo failover/QoS lab lặp lại được (loopback, không chạm mạng thật).
# Chạy đầy đủ ~2 phút; --quick chạy rút gọn 1 lần mỗi ca.
set -euo pipefail
cd "$(dirname "$0")/.."
nice -n 10 env CARGO_BUILD_JOBS=2 cargo run -q -p sdwan-edge --bin lab-measure -- "$@"
