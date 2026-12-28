#!/bin/sh
# SDWANLITE Phase 4 netns lab runner.
#
# Everything runs inside `unshare -rn` (unprivileged user + network
# namespace): no sudo, no host interface/route/rule is touched, and all lab
# netns/veth/WireGuard/NAT/tc state vanishes when the process exits.
# Safe to run on a production-adjacent host; it cannot reach the real LAN.
#
# The lab exercises the product binaries end to end (controller issues a
# signed SITE bundle, edges apply + render wg0.conf, qos-script + health),
# so the release binaries are built here, before unshare, if missing.
# A negative guard check also runs here: invoking lab-netns.py directly,
# outside unshare, must be refused by its uid_map guard.
set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$DIR/.." && pwd)
EDGE_BIN=${SDWAN_EDGE_BIN:-"$ROOT/target/release/sdwan-edge"}
CONTROLLER_BIN=${SDWAN_CONTROLLER_BIN:-"$ROOT/target/release/sdwan-controller"}

for tool in unshare nsenter ip tc nft ping python3; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "lab-netns: missing required tool: $tool" >&2
        exit 2
    }
done

if [ ! -x "$EDGE_BIN" ] || [ ! -x "$CONTROLLER_BIN" ] \
    || [ "$ROOT/crates/core/src/lib.rs" -nt "$EDGE_BIN" ] \
    || [ "$ROOT/crates/edge/src/main.rs" -nt "$EDGE_BIN" ] \
    || [ "$ROOT/crates/edge/src/selfhost.rs" -nt "$EDGE_BIN" ] \
    || [ "$ROOT/crates/core/src/lib.rs" -nt "$CONTROLLER_BIN" ] \
    || [ "$ROOT/crates/controller/src/main.rs" -nt "$CONTROLLER_BIN" ]; then
    echo "lab-netns: building release sdwan-edge + sdwan-controller (missing or stale)"
    (cd "$ROOT" && CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} \
        timeout 900 nice -n 10 cargo build --release -p sdwan-edge -p sdwan-controller)
fi
[ -x "$EDGE_BIN" ] && [ -x "$CONTROLLER_BIN" ] || {
    echo "lab-netns: release binary still missing: $EDGE_BIN / $CONTROLLER_BIN" >&2
    exit 2
}
export SDWAN_EDGE_BIN="$EDGE_BIN"
export SDWAN_CONTROLLER_BIN="$CONTROLLER_BIN"
echo "lab-netns: product binaries: edge=$EDGE_BIN controller=$CONTROLLER_BIN"

# Negative guard check: direct run outside unshare must be refused
# (rc=2 + REFUSING) for a helper subcommand too, not just the
# orchestrator. wg-get is read-only, so even a broken guard could not
# change host state during this check.
set +e
guard_out=$(python3 "$DIR/lab-netns.py" wg-get wg0 2>&1)
guard_rc=$?
set -e
case "$guard_out" in
    *REFUSING*) guard_refused=1 ;;
    *) guard_refused=0 ;;
esac
if [ "$guard_rc" -ne 2 ] || [ "$guard_refused" -ne 1 ]; then
    echo "[FAIL] guard: direct run outside unshare was not refused" \
        "(rc=$guard_rc out=$guard_out)" >&2
    exit 1
fi
echo "[PASS] guard: direct run outside unshare refused (rc=2): $guard_out"

# nice + hard timeout: one bounded, low-priority job on the lab host.
exec timeout 240 nice -n 10 unshare -rn python3 "$DIR/lab-netns.py" "$@"
