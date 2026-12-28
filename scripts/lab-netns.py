#!/usr/bin/env python3
"""SDWANLITE Phase 4 lab: real kernel netns + WireGuard + tc HTB QoS.

Runs ONLY inside an unprivileged user+net namespace (see lab-netns.sh,
which wraps this in `unshare -rn`). It refuses to run as real root or as a
plain unprivileged user, so it can never touch the host network: every
interface, route, NAT rule and qdisc lives in throwaway network namespaces
owned by the user namespace and disappears when the holders exit.

Topology (all isolated, no host interface is ever touched):

    hub-lan ns            hub ns                  branch ns           branch-lan ns
    192.168.50.10/24 -- 192.168.50.1/24 lan0
                          wg0 10.77.0.1/32 ===== wg0 10.77.0.2/32   (MTU 1420)
                          wan-a 172.16.10.1/30 - wan-a 172.16.10.2/30   (endpoint A)
                          wan-b 172.16.20.1/30 - wan-b 172.16.20.2/30   (endpoint B)
                                                lan0 192.168.60.1/24 -- 192.168.60.10/24

There is no `wg` tool on the lab host, so WireGuard is configured through
the kernel generic-netlink API (WG_CMD_SET_DEVICE / WG_CMD_GET_DEVICE)
with a stdlib socket. Provisioning runs the real product path end to end:
the release controller issues one-time codes, both edges enroll over
mTLS, the admin declares each site network (LAN/MTU/DNS) with
`set-site-network`, the controller signs a config bundle carrying SITE
lines, each edge verifies + health-checks + applies it and renders
`<state>/wg0.conf`; this lab then builds wg0 in each namespace from that
rendered file verbatim (address, MTU, listen port, peer key, AllowedIPs,
endpoint, keepalive, routes from AllowedIPs). Keys are generated in
memory (X25519 via `cryptography`, openssl fallback) and written only to
a 0700 lab temp dir as the edge key files the product requires; the temp
dir (keys, registry, state) is deleted on cleanup, never in the repo.

Proofs, each printed with real measured numbers, exit != 0 on any FAIL:
  1b. independent data-plane lab measurement: UDP echo (300 pkt/direction
     @ 100 pps) between the two LAN host namespaces through the real
     WireGuard overlay, RTT/jitter/loss with sample counts, labelled
     data-plane-lab and kept separate from control-channel numbers;
  1. isolated topology, LAN<->LAN routed ping, ip_forward, NAT masquerade
     (nft, iptables fallback) verified by traffic + rule counters + the
     source address the hub side actually sees;
  2. dual-WAN failover: wan-a down, endpoint moved to wan-b, handshake and
     overlay/LAN ping recover, convergence measured in ms;
  3. product QoS: the exact output of `sdwan-edge qos-script wg0 10`
     (release binary, fwmark filters) applied on wg0 egress, with fwmark
     assigned by nft in the branch namespace (UDP dport 16384 -> mark 10,
     TCP dport 443 -> mark 20, everything else -> mark 30) before wg0
     egress, under saturating bulk UDP: voice RTT/loss with vs without
     QoS at the same 10 Mbit/s bottleneck;
  4. DNS stub on the hub LAN answered through the tunnel from branch LAN;
  5. health via genetlink GET_DEVICE (last-handshake age + rx/tx deltas)
     judged by the real `sdwan-edge health <age> <rx> <tx>` command.

The uid_map guard below applies to EVERY entry point (orchestrator and
every in-namespace helper subcommand alike): real root, a plain
unprivileged user, and an identity-mapped "0 0 1" user namespace are all
refused. Only a mapped unprivileged user namespace (`unshare -rn`, where
inside-uid 0 maps to a non-zero host uid) may run any of this file.

Topology note: the physical scaffolding (veth WAN/LAN links, LAN gateway
addresses, NAT rule, nft fwmark assignment, and the failover endpoint
switch) is still lab scaffolding over netlink/iproute2. Everything that
defines the tunnel itself -- overlay addresses, site LANs, MTU, DNS,
AllowedIPs, endpoint, keys -- comes from the signed bundle the product
issued and the wg0.conf each edge rendered from it, not from hand-built
parameters. The failover endpoint switch is a lab netlink update of the
rendered peer, not a controller re-provision; the lab does not claim
otherwise. QoS and health also run verbatim from the product binary.
"""

import base64
import ipaddress
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

SELF = os.path.abspath(__file__)
PY = sys.executable or "python3"
# Product binary under test (release). lab-netns.sh builds it if missing
# and exports SDWAN_EDGE_BIN; default is the repo layout scripts/../target.
EDGE_BIN = os.environ.get(
    "SDWAN_EDGE_BIN",
    os.path.join(os.path.dirname(os.path.dirname(SELF)),
                 "target", "release", "sdwan-edge"))
CONTROLLER_BIN = os.environ.get(
    "SDWAN_CONTROLLER_BIN",
    os.path.join(os.path.dirname(os.path.dirname(SELF)),
                 "target", "release", "sdwan-controller"))

HUB_WG = "10.77.0.1"
BR_WG = "10.77.0.2"
HUB_LAN_NET = "192.168.50.0/24"
BR_LAN_NET = "192.168.60.0/24"
HUB_LAN_GW = "192.168.50.1"
BR_LAN_GW = "192.168.60.1"
HUB_LAN_HOST = "192.168.50.10"
BR_LAN_HOST = "192.168.60.10"
WAN_A_HUB = "172.16.10.1"
WAN_A_BR = "172.16.10.2"
WAN_B_HUB = "172.16.20.1"
WAN_B_BR = "172.16.20.2"
WG_PORT = 51820
WG_MTU = 1420
VOICE_PORT = 16384
# Independent data-plane lab measurement (section 1b): UDP echo between
# the two LAN host namespaces through the real WireGuard overlay, kept
# separate from control-channel MEASURE numbers and from the QoS voice
# case. Fixed profile so runs are comparable: 300 packets/direction at
# 100 pps, 152-byte payload (12-byte seq/timestamp header + 140 filler).
DATA_PLANE_PORT = 16400
DATA_PLANE_COUNT = 300
DATA_PLANE_PPS = 100
BIZ_PORT = 443
BULK_PORT = 9999
BOTTLENECK = "10mbit"


class LabError(Exception):
    pass


RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""),
          flush=True)
    return bool(ok)


def section(title):
    print(f"\n== {title} ==", flush=True)


def require_isolated_userns():
    """Refuse unless inside an unprivileged mapped user namespace.

    Applies to every entry point of this file. Accepted only when euid
    is 0 inside the namespace AND uid_map maps inside-uid 0 to a
    non-zero host uid (what `unshare -rn` produces for a normal user).
    Refused: plain unprivileged user (euid != 0), real root (uid_map
    "0 0 <huge>"), and identity-mapped root ("0 0 1", e.g. `unshare -r`
    run by real root) -- in all refused cases this process could touch
    the host network, which the lab must never do.
    Returns the uid_map text for reporting.
    """
    try:
        with open("/proc/self/uid_map") as fh:
            uid_map = fh.read().strip()
    except OSError:
        uid_map = ""
    mappings = []
    for line in uid_map.splitlines():
        parts = line.split()
        if len(parts) == 3 and all(p.isdigit() for p in parts):
            mappings.append(tuple(int(p) for p in parts))
    mapped_root = any(inside == 0 and outside != 0
                      for inside, outside, _count in mappings)
    identity_root = any(inside == 0 and outside == 0
                        for inside, outside, _count in mappings)
    if os.geteuid() != 0 or not mappings or identity_root or not mapped_root:
        print("REFUSING: lab-netns.py must run inside `unshare -rn` "
              "(use scripts/lab-netns.sh). It never touches the host "
              f"network. (euid={os.geteuid()} uid_map={uid_map!r})",
              file=sys.stderr)
        sys.exit(2)
    return uid_map


# --------------------------------------------------------------------------
# WireGuard generic netlink (no wg tool on the host)
# --------------------------------------------------------------------------
NETLINK_GENERIC = 16
NLM_F_REQUEST = 0x01
NLM_F_ACK = 0x04
NLM_F_DUMP = 0x0300
NLMSG_ERROR = 2
NLMSG_DONE = 3
GENL_ID_CTRL = 16
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2

WG_CMD_GET_DEVICE = 0
WG_CMD_SET_DEVICE = 1
# wgdevice_attribute (UAPI linux/wireguard.h: IFINDEX=1, IFNAME=2)
WG_A_IFINDEX, WG_A_IFNAME = 1, 2
WG_A_PRIVATE_KEY, WG_A_PUBLIC_KEY = 3, 4
WG_A_FLAGS, WG_A_LISTEN_PORT, WG_A_PEERS = 5, 6, 8
WGDEVICE_F_REPLACE_PEERS = 1
# wgpeer_attribute
WGP_A_PUBLIC_KEY, WGP_A_FLAGS, WGP_A_ENDPOINT = 1, 3, 4
WGP_A_KEEPALIVE, WGP_A_LAST_HANDSHAKE = 5, 6
WGP_A_RX, WGP_A_TX, WGP_A_ALLOWEDIPS = 7, 8, 9
WGPEER_F_REPLACE_ALLOWEDIPS = 2
WGPEER_F_UPDATE_ONLY = 4
# wgallowedip_attribute
WGA_A_FAMILY, WGA_A_IPADDR, WGA_A_CIDR = 1, 2, 3

_seq = 0


def _attr(atype, payload):
    length = 4 + len(payload)
    pad = (4 - length % 4) % 4
    return struct.pack("=HH", length, atype) + payload + b"\x00" * pad


def _nested(atype, payload):
    return _attr(atype | 0x8000, payload)


def _parse_attrs(buf):
    attrs = []
    off = 0
    while off + 4 <= len(buf):
        length, atype = struct.unpack_from("=HH", buf, off)
        if length < 4 or off + length > len(buf) + 3:
            break
        attrs.append((atype & 0x7FFF, buf[off + 4:off + length]))
        off += (length + 3) & ~3
    return attrs


def _genl_send(sock, family, cmd, flags, attrs):
    global _seq
    _seq += 1
    payload = struct.pack("=BBH", cmd, 1, 0) + attrs
    header = struct.pack("=IHHII", 16 + len(payload), family, flags, _seq, 0)
    sock.sendto(header + payload, (0, 0))
    return _seq


def _genl_recv(sock, seq):
    """Yield (msg_type, attrs_bytes) until ACK-error or DONE."""
    while True:
        data = sock.recv(262144)
        off = 0
        while off + 16 <= len(data):
            length, mtype, _flags, mseq, _pid = struct.unpack_from("=IHHII", data, off)
            if length < 16:
                return
            body = data[off + 16:off + length]
            if mseq == seq:
                if mtype == NLMSG_ERROR:
                    err = struct.unpack_from("=i", body, 0)[0]
                    if err != 0:
                        raise LabError(f"netlink error {-err}: {os.strerror(-err)}")
                    return
                if mtype == NLMSG_DONE:
                    return
                yield mtype, body[4:]  # strip genl header
            off += (length + 3) & ~3


def _wg_family(sock):
    seq = _genl_send(sock, GENL_ID_CTRL, CTRL_CMD_GETFAMILY,
                     NLM_F_REQUEST | NLM_F_ACK,
                     _attr(CTRL_ATTR_FAMILY_NAME, b"wireguard\x00"))
    for _t, attrs in _genl_recv(sock, seq):
        for atype, val in _parse_attrs(attrs):
            if atype == CTRL_ATTR_FAMILY_ID:
                return struct.unpack("=H", val[:2])[0]
    raise LabError("wireguard generic-netlink family not found")


def _endpoint_bytes(endpoint):
    host, port = endpoint.rsplit(":", 1)
    return struct.pack("=HH4s8x", socket.AF_INET, socket.htons(int(port)),
                       socket.inet_aton(host))


def wg_set_device(cfg):
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
    sock.bind((0, 0))
    sock.settimeout(5)
    try:
        family = _wg_family(sock)
        attrs = _attr(WG_A_IFNAME, cfg["ifname"].encode() + b"\x00")
        if cfg.get("private_key_b64"):
            attrs += _attr(WG_A_PRIVATE_KEY, base64.b64decode(cfg["private_key_b64"]))
        if cfg.get("listen_port"):
            attrs += _attr(WG_A_LISTEN_PORT, struct.pack("=H", cfg["listen_port"]))
        if cfg.get("replace_peers"):
            attrs += _attr(WG_A_FLAGS, struct.pack("=I", WGDEVICE_F_REPLACE_PEERS))
        peers = b""
        for peer in cfg.get("peers", []):
            p = _attr(WGP_A_PUBLIC_KEY, base64.b64decode(peer["public_key_b64"]))
            if peer.get("flags"):
                p += _attr(WGP_A_FLAGS, struct.pack("=I", peer["flags"]))
            if peer.get("endpoint"):
                p += _attr(WGP_A_ENDPOINT, _endpoint_bytes(peer["endpoint"]))
            if peer.get("persistent_keepalive") is not None:
                p += _attr(WGP_A_KEEPALIVE,
                           struct.pack("=H", peer["persistent_keepalive"]))
            if peer.get("allowed_ips") is not None:
                aips = b""
                for cidr in peer["allowed_ips"]:
                    net = ipaddress.ip_network(cidr)
                    a = _attr(WGA_A_FAMILY, struct.pack("=H", socket.AF_INET))
                    a += _attr(WGA_A_IPADDR, net.network_address.packed)
                    a += _attr(WGA_A_CIDR, struct.pack("=B", net.prefixlen))
                    aips += _nested(0, a)
                p += _nested(WGP_A_ALLOWEDIPS, aips)
            peers += _nested(0, p)
        if peers:
            attrs += _nested(WG_A_PEERS, peers)
        seq = _genl_send(sock, family, WG_CMD_SET_DEVICE,
                         NLM_F_REQUEST | NLM_F_ACK, attrs)
        for _ in _genl_recv(sock, seq):
            pass
    finally:
        sock.close()


def wg_get_device(ifname):
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
    sock.bind((0, 0))
    sock.settimeout(5)
    try:
        family = _wg_family(sock)
        seq = _genl_send(sock, family, WG_CMD_GET_DEVICE,
                         NLM_F_REQUEST | NLM_F_DUMP,
                         _attr(WG_A_IFNAME, ifname.encode() + b"\x00"))
        device = {"ifname": ifname, "peers": []}
        for _t, attrs in _genl_recv(sock, seq):
            for atype, val in _parse_attrs(attrs):
                if atype == WG_A_PUBLIC_KEY:
                    device["public_key_b64"] = base64.b64encode(val).decode()
                elif atype == WG_A_LISTEN_PORT:
                    device["listen_port"] = struct.unpack("=H", val[:2])[0]
                elif atype == WG_A_PEERS:
                    for _pt, pval in _parse_attrs(val):
                        peer = {"allowed_ips": []}
                        for pat, pv in _parse_attrs(pval):
                            if pat == WGP_A_PUBLIC_KEY:
                                peer["public_key_b64"] = base64.b64encode(pv).decode()
                            elif pat == WGP_A_ENDPOINT and len(pv) >= 8:
                                fam, port = struct.unpack_from("=HH", pv, 0)
                                if fam == socket.AF_INET:
                                    peer["endpoint"] = (
                                        f"{socket.inet_ntoa(pv[4:8])}:"
                                        f"{socket.ntohs(port)}")
                            elif pat == WGP_A_KEEPALIVE:
                                peer["persistent_keepalive"] = struct.unpack("=H", pv[:2])[0]
                            elif pat == WGP_A_LAST_HANDSHAKE and len(pv) >= 16:
                                sec, nsec = struct.unpack_from("=qq", pv, 0)
                                peer["last_handshake"] = sec + nsec / 1e9
                            elif pat == WGP_A_RX:
                                peer["rx_bytes"] = struct.unpack("=Q", pv[:8])[0]
                            elif pat == WGP_A_TX:
                                peer["tx_bytes"] = struct.unpack("=Q", pv[:8])[0]
                            elif pat == WGP_A_ALLOWEDIPS:
                                for _at, aval in _parse_attrs(pv):
                                    fam = ip = cidr = None
                                    for aat, av in _parse_attrs(aval):
                                        if aat == WGA_A_FAMILY:
                                            fam = struct.unpack("=H", av[:2])[0]
                                        elif aat == WGA_A_IPADDR:
                                            ip = av
                                        elif aat == WGA_A_CIDR:
                                            cidr = av[0]
                                    if fam == socket.AF_INET and ip:
                                        peer["allowed_ips"].append(
                                            f"{socket.inet_ntoa(ip[:4])}/{cidr}")
                        device["peers"].append(peer)
        return device
    finally:
        sock.close()


def gen_x25519():
    """Return (private_raw, public_raw). In memory only, never persisted."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        key = X25519PrivateKey.generate()
        priv = key.private_bytes(serialization.Encoding.Raw,
                                 serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
        pub = key.public_key().public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw)
        return priv, pub, "python-cryptography"
    except ImportError:
        der = subprocess.run(["openssl", "genpkey", "-algorithm", "X25519",
                              "-outform", "DER"], capture_output=True, check=True).stdout
        pub_der = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout",
                                  "-outform", "DER"], input=der,
                                 capture_output=True, check=True).stdout
        return der[-32:], pub_der[-32:], "openssl-genpkey-x25519"


# --------------------------------------------------------------------------
# Namespace orchestration
# --------------------------------------------------------------------------
class Lab:
    def __init__(self):
        self.holders = {}      # name -> pid (process holding the netns)
        self.children = []     # Popen servers/clients to reap
        self.tmpdir = None     # provisioning temp dir (keys/state), deleted
        self.controller = None  # controller Popen during provisioning

    def spawn_holder(self, name):
        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:  # child: new netns, signal ready, park forever
            try:
                os.close(rfd)
                os.unshare(os.CLONE_NEWNET)
                os.write(wfd, b"R")
                os.close(wfd)
                while True:
                    signal.pause()
            finally:
                os._exit(0)
        os.close(wfd)
        if os.read(rfd, 1) != b"R":
            raise LabError(f"holder {name} failed to unshare netns")
        os.close(rfd)
        self.holders[name] = pid
        return pid

    def run(self, ns, argv, check_rc=True, timeout=30, stdin=None):
        cmd = (["nsenter", "-t", str(self.holders[ns]), "-n"] if ns else []) + argv
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, input=stdin)
        if check_rc and p.returncode != 0:
            raise LabError(f"{' '.join(argv)} in ns={ns} rc={p.returncode}: "
                           f"{p.stderr.strip() or p.stdout.strip()}")
        return p

    def ip(self, ns, *args, **kw):
        return self.run(ns, ["ip", *args], **kw)

    def popen(self, ns, argv):
        cmd = ["nsenter", "-t", str(self.holders[ns]), "-n"] + argv
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        self.children.append(p)
        return p

    def start_server(self, ns, argv, name):
        p = self.popen(ns, [PY, SELF, *argv])
        ready, _, _ = select.select([p.stdout], [], [], 10)
        line = p.stdout.readline() if ready else ""
        if "READY" not in line:
            raise LabError(f"server {name} did not become ready: {line!r}")
        return p

    def helper(self, ns, argv, stdin=None, timeout=30):
        return self.run(ns, [PY, SELF, *argv], stdin=stdin, timeout=timeout)

    def wg_set(self, ns, cfg):
        # Keys travel over stdin only: never argv, never disk.
        self.helper(ns, ["wg-set"], stdin=json.dumps(cfg))

    def wg_get(self, ns):
        out = self.helper(ns, ["wg-get", "wg0"]).stdout
        return json.loads(out.strip().splitlines()[-1])

    def ping(self, ns, dst, count=3, wait="1", interval="0.2"):
        p = self.run(ns, ["ping", "-n", "-c", str(count), "-i", interval,
                          "-W", wait, dst], check_rc=False,
                     timeout=count * 2 + 5)
        loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", p.stdout)
        rtt = re.search(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)",
                        p.stdout)
        return {
            "rc": p.returncode,
            "loss_pct": float(loss.group(1)) if loss else 100.0,
            "avg_ms": float(rtt.group(2)) if rtt else None,
            "max_ms": float(rtt.group(3)) if rtt else None,
            "raw": p.stdout.strip().splitlines()[-2:] if p.stdout else [],
        }

    def cleanup(self):
        for p in self.children:
            if p.poll() is None:
                p.terminate()
        for p in self.children:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        for pid in self.holders.values():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid in self.holders.values():
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
        self.holders.clear()
        if self.controller is not None and self.controller.poll() is None:
            self.controller.terminate()
            try:
                self.controller.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.controller.kill()
        self.controller = None
        if self.tmpdir:
            shutil.rmtree(self.tmpdir, ignore_errors=True)
            self.tmpdir = None


def veth_pair(lab, tmp_a, ns_a, name_a, addr_a, tmp_b, ns_b, name_b, addr_b):
    lab.ip(None, "link", "add", tmp_a, "type", "veth", "peer", "name", tmp_b)
    for tmp, ns, name, addr in ((tmp_a, ns_a, name_a, addr_a),
                                (tmp_b, ns_b, name_b, addr_b)):
        lab.ip(None, "link", "set", "dev", tmp, "netns", str(lab.holders[ns]))
        lab.ip(ns, "link", "set", "dev", tmp, "name", name)
        if addr:
            lab.ip(ns, "addr", "add", addr, "dev", name)
        lab.ip(ns, "link", "set", "dev", name, "up")


def sysctl_ns(lab, ns, key, value):
    lab.run(ns, ["sh", "-c", f"echo {value} > /proc/sys/{key.replace('.', '/')}"])


def sysctl_read(lab, ns, key):
    return lab.run(ns, ["cat", f"/proc/sys/{key.replace('.', '/')}"]).stdout.strip()


# --------------------------------------------------------------------------
# Product provisioning: controller -> signed bundle (SITE) -> edge apply
# -> rendered wg0.conf. The tunnel parameters below come from that file.
# --------------------------------------------------------------------------
def _product(argv, env_extra=None, check_rc=True):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(argv, capture_output=True, text=True,
                          timeout=60, env=env)
    if check_rc and proc.returncode != 0:
        raise LabError(f"{argv[0]} {' '.join(argv[1:3])}... rc="
                       f"{proc.returncode}: "
                       f"{proc.stderr.strip() or proc.stdout.strip()}")
    return proc


def _write_secret(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def parse_wg_conf(text):
    """Parse the edge-rendered wg0.conf into interface + peers dicts."""
    interface, peers, current = {}, [], None
    for raw in text.splitlines():
        line = raw.strip()
        if line == "[Interface]":
            current = interface
        elif line == "[Peer]":
            current = {}
            peers.append(current)
        elif "=" in line and current is not None:
            key, value = line.split("=", 1)
            current[key.strip()] = value.strip()
    return {"interface": interface, "peers": peers}


def provision_via_controller(lab):
    """Run the real provisioning path; return {ns: parsed wg0.conf}.

    Controller on loopback in the orchestrator namespace; hub enrolls
    with its wan-a endpoint, branch without. Site networks are declared
    before CONFIG so the signed bundle carries SITE lines; each edge
    applies the bundle (signature + semantic health) and renders
    wg0.conf, which is parsed here and used verbatim for wg0 setup.
    """
    section("0. Product provisioning: controller -> signed SITE bundle "
            "-> edge apply -> wg0.conf")
    lab.ip(None, "link", "set", "dev", "lo", "up", check_rc=False)
    tmp = tempfile.mkdtemp(prefix="sdwan-lab-netns-")
    os.chmod(tmp, 0o700)
    lab.tmpdir = tmp
    store = os.path.join(tmp, "registry.tsv")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    ctrl_addr = f"127.0.0.1:{port}"
    log_path = os.path.join(tmp, "controller.log")
    with open(log_path, "w") as log:
        lab.controller = subprocess.Popen(
            [CONTROLLER_BIN, ctrl_addr, store],
            stdout=log, stderr=subprocess.STDOUT, text=True)
    pin = pubkey = None
    deadline = time.time() + 15
    while time.time() < deadline:
        with open(log_path) as fh:
            text = fh.read()
        m = re.search(r"cert-sha256 ([0-9a-f]{64})", text)
        k = re.search(r"config-pubkey ([0-9a-f]{64})", text)
        if m and k:
            pin, pubkey = m.group(1), k.group(1)
            break
        if lab.controller.poll() is not None:
            raise LabError(f"controller exited early: {text.strip()}")
        time.sleep(0.1)
    if not pin:
        raise LabError("controller did not print cert fingerprint")

    keys = {}
    for ns in ("hub", "branch"):
        key_file = os.path.join(tmp, f"{ns}.wg.key")
        # Product keygen: private key stays on the edge, 0600, no overwrite.
        out = _product([EDGE_BIN, "wg-keygen", key_file])
        mode = stat.S_IMODE(os.stat(key_file).st_mode)
        again = _product([EDGE_BIN, "wg-keygen", key_file], check_rc=False)
        check(f"wg-keygen {ns}: 0600, public key printed, overwrite refused",
              mode == 0o600 and len(out.stdout.strip()) == 44
              and again.returncode != 0,
              f"mode={oct(mode)} pubkey_len={len(out.stdout.strip())} "
              f"second_rc={again.returncode}")
        keys[ns] = key_file
    lab.state_dirs = {ns: os.path.join(tmp, f"{ns}-state")
                      for ns in ("hub", "branch")}

    # Declare site networks (LAN/MTU/DNS) through the admin CLI.
    for site, lan, mtu, dns in (
            ("hub", HUB_LAN_NET, str(WG_MTU), HUB_LAN_HOST),
            ("branch", BR_LAN_NET, str(WG_MTU), HUB_LAN_HOST)):
        _product([CONTROLLER_BIN, "set-site-network", store, site, lan,
                  mtu, dns])
    listing = _product([CONTROLLER_BIN, "list-site-networks",
                        store]).stdout
    check("controller site networks declared (hub+branch LAN/MTU/DNS)",
          f"SITE hub {HUB_LAN_NET} {WG_MTU} {HUB_LAN_HOST}" in listing
          and f"SITE branch {BR_LAN_NET} {WG_MTU} {HUB_LAN_HOST}" in listing,
          listing.strip().replace("\n", "; "))

    # Enroll both edges first: a bundle applied before the peer enrolls
    # would carry a SITE line with no matching peer and health-check
    # rightly refuses it (all-or-nothing site networks).
    enroll_out = {}
    for ns, endpoint in (("hub", f"{WAN_A_HUB}:{WG_PORT}"),
                         ("branch", None)):
        code = _product([CONTROLLER_BIN, "issue-code", store, ns,
                         "edge-1"]).stdout.strip()
        pub = _product([EDGE_BIN, "wg-pubkey", keys[ns]]).stdout.strip()
        argv = [EDGE_BIN, "enroll", ctrl_addr, pin, ns, "edge-1", pub,
                os.path.join(tmp, f"{ns}.cert"),
                os.path.join(tmp, f"{ns}.key")]
        if endpoint:
            argv.append(endpoint)
        enroll_out[ns] = _product(
            argv, {"SDWAN_ENROLL_CODE": code}).stdout.strip()
    configs = {}
    for ns in ("hub", "branch"):
        out = enroll_out[ns]
        state = os.path.join(tmp, f"{ns}-state")
        applied = _product(
            [EDGE_BIN, "apply-config", ctrl_addr, pin, ns, "edge-1",
             os.path.join(tmp, f"{ns}.cert"), os.path.join(tmp, f"{ns}.key"),
             pubkey, state, keys[ns]]).stdout.strip()
        with open(os.path.join(state, "current.bundle")) as fh:
            bundle = fh.read()
        wg_conf_path = os.path.join(state, "wg0.conf")
        with open(wg_conf_path) as fh:
            wg_conf = fh.read()
        mode = stat.S_IMODE(os.stat(wg_conf_path).st_mode)
        configs[ns] = parse_wg_conf(wg_conf)
        check(f"provision {ns}: enroll + signed SITE bundle applied + "
              f"wg0.conf rendered",
              out.startswith("OK 10.77.0.")
              and applied.startswith("OK applied version ")
              and f"SITE hub {HUB_LAN_NET}" in bundle
              and f"SITE branch {BR_LAN_NET}" in bundle
              and mode == 0o600,
              f"enroll={out} apply={applied} wg0.conf mode={oct(mode)}")
        print(f"{ns} wg0.conf (from signed bundle):\n" +
              "\n".join("  " + ln for ln in wg_conf.splitlines()
                        if not ln.startswith("PrivateKey")))

    # Tampered SITE line must be refused and keep the running config.
    fetched = _product(
        [EDGE_BIN, "fetch-config", ctrl_addr, pin, "hub", "edge-1",
         os.path.join(tmp, "hub.cert"),
         os.path.join(tmp, "hub.key")]).stdout
    tampered_path = os.path.join(tmp, "tampered.bundle")
    with open(tampered_path, "w") as fh:
        fh.write(fetched.replace(BR_LAN_NET, "10.0.0.0/8"))
    hub_state = os.path.join(tmp, "hub-state")
    with open(os.path.join(hub_state, "current.bundle")) as fh:
        before = fh.read()
    proc = _product(
        [EDGE_BIN, "apply-config-file", tampered_path, "hub", "edge-1",
         pubkey, hub_state, keys["hub"]], check_rc=False)
    with open(os.path.join(hub_state, "current.bundle")) as fh:
        after = fh.read()
    check("tampered SITE bundle refused, running config kept",
          proc.returncode != 0 and before == after,
          f"rc={proc.returncode} current unchanged={before == after}")
    lab.controller.terminate()
    lab.controller.wait(timeout=5)
    lab.controller = None
    return configs


def build_topology(lab):
    section("1. Topology: hub + branch + 2 LAN host netns, dual WAN, WireGuard")
    for name in ("hub", "branch", "hub-lan", "branch-lan"):
        lab.spawn_holder(name)
        lab.ip(name, "link", "set", "dev", "lo", "up")
    print("netns holders:", {k: v for k, v in lab.holders.items()})

    veth_pair(lab, "hwa", "hub", "wan-a", f"{WAN_A_HUB}/30",
              "bwa", "branch", "wan-a", f"{WAN_A_BR}/30")
    veth_pair(lab, "hwb", "hub", "wan-b", f"{WAN_B_HUB}/30",
              "bwb", "branch", "wan-b", f"{WAN_B_BR}/30")
    veth_pair(lab, "hl0", "hub", "lan0", f"{HUB_LAN_GW}/24",
              "hl1", "hub-lan", "eth0", f"{HUB_LAN_HOST}/24")
    veth_pair(lab, "bl0", "branch", "lan0", f"{BR_LAN_GW}/24",
              "bl1", "branch-lan", "eth0", f"{BR_LAN_HOST}/24")
    lab.ip("hub-lan", "route", "add", "default", "via", HUB_LAN_GW)
    lab.ip("branch-lan", "route", "add", "default", "via", BR_LAN_GW)
    for ns in ("hub", "branch"):
        sysctl_ns(lab, ns, "net.ipv4.ip_forward", 1)
        sysctl_ns(lab, ns, "net.ipv4.conf.all.rp_filter", 0)
        sysctl_ns(lab, ns, "net.ipv4.conf.default.rp_filter", 0)
    fwd = {ns: sysctl_read(lab, ns, "net.ipv4.ip_forward") for ns in ("hub", "branch")}
    check("ip_forward enabled in hub+branch netns", fwd == {"hub": "1", "branch": "1"},
          str(fwd))

    # Tunnel parameters come from the rendered wg0.conf of each edge
    # (signed SITE bundle), applied verbatim via genetlink.
    configs = provision_via_controller(lab)
    for ns in ("hub", "branch"):
        # Product apply-interface builds the real wg0 in this namespace
        # from the health-checked wg0.conf (netlink + ip, no shell).
        state = lab.state_dirs[ns]
        checked = lab.run(ns, [EDGE_BIN, "apply-interface", state, "wg0",
                               "--check"]).stdout.strip()
        applied = lab.run(ns, [EDGE_BIN, "apply-interface", state,
                               "wg0"]).stdout.strip()
        reapplied = lab.run(ns, [EDGE_BIN, "apply-interface", state,
                                 "wg0"]).stdout.strip()
        check(f"apply-interface {ns}: --check + apply + idempotent re-apply",
              checked.startswith("OK") and applied.startswith("OK")
              and reapplied.startswith("OK"),
              f"check={checked[:60]} apply={applied[:60]}")
        # A foreign WireGuard interface must never be taken over.
        lab.ip(ns, "link", "add", "wgforeign", "type", "wireguard")
        foreign = lab.run(ns, [EDGE_BIN, "apply-interface", state,
                               "wgforeign"], check_rc=False)
        lab.ip(ns, "link", "del", "wgforeign")
        check(f"apply-interface {ns}: foreign WireGuard interface refused",
              foreign.returncode != 0,
              f"rc={foreign.returncode}")
    branch_peer_cfg = configs["branch"]["peers"][0]
    hub_pub = base64.b64decode(branch_peer_cfg["PublicKey"])
    branch_allowed = [a.strip() for a in
                      branch_peer_cfg["AllowedIPs"].split(",")]
    branch_dns = configs["branch"]["interface"].get("DNS", "").split(",")[0].strip()

    mtu = lab.ip("branch", "-o", "link", "show", "wg0").stdout
    want_mtu = configs["branch"]["interface"]["MTU"]
    check(f"wg0 MTU {want_mtu} (from rendered wg0.conf)",
          f"mtu {want_mtu}" in mtu, mtu.strip()[:110])
    dev = lab.wg_get("branch")
    peer = dev["peers"][0] if dev["peers"] else {}
    check("genetlink GET_DEVICE: branch peer endpoint + AllowedIPs match "
          "rendered wg0.conf",
          peer.get("endpoint") == branch_peer_cfg.get("Endpoint")
          and set(peer.get("allowed_ips", [])) == set(branch_allowed),
          f"endpoint={peer.get('endpoint')} allowed={peer.get('allowed_ips')}")

    deadline = time.time() + 10
    hs = 0
    while time.time() < deadline:
        lab.ping("branch", HUB_WG, count=1, wait="0.5")
        peer = lab.wg_get("branch")["peers"][0]
        hs = peer.get("last_handshake", 0)
        if hs:
            break
        time.sleep(0.2)
    check("WireGuard handshake established (genetlink last_handshake > 0)",
          hs > 0, f"age={time.time() - hs:.2f}s" if hs else "no handshake")

    p = lab.ping("branch", HUB_WG, count=5)
    check("overlay ping branch wg0 -> hub wg0", p["loss_pct"] == 0,
          f"loss={p['loss_pct']}% avg={p['avg_ms']}ms max={p['max_ms']}ms")
    p = lab.ping("branch-lan", HUB_LAN_HOST, count=5)
    check("LAN ping branch-lan -> hub-lan routed via wg0", p["loss_pct"] == 0,
          f"loss={p['loss_pct']}% avg={p['avg_ms']}ms max={p['max_ms']}ms")
    p = lab.ping("hub-lan", BR_LAN_HOST, count=5)
    check("LAN ping hub-lan -> branch-lan routed via wg0 (pre-NAT)",
          p["loss_pct"] == 0,
          f"loss={p['loss_pct']}% avg={p['avg_ms']}ms max={p['max_ms']}ms")
    return hub_pub, branch_allowed, branch_dns


def data_plane_proof(lab):
    """Independent data-plane lab measurement, separate from control.

    UDP echo between the two LAN host namespaces, routed through the
    real kernel WireGuard overlay (wg0 both edges), both directions,
    before NAT/QoS/bulk so the numbers are the plain overlay path in
    this isolated lab. This is NOT the controller MEASURE control
    channel, NOT edge self-reported REPORT numbers, and NOT a real
    WAN/LAN measurement: veth links inside one host, no real network
    is touched or scanned. Every figure carries its sample count.
    """
    section("1b. Data-plane lab measurement: UDP echo LAN<->LAN via wg0 "
            f"({DATA_PLANE_COUNT} pkt/direction @ {DATA_PLANE_PPS} pps, "
            "152B + 1200B payload, pre-NAT, no QoS/bulk)")
    lab.start_server("hub-lan", ["udp-echo", str(DATA_PLANE_PORT)],
                     "data-plane-echo-hub")
    lab.start_server("branch-lan", ["udp-echo", str(DATA_PLANE_PORT)],
                     "data-plane-echo-branch")
    results = {}
    # Two fixed profiles: small packet (152B, voice-like) and large
    # packet (1200B payload, near the 1420 overlay MTU once UDP/IP and
    # WireGuard overhead are added, still unfragmented on veth).
    for payload_bytes, filler in ((152, 140), (1200, 1188)):
        for label, src_ns, dst_host in (
                ("branch-lan->hub-lan", "branch-lan", HUB_LAN_HOST),
                ("hub-lan->branch-lan", "hub-lan", BR_LAN_HOST)):
            key = f"{label} {payload_bytes}B"
            out = lab.helper(src_ns,
                             ["voice-client", dst_host, str(DATA_PLANE_PORT),
                              str(DATA_PLANE_COUNT), str(DATA_PLANE_PPS),
                              str(filler)],
                             timeout=30).stdout.strip().splitlines()[-1]
            v = json.loads(out)
            results[key] = v
            print(f"data-plane-lab {key}: sent={v['sent']} "
                  f"received={v['received']}/{v['sent']} "
                  f"loss={v['loss_pct']}% rtt_min={v['rtt_min_ms']}ms "
                  f"rtt_avg={v['rtt_avg_ms']}ms rtt_p50={v['rtt_p50_ms']}ms "
                  f"rtt_p95={v['rtt_p95_ms']}ms rtt_max={v['rtt_max_ms']}ms "
                  f"jitter={v['jitter_ms']}ms")
            # Predeclared lab gate: at most 1% loss (<=3/300) and mean
            # RTT under 50 ms on same-host veth; jitter is reported,
            # not gated, because same-host scheduling noise dominates.
            check(f"data-plane-lab {key}: loss <=1% and avg RTT <50ms "
                  f"({v['received']}/{v['sent']} samples)",
                  v["received"] >= DATA_PLANE_COUNT * 99 // 100
                  and v["rtt_avg_ms"] is not None and v["rtt_avg_ms"] < 50
                  and v["jitter_ms"] is not None,
                  f"loss={v['loss_pct']}% avg={v['rtt_avg_ms']}ms "
                  f"p95={v['rtt_p95_ms']}ms jitter={v['jitter_ms']}ms")
    return results


def nat_proof(lab):
    section("1c. NAT masquerade branch LAN -> hub (nft, iptables fallback)")
    lab.start_server("hub-lan", ["udp-echo", str(VOICE_PORT)], "udp-echo")
    src = json.loads(lab.helper("branch-lan",
                                ["udp-src-check", HUB_LAN_HOST, str(VOICE_PORT)]
                                ).stdout.strip().splitlines()[-1])
    check("pre-NAT: hub sees real branch LAN source", src["seen_src"] == BR_LAN_HOST,
          f"seen_src={src['seen_src']}")

    engine = None
    p = lab.run("branch", ["nft", "add", "table", "ip", "sdwanlab"], check_rc=False)
    if p.returncode == 0:
        lab.run("branch", ["nft", "add", "chain", "ip", "sdwanlab", "postrouting",
                           "{", "type", "nat", "hook", "postrouting",
                           "priority", "100", ";", "}"])
        lab.run("branch", ["nft", "add", "rule", "ip", "sdwanlab", "postrouting",
                           "oifname", "wg0", "ip", "saddr", BR_LAN_NET,
                           "counter", "masquerade"])
        engine = "nft"
    else:
        p = lab.run("branch", ["iptables", "-t", "nat", "-A", "POSTROUTING",
                               "-o", "wg0", "-s", BR_LAN_NET, "-j", "MASQUERADE"],
                    check_rc=False)
        if p.returncode == 0:
            engine = "iptables"
    check("NAT masquerade rule installed in branch netns", engine is not None,
          f"engine={engine}")

    for _ in range(3):
        src = json.loads(lab.helper("branch-lan",
                                    ["udp-src-check", HUB_LAN_HOST, str(VOICE_PORT)]
                                    ).stdout.strip().splitlines()[-1])
    check("post-NAT: hub sees masqueraded source = branch wg0 address",
          src["seen_src"] == BR_WG, f"seen_src={src['seen_src']}")
    if engine == "nft":
        rules = lab.run("branch", ["nft", "list", "ruleset"]).stdout
        m = re.search(r"masquerade", rules)
        c = re.search(r"counter packets (\d+) bytes (\d+)", rules)
        pkts = int(c.group(1)) if c else 0
        print("nft ruleset:\n" + "\n".join("  " + ln for ln in rules.splitlines()))
        check("nft masquerade counter > 0 after real traffic",
              bool(m) and pkts > 0, f"packets={pkts} bytes={c.group(2) if c else 0}")
    elif engine == "iptables":
        out = lab.run("branch", ["iptables", "-t", "nat", "-L", "POSTROUTING",
                                 "-v", "-n", "-x"]).stdout
        print(out)
        m = re.search(r"^\s*(\d+)\s+(\d+)\s+MASQUERADE", out, re.M)
        check("iptables MASQUERADE counter > 0 after real traffic",
              bool(m) and int(m.group(1)) > 0,
              f"packets={m.group(1) if m else 0}")
    p = lab.ping("branch-lan", HUB_LAN_HOST, count=3)
    check("branch-initiated LAN ping still works through NAT", p["loss_pct"] == 0,
          f"loss={p['loss_pct']}% avg={p['avg_ms']}ms")
    return engine


def failover_proof(lab, hub_pub, branch_allowed):
    section("2. Dual-WAN failover: wan-a down, endpoint -> wan-b")
    before = lab.wg_get("branch")["peers"][0]
    t0 = time.monotonic()
    lab.ip("branch", "link", "set", "dev", "wan-a", "down")
    lab.ip("hub", "link", "set", "dev", "wan-a", "down")
    lab.wg_set("branch", {
        "ifname": "wg0",
        "peers": [{"public_key_b64": base64.b64encode(hub_pub).decode(),
                   "flags": WGPEER_F_UPDATE_ONLY | WGPEER_F_REPLACE_ALLOWEDIPS,
                   "endpoint": f"{WAN_B_HUB}:{WG_PORT}",
                   "persistent_keepalive": 25,
                   "allowed_ips": branch_allowed}]})
    converged_ms = None
    deadline = t0 + 15
    while time.monotonic() < deadline:
        p = lab.ping("branch", HUB_WG, count=1, wait="0.2", interval="0.05")
        if p["loss_pct"] == 0:
            converged_ms = (time.monotonic() - t0) * 1000
            break
    after = lab.wg_get("branch")["peers"][0]
    check("failover: overlay ping recovered via wan-b", converged_ms is not None,
          f"convergence={converged_ms:.0f}ms (wan-a down + endpoint switch -> "
          f"first successful overlay ping)" if converged_ms else "no recovery in 15s")
    check("failover: endpoint now wan-b (live session roamed, no re-handshake "
          "needed)", after.get("endpoint") == f"{WAN_B_HUB}:{WG_PORT}",
          f"endpoint={after.get('endpoint')} "
          f"handshake_age={time.time() - after.get('last_handshake', 0):.2f}s "
          f"(timestamp unchanged by roaming)")
    p = lab.ping("branch-lan", HUB_LAN_HOST, count=5)
    check("failover: LAN ping branch-lan -> hub-lan recovered",
          p["loss_pct"] == 0, f"loss={p['loss_pct']}% avg={p['avg_ms']}ms")

    # Prove a *fresh* handshake can also complete over wan-b: remove and
    # re-add the branch peer (what a controller re-provision would do),
    # then watch last_handshake advance past its pre-failover value.
    hs_before = after.get("last_handshake", 0)
    pub_b64 = base64.b64encode(hub_pub).decode()
    lab.wg_set("branch", {"ifname": "wg0", "peers": [
        {"public_key_b64": pub_b64, "flags": 1}]})  # WGPEER_F_REMOVE_ME
    t_hs = time.monotonic()
    lab.wg_set("branch", {"ifname": "wg0", "peers": [
        {"public_key_b64": pub_b64, "endpoint": f"{WAN_B_HUB}:{WG_PORT}",
         "persistent_keepalive": 25,
         "allowed_ips": branch_allowed}]})
    hs_new, hs_ms = 0, None
    while time.monotonic() - t_hs < 10:
        lab.ping("branch", HUB_WG, count=1, wait="0.5")
        hs_new = lab.wg_get("branch")["peers"][0].get("last_handshake", 0)
        if hs_new > hs_before:
            hs_ms = (time.monotonic() - t_hs) * 1000
            break
        time.sleep(0.1)
    check("failover: fresh WireGuard handshake completes over wan-b",
          hs_ms is not None,
          f"handshake in {hs_ms:.0f}ms after peer re-add, "
          f"age={time.time() - hs_new:.2f}s" if hs_ms else "no new handshake")
    return converged_ms


def dns_proof(lab, dns_server):
    section("4. DNS stub on hub LAN, queried from branch LAN through "
            "tunnel (server from rendered wg0.conf DNS)")
    lab.start_server("hub-lan", ["dns-server", HUB_LAN_HOST], "dns-stub")
    out = lab.helper("branch-lan", ["dns-query", dns_server, "lab.sdwanlite.test"])
    ans = json.loads(out.stdout.strip().splitlines()[-1])
    check("DNS answer through wg0", ans.get("answer") == HUB_LAN_HOST,
          f"query={ans.get('query')} answer={ans.get('answer')} "
          f"rtt={ans.get('rtt_ms')}ms server={dns_server}:53 (wg0.conf DNS)")
    return ans



def tc(lab, *args, **kw):
    return lab.run("branch", ["tc", *args], **kw)


def run_voice_under_bulk(lab, label, with_biz=False):
    bulk = lab.popen("branch-lan", [PY, SELF, "bulk-sender", HUB_LAN_HOST,
                                    str(BULK_PORT), "9", "40", "1200"])
    time.sleep(1.0)  # let the bottleneck queue saturate
    voice = lab.popen("branch-lan", [PY, SELF, "voice-client", HUB_LAN_HOST,
                                     str(VOICE_PORT), "250", "50"])
    biz = None
    if with_biz:
        time.sleep(0.5)
        biz = lab.helper("branch-lan", ["tcp-client", HUB_LAN_HOST, str(BIZ_PORT)],
                         timeout=15).stdout.strip().splitlines()[-1]
    out, _ = voice.communicate(timeout=30)
    bulk.wait(timeout=30)
    v = json.loads(out.strip().splitlines()[-1])
    print(f"{label}: voice sent={v['sent']} received={v['received']} "
          f"loss={v['loss_pct']}% rtt_avg={v['rtt_avg_ms']}ms "
          f"rtt_p95={v['rtt_p95_ms']}ms rtt_max={v['rtt_max_ms']}ms")
    return v, biz


def qos_proof(lab):
    section(f"3. tc QoS on branch wg0 egress, {BOTTLENECK} bottleneck, "
            "bulk UDP saturating")
    lab.start_server("hub-lan", ["udp-sink", str(BULK_PORT)], "udp-sink")
    lab.start_server("hub-lan", ["tcp-server", str(BIZ_PORT)], "tcp-biz")

    tc(lab, "qdisc", "add", "dev", "wg0", "root", "handle", "1:", "tbf",
       "rate", BOTTLENECK, "burst", "32kbit", "latency", "400ms")
    print(f"no-QoS case: single tbf {BOTTLENECK} FIFO queue (latency 400ms)")
    no_qos, _ = run_voice_under_bulk(lab, "no-QoS")
    tc(lab, "qdisc", "del", "dev", "wg0", "root")

    # Product integration, not hand-written tc: fwmark is assigned by
    # nft in the branch namespace on forwarded traffic before wg0
    # egress (prerouting/mangle), exactly the marks classify_app uses:
    # voice UDP/16384 -> 10, business TCP/443 -> 20, the rest -> 30.
    # `accept` ends this chain so the catch-all cannot overwrite a mark.
    lab.run("branch", ["nft", "add", "table", "ip", "sdwanqos"])
    lab.run("branch", ["nft", "add", "chain", "ip", "sdwanqos", "prerouting",
                       "{", "type", "filter", "hook", "prerouting",
                       "priority", "mangle", ";", "}"])
    for match, mark in ((["udp", "dport", str(VOICE_PORT)], 10),
                        (["tcp", "dport", str(BIZ_PORT)], 20),
                        ([], 30)):
        lab.run("branch", ["nft", "add", "rule", "ip", "sdwanqos",
                           "prerouting", *match, "counter",
                           "meta", "mark", "set", str(mark), "accept"])
    # The tc tree itself is the verbatim output of the product binary.
    script = lab.run("branch", [EDGE_BIN, "qos-script", "wg0", "10"]).stdout
    print("product qos-script (sdwan-edge qos-script wg0 10), applied verbatim:")
    print("\n".join("  " + ln for ln in script.splitlines()))
    check("qos-script is the product fwmark script (no hand-written u32)",
          "handle 10 fw flowid 1:10" in script
          and "handle 20 fw flowid 1:20" in script
          and "handle 30 fw flowid 1:30" in script
          and "u32" not in script,
          "fw filters 10/20/30 present, u32 absent")
    lab.run("branch", ["sh", "-c", script])
    print("QoS case: nft fwmark 10/20/30 in branch ns + product HTB "
          "script on wg0 (voice 2mbit prio0, business 5mbit prio1, "
          "bulk 3mbit prio2 default, all ceil 10mbit, fq_codel leaves)")
    with_qos, biz = run_voice_under_bulk(lab, "with-QoS", with_biz=True)

    rules = lab.run("branch", ["nft", "list", "table", "ip", "sdwanqos"]).stdout
    print("nft fwmark ruleset:\n"
          + "\n".join("  " + ln for ln in rules.splitlines()))
    mark_pkts = {}
    for m in re.finditer(
            r"counter packets (\d+) bytes \d+ meta mark set (0x[0-9a-fA-F]+|\d+)",
            rules):
        mark_pkts[int(m.group(2), 0)] = int(m.group(1))
    check("nft fwmark counters: voice/business/bulk all marked in branch ns",
          mark_pkts.get(10, 0) >= 250 and mark_pkts.get(20, 0) > 0
          and mark_pkts.get(30, 0) > 0,
          f"mark10={mark_pkts.get(10)}pkt mark20={mark_pkts.get(20)}pkt "
          f"mark30={mark_pkts.get(30)}pkt")

    stats = tc(lab, "-s", "class", "show", "dev", "wg0").stdout
    sent = {}
    for m in re.finditer(r"class htb (1:\d+).*?\n\s+Sent (\d+) bytes (\d+) pkt",
                         stats, re.S):
        sent[m.group(1)] = (int(m.group(2)), int(m.group(3)))
    print("tc class counters:", {k: f"{v[0]}B/{v[1]}pkt" for k, v in sent.items()})
    check("HTB classes all carried real traffic (voice/business/bulk)",
          all(sent.get(c, (0, 0))[0] > 0 for c in ("1:10", "1:20", "1:30")),
          f"biz_tcp_reply={biz!r} counters={sent}")
    check("voice latency with QoS << without QoS under bulk saturation",
          with_qos["rtt_avg_ms"] is not None and no_qos["rtt_avg_ms"] is not None
          and with_qos["rtt_avg_ms"] < no_qos["rtt_avg_ms"] * 0.5
          and with_qos["rtt_p95_ms"] < 50,
          f"avg {no_qos['rtt_avg_ms']}ms -> {with_qos['rtt_avg_ms']}ms, "
          f"p95 {no_qos['rtt_p95_ms']}ms -> {with_qos['rtt_p95_ms']}ms")
    check("voice loss with QoS <= without QoS and <= 5%",
          with_qos["loss_pct"] <= no_qos["loss_pct"] and with_qos["loss_pct"] <= 5,
          f"loss {no_qos['loss_pct']}% -> {with_qos['loss_pct']}%")
    tc(lab, "qdisc", "del", "dev", "wg0", "root")
    return no_qos, with_qos


def health(lab, label):
    out = {}
    for ns in ("hub", "branch"):
        peer = lab.wg_get(ns)["peers"][0]
        age = time.time() - peer.get("last_handshake", 0)
        out[ns] = peer
        print(f"{label} {ns}: handshake_age={age:.2f}s "
              f"rx={peer.get('rx_bytes')}B tx={peer.get('tx_bytes')}B "
              f"endpoint={peer.get('endpoint')}")
    return out


def main():
    uid_map = require_isolated_userns()
    print(f"isolated user+net namespace confirmed (uid_map: {uid_map}), "
          f"kernel {os.uname().release}")
    print(f"product binaries under test: edge={EDGE_BIN} "
          f"controller={CONTROLLER_BIN}")
    lab = Lab()
    try:
        hub_pub, branch_allowed, branch_dns = build_topology(lab)
        data_plane = data_plane_proof(lab)
        nat_engine = nat_proof(lab)
        section("5. Health before failover/QoS traffic (genetlink GET_DEVICE)")
        before = health(lab, "before")
        conv_ms = failover_proof(lab, hub_pub, branch_allowed)
        dns_proof(lab, branch_dns)
        no_qos, with_qos = qos_proof(lab)
        section("5b. Health after all traffic")
        after = health(lab, "after")
        for ns in ("hub", "branch"):
            # Failover re-adds the branch peer, which resets its kernel
            # rx/tx counters; a counter that went backwards means the
            # delta is the post-reset total, not a negative number.
            d_rx = after[ns]["rx_bytes"] - before[ns]["rx_bytes"]
            if d_rx < 0:
                d_rx = after[ns]["rx_bytes"]
            d_tx = after[ns]["tx_bytes"] - before[ns]["tx_bytes"]
            if d_tx < 0:
                d_tx = after[ns]["tx_bytes"]
            hs = after[ns].get("last_handshake", 0)
            age = int(time.time() - hs) if hs else None
            # The verdict is the product's, not a hardcoded condition:
            # sdwan-edge health <age|none> <rx_delta> <tx_delta>,
            # exit 0 only when healthy.
            p = lab.run(ns, [EDGE_BIN, "health",
                             str(age) if age is not None else "none",
                             str(d_rx), str(d_tx)], check_rc=False)
            verdict = (p.stdout.strip().splitlines() or [""])[0]
            check(f"health {ns}: sdwan-edge health verdict healthy",
                  p.returncode == 0 and verdict.startswith("healthy")
                  and d_rx > 0 and d_tx > 0,
                  f"age={age}s delta_rx={d_rx}B delta_tx={d_tx}B "
                  f"rc={p.returncode} verdict={verdict!r}")
        section("Measured summary")
        print(f"NAT engine: {nat_engine}; failover convergence: "
              f"{conv_ms:.0f}ms" if conv_ms else "failover: FAILED")
        print(f"voice no-QoS : avg={no_qos['rtt_avg_ms']}ms "
              f"p95={no_qos['rtt_p95_ms']}ms loss={no_qos['loss_pct']}%")
        print(f"voice QoS    : avg={with_qos['rtt_avg_ms']}ms "
              f"p95={with_qos['rtt_p95_ms']}ms loss={with_qos['loss_pct']}%")
        for label, v in data_plane.items():
            print(f"data-plane-lab {label}: received={v['received']}/"
                  f"{v['sent']} loss={v['loss_pct']}% "
                  f"rtt_avg={v['rtt_avg_ms']}ms rtt_p95={v['rtt_p95_ms']}ms "
                  f"jitter={v['jitter_ms']}ms (UDP echo LAN<->LAN via wg0, "
                  f"isolated netns, not control channel, not real WAN)")
    except Exception as exc:  # noqa: BLE001 - lab must report, then clean up
        check(f"lab completed without exception ({type(exc).__name__})", False, str(exc))
    finally:
        lab.cleanup()
        print("cleanup: holders killed, all lab netns/interfaces/rules destroyed")
    passed = sum(1 for _n, ok, _d in RESULTS if ok)
    print(f"\nRESULT: {passed}/{len(RESULTS)} checks PASS")
    return 0 if passed == len(RESULTS) and RESULTS else 1



# --------------------------------------------------------------------------
# In-namespace helpers (invoked via nsenter by the orchestrator)
# --------------------------------------------------------------------------
def _ready():
    print("READY", flush=True)


def cmd_udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    _ready()
    while True:
        data, addr = s.recvfrom(65535)
        s.sendto(data + f" src={addr[0]}:{addr[1]}".encode(), addr)


def cmd_udp_sink(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind(("0.0.0.0", port))
    _ready()
    while True:
        s.recvfrom(65535)


def cmd_tcp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(8)
    _ready()
    while True:
        conn, _addr = s.accept()
        with conn:
            data = conn.recv(4096)
            conn.sendall(b"SDWANLITE-BIZ-OK:" + data)


def cmd_tcp_client(host, port):
    with socket.create_connection((host, port), timeout=10) as s:
        s.sendall(b"business-probe")
        print(s.recv(4096).decode())


def cmd_udp_src_check(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    s.sendto(b"SRCCHECK", (host, port))
    data, _addr = s.recvfrom(65535)
    m = re.search(rb"src=([\d.]+):", data)
    print(json.dumps({"seen_src": m.group(1).decode() if m else None}))


def cmd_dns_server(bind_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind_ip, 53))
    _ready()
    while True:
        data, addr = s.recvfrom(2048)
        if len(data) < 12:
            continue
        qid = data[:2]
        # question section: labels until 0, then qtype+qclass
        off = 12
        labels = []
        while off < len(data) and data[off]:
            labels.append(data[off + 1:off + 1 + data[off]].decode())
            off += data[off] + 1
        question = data[12:off + 5]
        header = qid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4)
                  + socket.inet_aton(HUB_LAN_HOST))
        s.sendto(header + question + answer, addr)


def cmd_dns_query(server, name):
    qid = 0x5D57
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    query = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname \
        + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    t0 = time.monotonic()
    s.sendto(query, (server, 53))
    data, _addr = s.recvfrom(2048)
    rtt = (time.monotonic() - t0) * 1000
    off = 12
    while data[off]:
        off += data[off] + 1
    off += 5  # root label + qtype + qclass
    answer = None
    if off + 12 <= len(data):
        rdlen = struct.unpack_from("!H", data, off + 10)[0]
        if rdlen == 4:
            answer = socket.inet_ntoa(data[off + 12:off + 16])
    print(json.dumps({"query": name, "answer": answer,
                      "rtt_ms": round(rtt, 2)}))


def cmd_bulk_sender(host, port, duration, mbps, size):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    payload = b"B" * size
    interval = size * 8 / (mbps * 1e6)  # seconds per packet at target rate
    end = time.monotonic() + duration
    next_t = time.monotonic()
    sent = 0
    while time.monotonic() < end:
        for _ in range(25):
            try:
                s.sendto(payload, (host, port))
                sent += 1
            except OSError:
                pass  # queue full is the point; keep offering load
        next_t += interval * 25
        delay = next_t - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        elif delay < -0.5:
            next_t = time.monotonic()
    print(json.dumps({"bulk_sent_packets": sent}))


def cmd_voice_client(host, port, count, pps, filler=140):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    interval = 1.0 / pps
    sent_at = {}
    rtts = []
    seq = 0
    next_send = time.monotonic()
    deadline = next_send + count * interval + 1.5
    while time.monotonic() < deadline:
        now = time.monotonic()
        if seq < count and now >= next_send:
            payload = struct.pack("!Id", seq, now) + b"V" * filler
            try:
                s.sendto(payload, (host, port))
                sent_at[seq] = now
            except OSError:
                pass
            seq += 1
            next_send += interval
        timeout = max(0.0, min(next_send, deadline) - time.monotonic()) \
            if seq < count else max(0.0, deadline - time.monotonic())
        ready, _, _ = select.select([s], [], [], min(timeout, 0.05))
        if ready:
            try:
                while True:
                    data, _addr = s.recvfrom(65535)
                    rseq, _ts = struct.unpack_from("!Id", data, 0)
                    if rseq in sent_at:
                        rtts.append((rseq,
                                     (time.monotonic()
                                      - sent_at.pop(rseq)) * 1000))
            except BlockingIOError:
                pass
        if seq >= count and not sent_at:
            break
    received = len(rtts)
    # Jitter = mean absolute difference of successive RTTs in sequence
    # order (not arrival order), so reordering does not inflate it.
    by_seq = [rtt for _seq, rtt in sorted(rtts)]
    jitter = (sum(abs(b - a) for a, b in zip(by_seq, by_seq[1:]))
              / (len(by_seq) - 1)) if len(by_seq) > 1 else None
    ordered = sorted(by_seq)
    print(json.dumps({
        "sent": count, "received": received,
        "loss_pct": round(100.0 * (count - received) / count, 2),
        "rtt_min_ms": round(ordered[0], 2) if received else None,
        "rtt_avg_ms": round(sum(ordered) / received, 2) if received else None,
        "rtt_p50_ms": round(ordered[received // 2], 2) if received else None,
        "rtt_p95_ms": round(ordered[min(received - 1, int(received * 0.95))], 2)
        if received else None,
        "rtt_max_ms": round(ordered[-1], 2) if received else None,
        "jitter_ms": round(jitter, 2) if jitter is not None else None,
    }))


if __name__ == "__main__":
    # Guard first, for the orchestrator AND every helper subcommand:
    # no entry point of this file runs outside the isolated namespace.
    require_isolated_userns()
    args = sys.argv[1:]
    if not args:
        sys.exit(main())
    cmd, rest = args[0], args[1:]
    if cmd == "wg-set":
        wg_set_device(json.load(sys.stdin))
    elif cmd == "wg-get":
        print(json.dumps(wg_get_device(rest[0])))
    elif cmd == "udp-echo":
        cmd_udp_echo(int(rest[0]))
    elif cmd == "udp-sink":
        cmd_udp_sink(int(rest[0]))
    elif cmd == "tcp-server":
        cmd_tcp_server(int(rest[0]))
    elif cmd == "tcp-client":
        cmd_tcp_client(rest[0], int(rest[1]))
    elif cmd == "udp-src-check":
        cmd_udp_src_check(rest[0], int(rest[1]))
    elif cmd == "dns-server":
        cmd_dns_server(rest[0])
    elif cmd == "dns-query":
        cmd_dns_query(rest[0], rest[1])
    elif cmd == "bulk-sender":
        cmd_bulk_sender(rest[0], int(rest[1]), float(rest[2]),
                        float(rest[3]), int(rest[4]))
    elif cmd == "voice-client":
        cmd_voice_client(rest[0], int(rest[1]), int(rest[2]), float(rest[3]),
                         int(rest[4]) if len(rest) > 4 else 140)
    else:
        print(f"unknown subcommand {cmd}", file=sys.stderr)
        sys.exit(2)
