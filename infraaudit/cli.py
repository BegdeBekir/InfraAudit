"""InfraAudit — network infrastructure weaknesses: Cisco Smart Install left on (TCP 4786, CVE-2018-0171 class), device
configurations readable over TFTP, and first-hop redundancy (HSRP / VRRP) with no or plain-text authentication, which lets
any host on the segment take over the default gateway. Detection only: the Smart Install probe is Cisco's own
identification message, TFTP transfers are aborted after the first block, HSRP / VRRP are only listened to."""
from __future__ import annotations

import asyncio
import functools
import select
import socket
import struct
import time

from . import __version__
from . import _core as core

SMI_PROBE = bytes.fromhex("000000010000000100000004000000080000000100000000")
SMI_REPLY = bytes.fromhex("000000040000000000000003000000080000000100000000")
TFTP_FILES = ["startup-config", "running-config", "router-confg", "network-confg", "switch-confg", "cisconet.cfg", "ciscortr.cfg",
              "config.text", "vlan.dat", "backup.cfg", "config.cfg"]
CONFIG_MARKERS = (b"hostname ", b"version ", b"interface ", b"enable secret", b"enable password", b"snmp-server", b"username ",
                  b"set system", b"config system", b"!\n", b"crypto ")
HSRP_STATES = {0: "initial", 1: "learn", 2: "listen", 4: "speak", 8: "standby", 16: "active"}


# --- Smart Install ------------------------------------------------------------------------------------------------------

def smart_install(host: str, port: int, timeout: float) -> bool | None:
    """True: Smart Install client answered the identification probe; False: port open, other answer; None: closed."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
    try:
        s.settimeout(timeout)
        s.sendall(SMI_PROBE)
        data = b""
        while len(data) < len(SMI_REPLY):
            chunk = s.recv(len(SMI_REPLY) - len(data))
            if not chunk:
                break
            data += chunk
        return data == SMI_REPLY
    except OSError:
        return False
    finally:
        s.close()


# --- TFTP ---------------------------------------------------------------------------------------------------------------

def tftp_probe(host: str, filename: str, timeout: float, port: int = 69) -> dict:
    """RRQ for filename; reads block 1 only, then aborts the transfer with an ERROR packet. Content is not kept."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(struct.pack(">H", 1) + filename.encode() + b"\x00octet\x00", (host, port))
        data, addr = s.recvfrom(65536)
    except OSError:
        return {"answer": False}
    try:
        op = struct.unpack(">H", data[:2])[0] if len(data) >= 2 else 0
        if op == 3:
            block = data[4:]
            try:
                s.sendto(struct.pack(">HH", 5, 0) + b"transfer aborted\x00", addr)
            except OSError:
                pass
            low = block.lower()
            return {"answer": True, "exists": True, "first_block": len(block), "more": len(block) == 512,
                    "config": sum(m in low for m in CONFIG_MARKERS) >= 2, "secrets": any(m in low for m in (b"enable secret",
                                                                                                         b"enable password", b"username ", b"snmp-server community", b"key "))}
        if op == 5:
            code = struct.unpack(">H", data[2:4])[0] if len(data) >= 4 else 0
            return {"answer": True, "exists": False, "error": code, "message": data[4:].split(b"\x00")[0].decode("latin-1", "replace")}
        return {"answer": True, "exists": False}
    finally:
        s.close()


def udp_closed(host: str, port: int, timeout: float) -> bool:
    """A connected UDP socket sees the ICMP port-unreachable as ConnectionRefusedError: the port is closed."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(min(timeout, 1.5))
    try:
        s.connect((host, port))
        s.send(struct.pack(">H", 1) + b"infraaudit-probe\x00octet\x00")
        s.recv(1024)
        return False
    except ConnectionRefusedError:
        return True
    except OSError:
        return False
    finally:
        s.close()


def tftp_check(host: str, args) -> dict | None:
    if udp_closed(host, 69, args.timeout):
        return None
    answered, found = False, []
    for name in args.tftp_files:
        r = tftp_probe(host, name, args.timeout)
        answered = answered or r["answer"]
        if r.get("exists"):
            found.append(dict(r, file=name))
    return {"server": True, "files": found} if answered else None


# --- host audit ---------------------------------------------------------------------------------------------------------

def audit(host: str, args):
    rows, findings = [], []
    if not args.no_smart_install:
        smi = smart_install(host, 4786, args.timeout)
        if smi is not None:
            rows.append({"kind": "smart-install", "host": host, "port": 4786, "detail": "Smart Install client" if smi else "port open, not SMI",
                         "group": "", "auth": ""})
            if smi:
                findings.append(core.Finding(host, 4786, "infra-smart-install", "Cisco Smart Install enabled", "high",
                                             "%s answers the Smart Install identification message on TCP 4786. Smart Install has no "
                                             "authentication: anyone who reaches the port can make the switch copy its configuration to "
                                             "a TFTP server, replace it, or change its IOS image (Cisco advisory cisco-sa-20180328-smi2, "
                                             "CVE-2018-0171 for the remote code execution)." % host, {"port": 4786},
                                             "Run 'no vstack' on every switch that is not an active Smart Install director; block TCP 4786."))
    if not args.no_tftp:
        t = tftp_check(host, args)
        if t:
            rows.append({"kind": "tftp", "host": host, "port": 69, "detail": "TFTP server; readable: %s" % (", ".join(f["file"] for f in t["files"]) or "none of the tested names"),
                         "group": "", "auth": ""})
            for f in t["files"]:
                sev = "high" if f["config"] or f["secrets"] else "medium"
                findings.append(core.Finding(host, 69, "infra-tftp-file", "%s readable over TFTP from %s" % (f["file"], host), sev,
                                             "TFTP has no authentication and %s returned the first block of '%s'%s%s. The transfer was "
                                             "aborted after %d bytes and nothing was stored." % (
                                                 host, f["file"], " — it looks like a device configuration" if f["config"] else "",
                                                 " containing credential lines (enable secret / username / community)" if f["secrets"] else "",
                                                 f["first_block"]), {"file": f["file"], "looks_like_config": f["config"], "credential_lines": f["secrets"]},
                                             "Remove configuration files from TFTP servers; use SCP / SFTP for config backups."))
            if not t["files"] and args.report_tftp:
                findings.append(core.Finding(host, 69, "infra-tftp-server", "TFTP server on %s" % host, "info",
                                             "A TFTP server answers (no configuration found under the tested names).", {},
                                             "Make sure only intended files are served."))
    return (rows, findings) if rows else None


# --- passive HSRP / VRRP ------------------------------------------------------------------------------------------------

def parse_hsrp(data: bytes) -> dict | None:
    if len(data) >= 20 and data[0] == 0:  # HSRPv1
        auth = data[8:16]
        return {"version": 1, "state": HSRP_STATES.get(data[2], str(data[2])), "priority": data[5], "group": data[6],
                "auth": "text", "secret": auth.rstrip(b"\x00").decode("latin-1", "replace"), "vip": socket.inet_ntoa(data[16:20])}
    if len(data) >= 4 and data[0] in (1, 3, 4):  # HSRPv2 TLVs
        out = {"version": 2, "auth": "none", "secret": "", "group": None, "vip": "", "priority": None, "state": ""}
        p = 0
        while p + 2 <= len(data):
            t, n = data[p], data[p + 1]
            v = data[p + 2:p + 2 + n]
            if t == 1 and n >= 40:  # Group State TLV: ver, opcode, state, ip ver, group, MAC(6), prio, hello, hold, VIP(16)
                out["state"] = HSRP_STATES.get(v[2], str(v[2]))
                out["group"] = struct.unpack(">H", v[4:6])[0]
                out["priority"] = struct.unpack(">I", v[12:16])[0]
                out["vip"] = socket.inet_ntoa(v[24:28]) if v[3] == 4 else socket.inet_ntop(socket.AF_INET6, v[24:40])
            elif t == 3:
                out["auth"], out["secret"] = "text", v.rstrip(b"\x00").decode("latin-1", "replace")
            elif t == 4:
                out["auth"] = "md5"
            p += 2 + n
        return out if out["group"] is not None else None
    return None


def parse_vrrp(packet: bytes) -> dict | None:
    """packet = IP header + VRRP (raw socket)."""
    if len(packet) < 20:
        return None
    ihl = (packet[0] & 0x0F) * 4
    d = packet[ihl:]
    if len(d) < 8 or d[0] >> 4 not in (2, 3) or d[0] & 0x0F != 1:
        return None
    ver, vrid, prio, count = d[0] >> 4, d[1], d[2], d[3]
    if ver == 2:
        auth_type = d[4]
        vips = [socket.inet_ntoa(d[8 + 4 * i:12 + 4 * i]) for i in range(count) if len(d) >= 12 + 4 * i]
        secret = d[8 + 4 * count:16 + 4 * count].rstrip(b"\x00").decode("latin-1", "replace") if auth_type == 1 else ""
        auth = {0: "none", 1: "text", 2: "ah"}.get(auth_type, str(auth_type))
    else:
        vips = [socket.inet_ntoa(d[8 + 4 * i:12 + 4 * i]) for i in range(count) if len(d) >= 12 + 4 * i]
        auth, secret = "none (VRRPv3 has no authentication)", ""
    return {"version": ver, "group": vrid, "priority": prio, "vip": ", ".join(vips), "auth": auth, "secret": secret}


def listen_fhrp(seconds: float, iface_ip: str) -> tuple[dict, list]:
    seen, errors, socks = {}, [], {}
    for group, port, kind in (("224.0.0.2", 1985, "hsrp"), ("224.0.0.102", 1985, "hsrp")):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            s.bind(("", port))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(iface_ip or "0.0.0.0"))
            socks[s] = kind
        except OSError as e:
            errors.append("HSRP %s: %s" % (group, e))
    try:
        r = socket.socket(socket.AF_INET, socket.SOCK_RAW, 112)
        r.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.18") + socket.inet_aton(iface_ip or "0.0.0.0"))
        socks[r] = "vrrp"
    except OSError as e:
        errors.append("VRRP raw socket: %s" % e)
    end = time.monotonic() + seconds
    try:
        while socks and time.monotonic() < end:
            ready, _, _ = select.select(list(socks), [], [], min(1.0, max(0.0, end - time.monotonic())))
            for s in ready:
                try:
                    data, addr = s.recvfrom(4096)
                except OSError:
                    continue
                m = parse_hsrp(data) if socks[s] == "hsrp" else parse_vrrp(data)
                if m:
                    key = (addr[0], socks[s], m["group"])
                    seen[key] = dict(m, protocol=socks[s].upper(), count=seen.get(key, {}).get("count", 0) + 1)
    finally:
        for s in socks:
            s.close()
    return seen, errors


def fhrp_results(seen: dict, show: bool) -> tuple[list, list]:
    rows, findings = [], []
    for (src, kind, group), m in sorted(seen.items(), key=lambda kv: (kv[0][1], kv[0][2], kv[0][0])):
        secret = m["secret"] if show or m["secret"] in ("cisco", "") else m["secret"][:1] + "***"
        rows.append({"kind": kind, "host": src, "port": 1985 if kind == "hsrp" else "", "detail": "%sv%d group %s vip %s prio %s %s" % (
            m["protocol"], m["version"], group, m["vip"], m["priority"], m.get("state", "")), "group": group,
            "auth": m["auth"] + (" '%s'" % secret if m["auth"] == "text" else "")})
        if m["auth"] in ("md5", "ah"):
            continue
        weak = "no authentication" if m["auth"].startswith("none") else ("the default plain-text key 'cisco'" if m["secret"] == "cisco"
                                                                         else "a plain-text key (visible to anyone on the segment)")
        findings.append(core.Finding(src, rows[-1]["port"] or 0, "infra-%s-weak-auth" % kind, "%s group %s (%s) uses %s" % (m["protocol"], group, m["vip"], weak),
                                     "medium", "%s advertisements for virtual gateway %s are protected by %s. Any host on the segment can "
                                     "send a higher-priority advertisement, become the active gateway and see (or drop) all routed traffic of "
                                     "the segment." % (m["protocol"], m["vip"], weak), {"protocol": m["protocol"], "version": m["version"],
                                                                                         "group": group, "vip": m["vip"], "auth": m["auth"]},
                                     "Use MD5 authentication (HSRP 'standby authentication md5 key-string', VRRP AH / key-chain) and "
                                     "filter FHRP multicast from access ports."))
    return rows, findings


async def run(args) -> int:
    targets = core.build_targets(args, services=("smart-install", "tftp", "cisco-smi"), ports=(4786, 69))
    hosts = list(dict.fromkeys(t.host for t in targets))
    if not hosts and not args.listen:
        raise core.TargetError("give targets and / or --listen SECONDS for HSRP / VRRP")
    report = core.Report("infraaudit", __version__, targets=len(hosts))
    tasks = []
    if args.listen:
        tasks.append(asyncio.to_thread(listen_fhrp, args.listen, args.iface))
    if hosts:
        tasks.append(core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "hosts"))
    out = await asyncio.gather(*tasks)
    if args.listen:
        seen, errors = out.pop(0)
        for e in errors:
            core.warn("%s (run as root / administrator)" % e)
        rows, findings = fhrp_results(seen, args.show_secrets)
        report.results += rows
        report.findings += findings
    if hosts:
        for r in out[0]:
            if r:
                report.results += r[0]
                report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("kind", "KIND"), ("port", "PORT"), ("detail", "DETAIL"), ("auth", "AUTH")]


def parser():
    p = core.base_parser("infraaudit", "Network infrastructure: Cisco Smart Install (4786), configuration files on TFTP, HSRP / VRRP "
                         "without real authentication (passive).", __version__,
                         epilog="examples:\n  infraaudit 10.0.0.0/24\n  sudo infraaudit --listen 60\n"
                                "  infraaudit --from scan.json --tftp-files startup-config,core-sw1-confg -o infra.json")
    g = p.add_argument_group("options")
    g.add_argument("--listen", type=int, default=0, metavar="SECONDS", help="listen for HSRP / VRRP advertisements (root for VRRP)")
    g.add_argument("--iface", default="", metavar="IP", help="local IPv4 address of the interface to listen on")
    g.add_argument("--no-smart-install", action="store_true", help="skip the Smart Install probe")
    g.add_argument("--no-tftp", action="store_true", help="skip TFTP")
    g.add_argument("--tftp-files", type=lambda s: [x for x in s.split(",") if x], default=TFTP_FILES,
                   help="file names to request (default: common Cisco / generic config names)")
    g.add_argument("--report-tftp", action="store_true", help="also report TFTP servers with no matching file (info)")
    g.add_argument("--show-secrets", action="store_true", help="print non-default HSRP / VRRP plain-text keys")
    p.set_defaults(timeout=3.0, concurrency=64, no_targets_ok=lambda a: bool(a.listen))
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)

