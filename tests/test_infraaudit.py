import argparse
import socket
import struct
import threading

from infraaudit import cli

CONFIG = b"!\nversion 15.2\nhostname sw1\nenable secret 5 $1$abc\nusername admin password 7 0822\ninterface Vlan1\n" * 20


def args(**kw):
    a = argparse.Namespace(timeout=1.0, no_smart_install=False, no_tftp=False, tftp_files=["startup-config", "router-confg"],
                           report_tftp=False, show_secrets=False)
    a.__dict__.update(kw)
    return a


# --- Smart Install against a local listener -------------------------------------------------------------------------------

def tcp_server(reply):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        c, _ = srv.accept()
        c.settimeout(2)
        try:
            if c.recv(64) == cli.SMI_PROBE and reply:
                c.sendall(reply)
        except OSError:
            pass
        c.close()
        srv.close()
    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]


def test_smart_install_detected():
    assert cli.smart_install("127.0.0.1", tcp_server(cli.SMI_REPLY), 2) is True


def test_smart_install_other_service():
    assert cli.smart_install("127.0.0.1", tcp_server(b"SSH-2.0-OpenSSH_9.6\r\n"), 2) is False


def test_smart_install_closed():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.smart_install("127.0.0.1", port, 1) is None


# --- TFTP against a local server --------------------------------------------------------------------------------------------

def tftp_server(files):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(3)
    aborts = []

    def serve():
        try:
            while True:
                data, addr = s.recvfrom(1024)
                name = data[2:].split(b"\x00")[0].decode()
                t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                t.bind(("127.0.0.1", 0))
                t.settimeout(1)
                if name in files:
                    t.sendto(struct.pack(">HH", 3, 1) + files[name][:512], addr)
                    try:
                        aborts.append(t.recvfrom(100)[0][:2])
                    except OSError:
                        pass
                else:
                    t.sendto(struct.pack(">HH", 5, 1) + b"File not found\x00", addr)
                t.close()
        except OSError:
            pass
    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1], aborts


def test_tftp_config_found_and_aborted():
    port, aborts = tftp_server({"router-confg": CONFIG})
    r = cli.tftp_probe("127.0.0.1", "router-confg", 2, port)
    assert r["exists"] and r["config"] and r["secrets"] and r["first_block"] == 512 and r["more"]
    assert "first" not in r and "data" not in r  # nothing of the content is kept
    import time
    time.sleep(0.2)
    assert aborts == [b"\x00\x05"]  # the transfer was aborted with an ERROR packet


def test_tftp_not_found():
    port, _ = tftp_server({})
    r = cli.tftp_probe("127.0.0.1", "startup-config", 2, port)
    assert r == {"answer": True, "exists": False, "error": 1, "message": "File not found"}


def test_tftp_non_config_file_is_medium(monkeypatch):
    monkeypatch.setattr(cli, "udp_closed", lambda h, p, t: False)
    monkeypatch.setattr(cli, "smart_install", lambda h, p, t: None)
    monkeypatch.setattr(cli, "tftp_probe", lambda h, n, t: {"answer": True, "exists": n == "startup-config", "first_block": 40,
                                                            "more": False, "config": False, "secrets": False})
    rows, findings = cli.audit("10.0.0.1", args())
    assert rows[0]["kind"] == "tftp" and [(f.check, f.severity) for f in findings] == [("infra-tftp-file", "medium")]


def test_tftp_closed_port_skips_probes(monkeypatch):
    monkeypatch.setattr(cli, "udp_closed", lambda h, p, t: True)
    monkeypatch.setattr(cli, "smart_install", lambda h, p, t: None)
    called = []
    monkeypatch.setattr(cli, "tftp_probe", lambda *a: called.append(a))
    assert cli.audit("10.0.0.1", args()) is None and called == []


def test_report_tftp_server(monkeypatch):
    monkeypatch.setattr(cli, "udp_closed", lambda h, p, t: False)
    monkeypatch.setattr(cli, "smart_install", lambda h, p, t: False)
    monkeypatch.setattr(cli, "tftp_probe", lambda h, n, t: {"answer": True, "exists": False})
    rows, findings = cli.audit("10.0.0.1", args(report_tftp=True))
    assert [r["kind"] for r in rows] == ["smart-install", "tftp"] and [f.check for f in findings] == ["infra-tftp-server"]


# --- HSRP / VRRP parsing ---------------------------------------------------------------------------------------------------

def hsrp_v1(key=b"cisco"):
    return bytes([0, 0, 16, 3, 10, 110, 10, 0]) + key.ljust(8, b"\x00") + socket.inet_aton("10.0.0.1")


def hsrp_v2(auth=None):
    group = bytes([2, 0, 16, 4]) + struct.pack(">H", 7) + b"\xaa" * 6 + struct.pack(">I", 120)
    group += struct.pack(">II", 3000, 10000) + socket.inet_aton("10.0.0.254") + b"\x00" * 12
    out = bytes([1, len(group)]) + group
    if auth == "text":
        out += bytes([3, 8]) + b"s3cret\x00\x00"
    elif auth == "md5":
        out += bytes([4, 28]) + b"\x00" * 28
    return out


def vrrp(auth_type=0, ver=2, key=b""):
    ip = bytes([0x45, 0, 0, 40]) + b"\x00" * 4 + bytes([255, 112, 0, 0]) + socket.inet_aton("10.0.0.3") + socket.inet_aton("224.0.0.18")
    body = bytes([(ver << 4) | 1, 20, 100, 1, auth_type, 1, 0, 0]) + socket.inet_aton("10.0.0.2") + key.ljust(8, b"\x00")
    return ip + body


def test_parse_hsrp():
    m = cli.parse_hsrp(hsrp_v1())
    assert m == {"version": 1, "state": "active", "priority": 110, "group": 10, "auth": "text", "secret": "cisco", "vip": "10.0.0.1"}
    v2 = cli.parse_hsrp(hsrp_v2("text"))
    assert v2["version"] == 2 and v2["group"] == 7 and v2["vip"] == "10.0.0.254" and v2["secret"] == "s3cret" and v2["priority"] == 120
    assert cli.parse_hsrp(hsrp_v2("md5"))["auth"] == "md5" and cli.parse_hsrp(hsrp_v2())["auth"] == "none"
    assert cli.parse_hsrp(b"\x09") is None


def test_parse_vrrp():
    assert cli.parse_vrrp(vrrp())["auth"] == "none" and cli.parse_vrrp(vrrp())["vip"] == "10.0.0.2"
    m = cli.parse_vrrp(vrrp(1, key=b"pass"))
    assert m["auth"] == "text" and m["secret"] == "pass"
    assert cli.parse_vrrp(vrrp(2))["auth"] == "ah"
    assert cli.parse_vrrp(vrrp(ver=3))["auth"].startswith("none")
    assert cli.parse_vrrp(b"\x45" + b"\x00" * 10) is None


def test_fhrp_results():
    seen = {("10.0.0.3", "hsrp", 10): dict(cli.parse_hsrp(hsrp_v1()), protocol="HSRP", count=3),
            ("10.0.0.4", "hsrp", 7): dict(cli.parse_hsrp(hsrp_v2("text")), protocol="HSRP", count=1),
            ("10.0.0.5", "hsrp", 8): dict(cli.parse_hsrp(hsrp_v2("md5")), protocol="HSRP", count=1),
            ("10.0.0.6", "vrrp", 20): dict(cli.parse_vrrp(vrrp()), protocol="VRRP", count=2)}
    seen[("10.0.0.5", "hsrp", 8)]["group"] = 8
    rows, findings = cli.fhrp_results(seen, show=False)
    titles = sorted(f.title for f in findings)
    assert len(rows) == 4 and len(findings) == 3
    assert "HSRP group 10 (10.0.0.1) uses the default plain-text key 'cisco'" in titles
    assert any("plain-text key" in t and "group 7" in t for t in titles) and any(t.startswith("VRRP group 20") for t in titles)
    assert "s***" in str(rows) and "s3cret" not in str(rows)
    rows, _ = cli.fhrp_results(seen, show=True)
    assert "s3cret" in str(rows)


def test_parser():
    a = cli.parser().parse_args(["--listen", "10"])
    assert a.no_targets_ok(a) and a.tftp_files == cli.TFTP_FILES
