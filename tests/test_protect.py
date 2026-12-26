"""The sensor never drops the router, the name server, itself, Sentinel or what the operator names, whatever the list from Sentinel says."""
import json
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel_aegis import protect  # noqa: E402
from sentinel_aegis.block import Blocker  # noqa: E402


def _fake_nft(tmp_path):
    log = tmp_path / "nft.log"
    script = tmp_path / "nft"
    script.write_text('#!/bin/sh\ncat >> %s\necho --- >> %s\n' % (log, log))
    script.chmod(0o755)
    return str(script), log


def _prot(tmp_path, monkeypatch, never=None, host="sentinel.example.org"):
    r4 = tmp_path / "route"
    r4.write_text("Iface\tDestination\tGateway\tFlags\n"
                  "eth0\t00000000\t0100A8C0\t0003\n"        # default via 192.168.0.1
                  "eth0\t0000A8C0\t00000000\t0001\n")
    rv = tmp_path / "resolv"
    rv.write_text("nameserver 192.168.0.53\nnameserver 2001:db8::53\nsearch lan\n")
    orig_gw, orig_ns = protect.default_gateways, protect.name_servers
    monkeypatch.setattr(protect, "default_gateways", lambda: orig_gw(str(r4), "/nonexistent"))
    monkeypatch.setattr(protect, "name_servers", lambda: orig_ns((str(rv),)))
    monkeypatch.setattr(protect.socket, "getaddrinfo", lambda h, p: [(0, 0, 0, "", ("198.51.100.7", 0))])
    runner = lambda cmd: (0, "2: eth0    inet 192.168.0.2/24 brd 192.168.0.255 scope global eth0\n2: eth0    inet6 fe80::1/64 scope link\n")
    return protect.Protector(never_block=never, sentinel_url="https://%s:5050" % host, runner=runner)


def test_what_is_protected_and_why(tmp_path, monkeypatch):
    p = _prot(tmp_path, monkeypatch, never=["10.9.0.0/16", "203.0.113.5"])
    assert p.reason("192.168.0.1") == "default gateway"
    assert p.reason("192.168.0.53") == "name server" and p.reason("2001:db8::53") == "name server"
    assert p.reason("192.168.0.2") == "address of this machine"
    assert p.reason("198.51.100.7") == "Sentinel server"
    assert "never_block" in p.reason("10.9.4.4") and "never_block" in p.reason("203.0.113.5")
    for ip in ("127.0.0.1", "169.254.1.1", "224.0.0.1", "::1", "0.0.0.0", "fe80::5"):
        assert p.reason(ip), ip
    assert p.reason("not-an-address") == "not an address"
    assert p.reason("8.8.4.4") == "" and p.reason("2001:db8:ffff::1") == ""      # an ordinary outside address is blockable


def test_a_list_that_names_the_router_is_applied_without_it_and_says_so(tmp_path, monkeypatch):
    nft, log = _fake_nft(tmp_path)
    b = Blocker(str(tmp_path), nft=nft, protector=_prot(tmp_path, monkeypatch))
    b.update({"rev": "r9", "items": [{"ip": "192.168.0.1", "until": 0}, {"ip": "203.0.113.77", "until": 0}, {"ip": "198.51.100.7", "until": 0}]})
    sent = log.read_text()
    assert "203.0.113.77" in sent and "192.168.0.1" not in sent and "198.51.100.7" not in sent
    st = b.status()
    assert st["count"] == 1 and st["rev"] == "r9" and not st["error"]
    assert {(s["ip"], s["reason"]) for s in st["skipped"]} == {("192.168.0.1", "default gateway"), ("198.51.100.7", "Sentinel server")}


def test_a_list_of_only_protected_addresses_leaves_no_rules(tmp_path, monkeypatch):
    nft, log = _fake_nft(tmp_path)
    b = Blocker(str(tmp_path), nft=nft, protector=_prot(tmp_path, monkeypatch))
    b.update({"rev": "r1", "items": [{"ip": "192.168.0.1", "until": 0}]})
    assert "add element" not in log.read_text() and b.status()["count"] == 0


def test_the_stored_list_is_protected_again_at_restore(tmp_path, monkeypatch):
    nft, log = _fake_nft(tmp_path)
    (tmp_path / "blocklist.json").write_text(json.dumps({"rev": "old", "items": [{"ip": "192.168.0.1", "until": 0}, {"ip": "203.0.113.9", "until": 0}]}))
    b = Blocker(str(tmp_path), nft=nft, protector=_prot(tmp_path, monkeypatch))
    b.restore()
    assert "203.0.113.9" in log.read_text() and "192.168.0.1" not in log.read_text()


def test_the_real_proc_files_parse_without_error():
    # on any machine: the readers never raise, even where /proc/net/route has no default route
    assert isinstance(protect.default_gateways(), set) and isinstance(protect.name_servers(), set)
