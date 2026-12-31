import json
import socket
import ssl
import urllib.error

import pytest

from sentinel_aegis import __main__ as m
from sentinel_aegis import system
from sentinel_aegis.aggregate import Aggregator, parse_networks
from sentinel_aegis.block import Blocker

NETS = parse_networks(["192.0.2.0/24"])


def _daemon(tmp_path, **own):
    cfg = dict(m.read_config(None), state_dir=str(tmp_path), eve=str(tmp_path / "eve.json"),
               stats=str(tmp_path / "stats.json"), **own)
    cfg["sentinel"] = {"url": "https://sentinel.example.org", "host": "sensor-1", "token": "t~t"}
    return m.Daemon(cfg, dry=True)


@pytest.fixture(autouse=True)
def _no_commands(monkeypatch):
    monkeypatch.setattr(system, "run", lambda cmd, timeout=20: (-1, ""))


def test_device_names_from_dhcp_and_mdns():
    a = Aggregator(NETS)
    a.add({"event_type": "dhcp", "dhcp": {"client_mac": "02:00:00:00:00:01", "hostname": "cam\x1b-1"}})
    a.reset()                                   # the address comes in a later interval
    a.add({"event_type": "dhcp", "dhcp": {"client_mac": "02:00:00:00:00:01", "assigned_ip": "192.0.2.7"}})
    a.add({"event_type": "mdns", "mdns": {"type": "response", "answers": [
        {"rrname": "printer.local", "a": "192.0.2.8"}, {"rrname": "outside.local", "a": "203.0.113.1"},
        {"rrname": "_http._tcp.local"}]}})
    assert a.summary()["device_names"] == [
        {"ip": "192.0.2.7", "name": "cam-1", "mac": "02:00:00:00:00:01"},
        {"ip": "192.0.2.8", "name": "printer.local", "mac": None}]


def test_nxdomain_and_long_names_are_counted_per_device():
    a = Aggregator(NETS)
    long = "a" * 70 + ".example.org"
    a.add({"event_type": "dns", "src_ip": "192.0.2.5", "dest_port": 53, "dns": {"type": "query", "rrname": long}})
    a.add({"event_type": "dns", "src_ip": "192.0.2.5", "dest_port": 53,
           "dns": {"type": "request", "queries": [{"rrname": "b." * 36 + "ip6.arpa"}]}})
    a.add({"event_type": "dns", "src_ip": "203.0.113.53", "src_port": 53, "dest_ip": "192.0.2.5",
           "dns": {"type": "answer", "rcode": "NXDOMAIN"}})
    a.add({"event_type": "dns", "src_ip": "192.0.2.5", "dest_port": 53, "dns": {"type": "response", "rcode": "NXDOMAIN"}})
    a.add({"event_type": "dns", "src_ip": "192.0.2.5", "dest_port": 53, "dns": {"type": "response", "rcode": "NOERROR"}})
    assert a.summary()["dns_odd"] == [{"ip": "192.0.2.5", "nxdomain": 2, "long": 1}]


def test_errors_are_put_into_words():
    url = "https://sentinel.example.org:5050"

    def http(code):
        return urllib.error.HTTPError(url, code, "x", {}, None)

    assert "token" in m.explain(http(401), url) and "approve" in m.explain(http(403), url)
    assert "DNS" in m.explain(urllib.error.URLError(socket.gaierror(-2, "x")), url)
    assert "certificate" in m.explain(urllib.error.URLError(ssl.SSLCertVerificationError("bad")), url)
    assert "refused the connection" in m.explain(urllib.error.URLError(ConnectionRefusedError()), url)
    assert "in time" in m.explain(TimeoutError(), url)


def test_a_lasting_error_is_said_once_then_hourly(monkeypatch, capsys):
    now = [1000.0]
    monkeypatch.setattr(m.time, "monotonic", lambda: now[0])
    r = m.Repeated()
    for _ in range(3):
        r.failed("push", "down")
    now[0] += m.SAY_AGAIN
    r.failed("push", "down")
    r.over("back")
    r.over("back")
    assert capsys.readouterr().out.splitlines() == [
        "[-] push: down", "[-] push still (4 times): down", "[+] back after 4 failed"]


def test_cards_of_the_bridge_are_reported_when_no_configured_port_is_in_one(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(system, "physical", lambda n: n.startswith("enp"))
    monkeypatch.setattr(system, "port", lambda n: {"up": True} if n != "aeg-mt" else None)
    d = _daemon(tmp_path)
    ports = d._ports({"br0": {"enp1s0": True, "enp2s0": True, "veth1": True}})
    assert "enp1s0" in ports and "enp2s0" in ports and "veth1" not in ports
    d._ports({"br0": {"enp1s0": True}})
    said = capsys.readouterr().out
    assert said.count("none of the configured ports") == 1 and said.count("uplink_port aeg-mt") == 1
    assert "enp1s0" not in _daemon(tmp_path, ports=["aeg-mt", "br0"])._ports({"br0": {"aeg-mt": True, "enp1s0": True}})


def test_a_member_that_left_the_bridge_is_down(tmp_path, capsys):
    d = _daemon(tmp_path)
    assert d._bridges({"br0": {"aeg-mt": True, "aeg-sw": True}}) == {"br0": {"aeg-mt": True, "aeg-sw": True}}
    assert d._bridges({"br0": {"aeg-mt": True}}) == {"br0": {"aeg-mt": True, "aeg-sw": False}}
    d._bridges({"br0": {"aeg-mt": True}})
    assert capsys.readouterr().out.count("aeg-sw of the bridge br0 is down") == 1


def test_clock_is_asked_again_until_synchronized(tmp_path, monkeypatch, capsys):
    answers = [False, True]
    monkeypatch.setattr(system, "ntp_synced", lambda: answers.pop(0))
    d = _daemon(tmp_path)
    assert d._static_info()["ntp_synced"] is False
    assert d._static_info()["ntp_synced"] is True
    assert d._static_info()["ntp_synced"] is True and not answers
    assert "not synchronized" in capsys.readouterr().out


def test_counters_of_the_drop_rules(tmp_path):
    nft = tmp_path / "nft"
    nft.write_text('#!/bin/sh\ncase "$*" in "-t list table"*) echo "  ip saddr @blocked4 counter packets 3 bytes 180 drop";'
                   ' echo "  ip daddr @blocked4 counter packets 2 bytes 100 drop";; *) cat >/dev/null;; esac\n')
    nft.chmod(0o755)
    b = Blocker(str(tmp_path), nft=str(nft))
    b.update({"rev": "r1", "items": [{"ip": "203.0.113.9"}]})
    assert "dropped" not in b.status()
    b.verify()
    assert b.status()["dropped"] == {"packets": 5, "bytes": 280}


def test_check_says_what_is_missing_and_stores_nothing(tmp_path, monkeypatch, capsys):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("eve: %s\nstate_dir: %s\nagent_config: %s\nsentinel: {url: 'https://sentinel.example.org', token_file: %s}\n"
                   % (tmp_path / "eve.json", tmp_path / "state", tmp_path / "none", tmp_path / "token"))
    (tmp_path / "token").write_text("t~t")
    sent = []

    def post(sc, payload, timeout=15):
        sent.append(payload)
        raise urllib.error.HTTPError(sc["url"], 400, "invalid host", {}, None)

    monkeypatch.setattr(m, "post", post)
    assert m.main(["-c", str(cfg), "--check"]) == 1
    out = capsys.readouterr().out
    assert "FAIL events of Suricata" in out and "OK   token" in out and "OK   Sentinel" in out and "t~t" not in out
    assert sent == [{}] and not (tmp_path / "state").exists()
