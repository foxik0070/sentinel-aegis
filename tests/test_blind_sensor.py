"""Audit of 2026-12-27: a sensor that sees nothing must not look healthy, and nobody in the network may silence it."""
import io
import json
import os
import re
import time
import urllib.error

import pytest

from sentinel_aegis import __main__ as m
from sentinel_aegis import aggregate, system
from sentinel_aegis.aggregate import Aggregator, parse_networks
from sentinel_aegis.block import Blocker
from sentinel_aegis.eve import EveTail

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NETS = parse_networks(["192.168.0.0/16"])


@pytest.fixture
def daemon(tmp_path, monkeypatch):
    monkeypatch.setattr(system, "run", lambda *a, **k: (0, ""))
    cfg = m.load_config(None)
    cfg.update(state_dir=str(tmp_path / "state"), eve=str(tmp_path / "eve.json"), stats=str(tmp_path / "stats.json"))
    cfg["sentinel"]["url"] = "https://192.0.2.1"
    return m.Daemon(cfg)


def _write(path, *events, mode="a"):
    with open(path, mode) as f:
        for ev in events:
            f.write((ev if isinstance(ev, str) else json.dumps(ev)) + "\n")


def _flow(src="192.168.1.5", dst="203.0.113.1", out=100, port=443):
    return {"event_type": "flow", "src_ip": src, "dest_ip": dst, "dest_port": port, "proto": "TCP",
            "flow": {"bytes_toserver": out, "bytes_toclient": 0, "pkts_toserver": 1, "pkts_toclient": 0}}


def _alert(sev=3, **kw):
    return {"event_type": "alert", "timestamp": "2026-12-27T10:00:00.000000+0100", "alert": {"severity": sev, "signature_id": 1}, **kw}


# ── What the sensor says about its sight ─────────────────────────────────

def test_a_missing_log_is_reported(daemon):
    st = daemon.collect()["status"]["eve"]
    assert st["error"] == "missing" and st["age"] is None


def test_the_age_of_the_last_event_is_reported(daemon, tmp_path):
    _write(daemon.cfg["eve"], _flow())
    old = time.time() - 7200
    os.utime(daemon.cfg["eve"], (old, old))
    st = daemon.collect()["status"]["eve"]
    assert st["error"] == "" and 7190 < st["age"] < 7210
    _write(daemon.cfg["eve"], _flow())
    r = daemon.collect()
    assert r["status"]["eve"]["age"] == 0 and len(r["flows"]) == 1


def test_the_age_of_the_statistics_and_the_disk_of_the_logs_are_reported(daemon):
    _write(daemon.cfg["stats"], {"timestamp": "x", "stats": {"uptime": 5}})
    old = time.time() - 7 * 86400
    os.utime(daemon.cfg["stats"], (old, old))
    r = daemon.collect()
    assert r["suricata"]["age"] >= 7 * 86400 - 5 and r["suricata"]["uptime"] == 5
    assert r["hw"]["log_disk"]["total"] > 0


def _refuse(monkeypatch, path):
    real = open

    def refused(p, *a, **k):
        if p == path:
            raise PermissionError(13, "Permission denied", p)
        return real(p, *a, **k)
    monkeypatch.setattr("builtins.open", refused)


def test_an_unreadable_log_is_reported_and_the_service_is_not_ready(daemon, monkeypatch):
    _write(daemon.cfg["eve"], _flow())
    sent, said = [], []
    monkeypatch.setattr(m, "post", lambda sc, payload, timeout=15: (sent.append(payload), {})[1])
    monkeypatch.setattr(m.notify, "send", lambda x: said.append(x) or True)

    def one_cycle(s):
        m._stop = True
    monkeypatch.setattr(m.time, "sleep", one_cycle)
    monkeypatch.setattr(m, "_stop", False)
    with monkeypatch.context() as mp:
        _refuse(mp, daemon.cfg["eve"])
        daemon.loop()
    assert sent[0]["status"]["eve"]["error"] == "unreadable" and "READY=1" not in said
    m._stop = False
    daemon.loop()
    assert sent[1]["status"]["eve"]["error"] == "" and "READY=1" in said


def test_the_unit_renews_the_right_to_read():
    unit = open(os.path.join(ROOT, "service", "sentinel-aegis.service")).read()
    pre = re.findall(r"^ExecStartPre=-\+/bin/sh -c '(.*)'$", unit, re.M)
    assert len(pre) == 2 and "$" not in "".join(pre)            # systemd would replace a variable itself
    assert "setfacl -R -P -m u:sentinel-aegis:rX /var/log/suricata" in pre[0] and "setfacl -d" in pre[0]
    assert "/etc/sentinel-aegis/config.yaml" in pre[1]


# ── The reports always get through ───────────────────────────────────────

def test_long_texts_do_not_make_an_endless_report(daemon, monkeypatch):
    long = "\u4e2d" * 300
    for _ in range(4):
        for i in range(500):
            daemon.agg.add(_alert(http={k: long for k in ("hostname", "url", "http_user_agent", "http_refer", "redirect")}))
        daemon.pending_alerts = daemon.collect()["alerts"]
    p = daemon.collect()
    assert len(m.encode(p)) > 16 * 1024 * 1024
    assert m.fit(p, m.MAX_BODY) <= m.MAX_BODY
    assert len(p["alerts"]) == 2000 and p["truncated"] == ["details"]


def test_a_report_refused_as_too_big_is_sent_smaller(daemon, monkeypatch):
    limit, got = 200000, []

    def post(sc, payload, timeout=15):
        size = len(m.encode(payload))
        if size > limit:
            raise urllib.error.HTTPError("u", 413, "too big", {}, io.BytesIO())
        got.append(payload)
        return {}
    monkeypatch.setattr(m, "post", post)
    for i in range(300):
        daemon.agg.add(_alert(sev=1 if i == 7 else 3, http={"url": "x" * 300, "hostname": "y" * 300}, flow_id=i))
    for i in range(3000):
        daemon.agg.add(_flow(dst="203.0.%d.%d" % (i // 250, i % 250), out=i))
    assert daemon.cycle() is True
    assert 7 in [a["flow_id"] for a in got[0]["alerts"]] and "details" in got[0]["truncated"]
    assert daemon.max_body <= limit * 2 and daemon.pending_alerts == []
    assert daemon.cycle() is True and "truncated" not in got[1]


def test_a_server_that_refuses_everything_does_not_loop(daemon, monkeypatch):
    tries = []

    def post(sc, payload, timeout=15):
        tries.append(1)
        raise urllib.error.HTTPError("u", 413, "too big", {}, io.BytesIO())
    monkeypatch.setattr(m, "post", post)
    assert daemon.cycle() is False and len(tries) == 1


def test_a_clock_set_back_does_not_pause_the_reports(daemon, monkeypatch):
    cycles, clock, wall = [], [100.0], [1e9]

    def sleep(s):
        clock[0] += s
        wall[0] += s
        if len(cycles) == 1:
            wall[0] = 1e9 - 3600
        if clock[0] > 400:
            m._stop = True
    monkeypatch.setattr(m.time, "sleep", sleep)
    monkeypatch.setattr(m.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(m.time, "time", lambda: wall[0])
    monkeypatch.setattr(m, "_stop", False)
    daemon.cycle = lambda: cycles.append(clock[0])
    daemon.loop()
    m._stop = False
    assert len(cycles) == 6


# ── Reading the log ──────────────────────────────────────────────────────

def test_the_end_of_a_rotated_log_is_read(tmp_path):
    p = str(tmp_path / "eve.json")
    _write(p, {"n": 0})
    t = EveTail(p)
    assert t.read() == []
    _write(p, {"n": 1}, {"n": 2})
    os.rename(p, p + ".1")
    _write(p, {"n": 3})
    got = []
    while True:
        got += t.read()
        if not t.more:
            break
    assert [e["n"] for e in got] == [1, 2, 3]
    _write(p, {"n": 4})
    assert t.read() == [{"n": 4}] and not t.more


def test_the_rotated_log_is_read_in_batches_and_over_a_restart(tmp_path):
    p = str(tmp_path / "eve.json")
    _write(p, {"n": 0})
    EveTail(p).read()
    t = EveTail(p, {"inode": os.stat(p).st_ino, "offset": os.path.getsize(p)}, max_lines=2)
    _write(p, *[{"n": i} for i in range(1, 6)])
    os.rename(p, p + "-20261227")
    _write(p, {"n": 6})
    got = t.read()
    t = EveTail(p, t.position(), max_lines=2)
    for _ in range(6):
        got += t.read()
    assert [e["n"] for e in got] == [1, 2, 3, 4, 5, 6]


def test_one_odd_event_does_not_take_the_others(daemon):
    _write(daemon.cfg["eve"], "{}")
    daemon.collect()
    _write(daemon.cfg["eve"], "[1]", {"event_type": "flow", "src_ip": "192.168.1.5", "flow": "text"}, _flow())
    r = daemon.collect()
    assert len(r["flows"]) == 1 and r["status"]["eve"]["bad"] == 2


# ── Counting ─────────────────────────────────────────────────────────────

def test_a_scan_does_not_hide_a_big_upload():
    a = Aggregator(NETS)
    for i in range(3 * aggregate.MAX_FLOWS):
        a.add(_flow(dst="203.%d.%d.%d" % (i // 62500, i // 250 % 250, i % 250), out=60))
    a.add(_flow(src="192.168.1.9", out=9 * 10 ** 9))
    s = a.summary()
    assert len(s["flows"]) == aggregate.MAX_FLOWS and max(f["out"] for f in s["flows"]) == 9 * 10 ** 9
    assert s["flows_dropped"] == 2 * aggregate.MAX_FLOWS + 1 and s["flows_dropped_bytes"] == 60 * s["flows_dropped"]


def test_names_over_the_limit_are_counted(monkeypatch):
    monkeypatch.setattr(aggregate, "MAX_NAMES", 3)
    a = Aggregator(NETS)
    for i in range(5):
        a.add({"event_type": "tls", "src_ip": "192.168.1.5", "tls": {"sni": "h%d.example.org" % i}})
    assert len(a.summary()["tls"]) == 3 and a.summary()["names_dropped"] == 2


def test_dns_queries_of_both_suricata_versions():
    a = Aggregator(NETS)
    a.add({"event_type": "dns", "src_ip": "192.168.1.5", "dns": {"type": "query", "rrname": "a.example.org", "rrtype": "A"}})
    a.add({"event_type": "dns", "src_ip": "192.168.1.5", "dns": {"version": 3, "type": "request", "queries": [
        {"rrname": "b.example.org", "rrtype": "A"}, {"rrname": "c.example.org", "rrtype": "AAAA"}]}})
    a.add({"event_type": "dns", "src_ip": "192.168.1.5", "dns": {"version": 3, "type": "response", "queries": [{"rrname": "d"}]}})
    assert [(d["name"], d["type"]) for d in a.summary()["dns"]] == [
        ("a.example.org", "A"), ("b.example.org", "A"), ("c.example.org", "AAAA")]


@pytest.mark.parametrize("configured,counted", [(["192.168.0.0/16"], 1), (["192.168.0.0/16", "fd00::/8"], 0)])
def test_ipv6_traffic_of_the_own_network_is_counted(daemon, monkeypatch, configured, counted):
    monkeypatch.setattr(system, "run", lambda cmd, timeout=20: (0, (
        "3: br0    inet6 2001:db8:1:2::10/64 scope global dynamic\\ valid_lft 1sec\n"
        "3: br0    inet6 fe80::1/64 scope link\n3: br0    inet6 2001:db8:9::1/128 scope global\n") if "-6" in cmd else ""))
    assert system.ipv6_networks() == ["2001:db8:1:2::/64"]
    daemon.cfg["home_networks"] = configured
    _write(daemon.cfg["eve"], "{}")
    daemon.eve.read()
    _write(daemon.cfg["eve"], _flow(src="2001:db8:1:2::77", dst="2001:db8:ffff::1", out=7 * 10 ** 9))
    assert len(daemon.collect()["flows"]) == counted


@pytest.mark.parametrize("local,sent", [("2026-12-27T10:00:00.000000+0100", "2026-12-27T09:00:00+00:00"),
                                        ("2026-12-26T22:30:00.500000-0600", "2026-12-27T04:30:00.500000+00:00"),
                                        (None, None), ("odd", "odd")])
def test_the_time_of_an_alert_is_utc(local, sent):
    assert aggregate.compact_alert({"timestamp": local})["ts"] == sent


# ── Blocking ─────────────────────────────────────────────────────────────

def _nft(tmp_path):
    """Remembers the table like the real one: `-f -` creates it, a deleted file is a flushed ruleset."""
    p = tmp_path / "nft"
    p.write_text('#!/bin/sh\nT=%s/table\nif [ "$1" = -f ]; then cat > $T; echo x >> $T.log; '
                 'elif [ -f $T ]; then echo "table bridge sentinel_aegis"; fi\n' % tmp_path)
    p.chmod(0o755)
    return str(p), tmp_path / "table", tmp_path / "table.log"


def test_blocks_removed_by_a_flush_come_back(tmp_path):
    nft, table, log = _nft(tmp_path)
    b = Blocker(str(tmp_path), nft=nft)
    b.verify()
    assert not log.exists()                                     # nothing to block, nothing is asked or created
    b.update({"rev": "r1", "items": [{"ip": "203.0.113.9", "until": 0}]})
    b.verify()
    assert log.read_text().count("x") == 1                      # in place: left alone
    table.unlink()
    b.verify()
    assert "203.0.113.9" in table.read_text() and b.status()["error"] == "" and b.rev == "r1"


def test_the_report_checks_the_table_first(daemon, monkeypatch):
    order = []
    monkeypatch.setattr(daemon.blocker, "verify", lambda: order.append("verify"))
    monkeypatch.setattr(daemon.blocker, "status", lambda: order.append("status"))
    daemon.collect()
    assert order == ["verify", "status"]
