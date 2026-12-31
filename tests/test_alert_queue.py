"""Alerts that could not be sent wait for the next cycle: bounded (newest kept), in order, and gone once they were delivered."""
import os
import stat
import urllib.error

from sentinel_aegis import __main__ as m


class _Agg:
    """Stands in for the aggregator: every cycle yields the alerts the test put in `next`."""
    def __init__(self):
        self.next = []

    def add(self, ev):
        pass

    def summary(self):
        return {"alerts": list(self.next)}

    def reset(self):
        pass


def _daemon(monkeypatch, tmp_path):
    cfg = m.load_config(None)
    cfg["state_dir"] = str(tmp_path)
    cfg["agent_config"] = str(tmp_path / "none.yaml")
    cfg["sentinel"]["url"] = "https://192.0.2.1"
    d = m.Daemon(cfg)
    d.agg = _Agg()
    for name in ("memory", "uptime", "unit_active", "file_mtime", "process_rss", "temperatures", "load1", "disk", "npu", "port",
                 "suricata_version", "rule_sources"):
        monkeypatch.setattr(m.system, name, (lambda *a, _empty=name in ("memory", "disk"), **k: {} if _empty else None), raising=False)
    monkeypatch.setattr(m, "suricata_stats", lambda p: {})
    monkeypatch.setattr(m.system.CpuUsage, "usage", lambda self: 0, raising=False)
    return d


def _down(monkeypatch):
    def fail(*a, **k):
        raise urllib.error.URLError("unreachable")
    monkeypatch.setattr(m, "post", fail)


def _up(monkeypatch, sent):
    monkeypatch.setattr(m, "post", lambda sc, payload, timeout=15: (sent.append(payload), {})[1])


def test_alerts_wait_while_sentinel_is_down_and_go_out_in_order(monkeypatch, tmp_path):
    d = _daemon(monkeypatch, tmp_path)
    _down(monkeypatch)
    d.agg.next = [{"n": 1}]
    assert d.cycle() is False
    d.agg.next = [{"n": 2}]
    assert d.cycle() is False
    sent = []
    _up(monkeypatch, sent)
    d.agg.next = [{"n": 3}]
    assert d.cycle() is True
    assert [a["n"] for a in sent[0]["alerts"]] == [1, 2, 3]
    assert d.pending_alerts == []


def test_status_reports_whether_it_runs_as_root(monkeypatch, tmp_path):
    d = _daemon(monkeypatch, tmp_path)
    monkeypatch.setattr(m.os, "geteuid", lambda: 0)
    assert d.collect()["status"]["running_as_root"] is True
    d.static_at = 0                                        # force a refresh, the cache would otherwise hide the change
    monkeypatch.setattr(m.os, "geteuid", lambda: 183)
    assert d.collect()["status"]["running_as_root"] is False


def test_delivered_alerts_are_not_sent_again(monkeypatch, tmp_path):
    d = _daemon(monkeypatch, tmp_path)
    sent = []
    _up(monkeypatch, sent)
    d.agg.next = [{"n": 1}]
    d.cycle()
    d.agg.next = []
    d.cycle()
    assert sent[1]["alerts"] == []


def test_the_queue_is_bounded_and_keeps_the_newest(monkeypatch, tmp_path):
    d = _daemon(monkeypatch, tmp_path)
    _down(monkeypatch)
    for start in range(0, 3000, 1000):
        d.agg.next = [{"n": i} for i in range(start, start + 1000)]
        d.cycle()
    assert len(d.pending_alerts) == m.MAX_PENDING_ALERTS == 2000
    assert d.pending_alerts[0]["n"] == 1000 and d.pending_alerts[-1]["n"] == 2999
    sent = []
    _up(monkeypatch, sent)
    d.agg.next = []
    assert d.cycle() is True
    assert len(sent[0]["alerts"]) == 2000 and d.pending_alerts == []


# ── token file permissions at start ──────────────────────────────────────────────────────────────────────────────────

def test_a_readable_token_file_is_tightened_and_reported(tmp_path, capsys):
    p = tmp_path / "agent_token"
    p.write_text("secret-value")
    os.chmod(p, 0o644)
    assert m.check_token_file({"token_file": str(p)}) == "tightened"
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    out = capsys.readouterr().out
    assert "0644" in out and "secret-value" not in out                  # the mode is named, the token never printed


def test_a_private_token_file_and_a_missing_one_say_nothing(tmp_path, capsys):
    p = tmp_path / "agent_token"
    p.write_text("x")
    os.chmod(p, 0o600)
    assert m.check_token_file({"token_file": str(p)}) == "ok"
    assert m.check_token_file({"token_file": str(tmp_path / "none")}) == "missing"
    assert capsys.readouterr().out == ""


def test_read_token_follows_the_agent_moving_its_file(tmp_path, monkeypatch):
    """Not configured explicitly: re-resolved every call, so the agent moving its token (once, to its own
    directory) while this process keeps running is not a stale path stuck from process start (found live: a
    sensor kept sending an empty token and was refused, until its own restart)."""
    old, new = tmp_path / "old" / "agent_token", tmp_path / "new" / "agent_token"
    old.parent.mkdir()
    old.write_text("old-token")
    monkeypatch.setattr(m, "AGENT_TOKEN_FILES", (str(new), str(old)))
    sc = {"token_file": None, "token": None}
    assert m.read_token(sc) == "old-token"
    new.parent.mkdir()
    new.write_text("new-token")
    old.unlink()
    assert m.read_token(sc) == "new-token"


def test_group_read_on_the_token_is_the_acl_mask_not_a_leak(tmp_path, monkeypatch):
    monkeypatch.setattr(m, "_has_acl", lambda path: True)
    p = tmp_path / "token"
    p.write_text("t")
    p.chmod(0o640)
    assert m.check_token_file({"token_file": str(p)}) == "ok"
    assert p.stat().st_mode & 0o777 == 0o640


def test_group_read_without_an_acl_is_tightened(tmp_path, monkeypatch):
    monkeypatch.setattr(m, "_has_acl", lambda path: False)
    p = tmp_path / "token"
    p.write_text("t")
    p.chmod(0o640)
    assert m.check_token_file({"token_file": str(p)}) == "tightened"


# ── what is kept when there are too many ─────────────────────────────────────────────────────────────────────────────

def _alert(n, severity):
    return {"event_type": "alert", "timestamp": n, "alert": {"severity": severity}}


def test_a_flood_of_minor_alerts_does_not_push_out_a_serious_one():
    from sentinel_aegis import aggregate as a
    agg = a.Aggregator([])
    for n in range(a.MAX_ALERTS):
        agg.add(_alert(n, 3))
    agg.add(_alert("serious", 1))
    agg.add(_alert("late minor", 3))
    s = agg.summary()
    kept = [x["ts"] for x in s["alerts"]]
    assert len(kept) == a.MAX_ALERTS and s["alerts_dropped"] == 2
    assert kept == list(range(a.MAX_ALERTS - 1)) + ["serious"]     # order of arrival, the newest minor one gave way


def test_the_waiting_queue_drops_minor_alerts_first(monkeypatch, tmp_path):
    d = _daemon(monkeypatch, tmp_path)
    _down(monkeypatch)
    d.agg.next = [{"n": 0, "severity": 1}]
    d.cycle()
    d.agg.next = [{"n": i, "severity": 3} for i in range(1, m.MAX_PENDING_ALERTS + 5)]
    d.cycle()
    assert len(d.pending_alerts) == m.MAX_PENDING_ALERTS
    assert [a["n"] for a in d.pending_alerts[:2]] == [0, 6]


def test_the_table_of_hardware_addresses_is_capped():
    from sentinel_aegis import aggregate as a
    agg = a.Aggregator(a.parse_networks(["10.0.0.0/8"]))
    for i in range(a.MAX_MACS + 100):
        agg.add({"event_type": "flow", "src_ip": "10.%d.%d.1" % (i // 250, i % 250), "dest_ip": "192.0.2.1",
                 "ether": {"src_macs": ["02:00:00:00:00:01"]}})
    assert len(agg.macs) == a.MAX_MACS
    first = "10.0.0.1"
    agg.add({"event_type": "flow", "src_ip": first, "dest_ip": "192.0.2.1", "ether": {"src_macs": ["02:00:00:00:00:02"]}})
    assert agg.macs[first] == "02:00:00:00:00:02"
