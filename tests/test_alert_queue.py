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
    cfg["sentinel"]["url"] = "http://192.0.2.1"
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
