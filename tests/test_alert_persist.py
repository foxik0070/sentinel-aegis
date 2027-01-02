"""Alerts and command results survive a restart, a broken answer and a sensor that is not confirmed yet."""
import http.client

from sentinel_aegis import __main__ as m
from test_alert_queue import _daemon, _down, _up


def test_waiting_alerts_survive_a_restart(monkeypatch, tmp_path):
    d = _daemon(monkeypatch, tmp_path)
    _down(monkeypatch)
    d.agg.next = [{"n": 1}]
    d.command_results = [{"id": 7, "ok": True, "output": ""}]
    d.cycle()
    d2 = _daemon(monkeypatch, tmp_path)
    sent = []
    _up(monkeypatch, sent)
    assert d2.cycle() is True
    assert sent[0]["alerts"] == [{"n": 1}]
    assert sent[0]["command_results"] == [{"id": 7, "ok": True, "output": ""}]
    d3 = _daemon(monkeypatch, tmp_path)
    assert d3.pending_alerts == [] and d3.command_results == []


def test_the_queue_is_on_disk_before_the_report_is_sent(monkeypatch, tmp_path):
    d = _daemon(monkeypatch, tmp_path)

    def killed(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(m, "post", killed)
    d.agg.next = [{"n": 1}]
    try:
        d.cycle()
    except KeyboardInterrupt:
        pass
    assert _daemon(monkeypatch, tmp_path).pending_alerts == [{"n": 1}]


def test_an_unexpected_answer_keeps_the_alerts(monkeypatch, tmp_path):
    d = _daemon(monkeypatch, tmp_path)
    for n, answer in enumerate((http.client.IncompleteRead(b""), ["not", "an", "object"], RuntimeError("odd"))):
        def post(*a, answer=answer, **k):
            if isinstance(answer, Exception):
                raise answer
            return answer
        monkeypatch.setattr(m, "post", post)
        d.agg.next = [{"n": n}]
        assert d.cycle() is False
    assert [a["n"] for a in d.pending_alerts] == [0, 1, 2]


def test_an_unconfirmed_sensor_keeps_its_alerts_and_says_so_once(monkeypatch, tmp_path, capsys):
    d = _daemon(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "post", lambda *a, **k: {"status": "ok", "alerts": 0, "commands": [], "unconfirmed": True})
    d.agg.next = [{"n": 1}]
    assert d.cycle() is False
    d.agg.next = []
    assert d.cycle() is False
    assert d.pending_alerts == [{"n": 1}]
    assert capsys.readouterr().out.count("superadmin") == 1
    sent = []
    _up(monkeypatch, sent)
    assert d.cycle() is True
    assert sent[0]["alerts"] == [{"n": 1}] and d.pending_alerts == []


def test_the_count_of_dropped_alerts_is_not_lost_with_a_failed_report(monkeypatch, tmp_path):
    d = _daemon(monkeypatch, tmp_path)
    _down(monkeypatch)
    d.agg.next = [{"n": i} for i in range(m.MAX_PENDING_ALERTS + 3)]
    d.cycle()
    sent = []
    _up(monkeypatch, sent)
    d2 = _daemon(monkeypatch, tmp_path)
    d2.cycle()
    d2.agg.next = []
    d2.cycle()
    assert sent[0]["alerts_dropped"] == 3
    assert "alerts_dropped" not in sent[1]
