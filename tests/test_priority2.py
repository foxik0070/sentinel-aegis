"""--once without side effects, late network, rules update result, list guards, weak settings, big stats line."""
import json
import os

from sentinel_aegis import __main__ as m
from sentinel_aegis.block import Blocker, MAX_ENTRIES
from sentinel_aegis.eve import EveTail, last_json_line
from sentinel_aegis.protect import Protector
from sentinel_aegis.aggregate import Aggregator, parse_networks


def _cfg(tmp_path):
    cfg = m.load_config(None)
    cfg.update(state_dir=str(tmp_path / "state"), agent_config=str(tmp_path / "none.yaml"), eve=str(tmp_path / "eve.json"),
               stats=str(tmp_path / "stats.json"), ports=[])
    cfg["sentinel"]["url"] = "https://192.0.2.1"
    return cfg


def test_once_touches_neither_rules_nor_files(monkeypatch, tmp_path):
    os.makedirs(tmp_path / "state")
    stored = json.dumps({"rev": "r", "items": [{"ip": "203.0.113.7", "until": 0}]})
    (tmp_path / "state" / "blocklist.json").write_text(stored)
    ran = []
    monkeypatch.setattr(Blocker, "_nft", lambda self, items: ran.append(items) or "")
    monkeypatch.setattr(Blocker, "_network_known", lambda self: True)
    monkeypatch.setattr(m.system, "run", lambda *a, **k: (0, ""))
    d = m.Daemon(_cfg(tmp_path), dry=True)
    d.collect()
    assert ran == []
    assert sorted(os.listdir(tmp_path / "state")) == ["blocklist.json"]
    assert (tmp_path / "state" / "blocklist.json").read_text() == stored


def test_once_does_not_remember_the_connection(tmp_path):
    api = {"url": "https://sentinel.example.org"}
    assert m._remember_connection(str(tmp_path), api, True, write=False) == api
    assert os.listdir(tmp_path) == []


def test_empty_answers_at_start_are_asked_again(monkeypatch, tmp_path):
    nets, version = [], [None]
    monkeypatch.setattr(m.system, "run", lambda *a, **k: (1, ""))
    monkeypatch.setattr(m.system, "ipv6_networks", lambda: list(nets))
    monkeypatch.setattr(m.system, "suricata_version", lambda: version[0])
    d = m.Daemon(_cfg(tmp_path))
    d._static_info()
    nets.append("2001:db8::/64")
    version[0] = "7.0.1"
    assert d._static_info()["suricata_version"] == "7.0.1"
    assert any(n.version == 6 for n in d.agg.nets)


def test_rules_update_is_reported_when_the_unit_has_finished(monkeypatch, tmp_path):
    unit = {"ActiveState": "inactive", "SubState": "dead", "Result": "success", "InactiveExitTimestampMonotonic": "1"}
    monkeypatch.setattr(m.system, "unit_state", lambda name: dict(unit))
    monkeypatch.setattr(m.system, "run", lambda *a, **k: (0, ""))
    d = m.Daemon(_cfg(tmp_path))
    d.run_commands([{"id": 7, "cmd": "rules_update"}])
    d._finish_rules()                          # queued, not started yet
    assert d.command_results == []
    unit.update(ActiveState="activating", SubState="start", InactiveExitTimestampMonotonic="2")
    d._finish_rules()
    assert d.command_results == []
    d._save()
    again = m.Daemon(_cfg(tmp_path))           # a restart meanwhile does not forget it
    unit.update(ActiveState="failed", SubState="failed", Result="exit-code")
    again._finish_rules()
    (r,) = again.command_results
    assert r["id"] == 7 and r["ok"] is False and "exit-code" in r["output"]


def test_home_devices_are_not_dropped():
    p = Protector([], "", None, home=lambda: parse_networks(["10.20.30.0/24"]))
    assert p.reason("10.20.30.5") == "a device of the home network"
    assert p.reason("203.0.113.7") == ""


def test_a_huge_list_is_refused_and_the_one_in_place_stays(monkeypatch, tmp_path):
    monkeypatch.setattr(Blocker, "_nft", lambda self, items: "")
    b = Blocker(str(tmp_path))
    b.update({"rev": "a", "items": [{"ip": "203.0.113.7", "until": 0}]})
    b.update({"rev": "b", "items": [{"ip": "203.0.113.7", "until": 0}] * (MAX_ENTRIES + 1)})
    assert b.status()["rev"] == "a" and b.status()["count"] == 1
    assert "refused" in b.status()["error"]
    b.update({"rev": "a", "items": [{"ip": "203.0.113.7", "until": 0}]})
    assert b.status()["error"] == ""


def test_weak_settings_are_said(capsys, tmp_path):
    cfg = _cfg(tmp_path)
    cfg["sentinel"]["verify_tls"] = False
    m.warn_weak_settings(cfg)
    out = capsys.readouterr().out
    assert "verify_tls is off" in out and "never_block is empty" in out
    cfg["sentinel"]["verify_tls"], cfg["never_block"] = True, ["192.0.2.1"]
    m.warn_weak_settings(cfg)
    assert capsys.readouterr().out == ""


def test_unused_event_types_are_not_parsed(tmp_path):
    p = tmp_path / "eve.json"
    p.write_text("")
    t = EveTail(str(p), wanted=Aggregator.EVENTS)
    t.read()
    with open(p, "a") as f:
        for kind in ("stats", "alert", "fileinfo", "flow"):
            f.write(json.dumps({"event_type": kind}, separators=(",", ":")) + "\n")
        f.write('{"no_type": 1}\n')
    assert [e.get("event_type") for e in t.read()] == ["alert", "flow", None]
    assert t.offset == p.stat().st_size


def test_stats_line_longer_than_the_first_chunk(tmp_path):
    p = tmp_path / "stats.json"
    big = {"event_type": "stats", "stats": {"uptime": 5, "threads": {"W#%d" % i: {"x": "y" * 100} for i in range(2000)}}}
    p.write_text(json.dumps({"stats": {"uptime": 1}}) + "\n" + json.dumps(big) + "\n")
    assert p.stat().st_size > 200000
    assert last_json_line(str(p))["stats"]["uptime"] == 5
    assert m.suricata_stats(str(p))["uptime"] == 5


# The shapes Suricata writes (7: the DNS name in the event; 8: a list of queries). Made up, not a capture.
def test_events_of_suricata_7_and_8():
    a = Aggregator(parse_networks(["192.0.2.0/24"]))
    a.add({"event_type": "dns", "src_ip": "192.0.2.10", "dns": {"type": "query", "rrname": "Seven.example.org", "rrtype": "A"}})
    a.add({"event_type": "dns", "src_ip": "192.0.2.10",
           "dns": {"type": "request", "version": 3, "queries": [{"rrname": "eight.example.org", "rrtype": "AAAA"}]}})
    assert sorted(d["name"] for d in a.summary()["dns"]) == ["eight.example.org", "seven.example.org"]


# What Sentinel does with each field of a report (state_aegis.ingest and _left_out). A new field fails here until
# the server either stores it or it is listed as ignored on purpose.
STORED = {"host", "version", "status", "ports", "suricata", "hw", "alerts", "command_results", "blocklist", "settings", "flows", "macs",
          "dns", "tls", "http", "alerts_dropped", "anomalies", "names_dropped", "flows_dropped", "flows_dropped_bytes",
          "truncated"}
# device_names and dns_odd are sent for a server that will show them; protocol is for it to tell the shapes apart
IGNORED = {"interval", "ts", "protocol", "device_names", "dns_odd"}


def test_every_field_of_a_report_is_known_to_the_server(monkeypatch, tmp_path):
    monkeypatch.setattr(m.system, "run", lambda *a, **k: (1, ""))
    report = m.Daemon(_cfg(tmp_path)).collect()
    assert set(report) - STORED - IGNORED == set()
