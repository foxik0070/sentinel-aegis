import json
import os

from sentinel_aegis.aggregate import Aggregator, MAX_ALERTS, parse_networks
from sentinel_aegis.eve import EveTail, last_json_line
from sentinel_aegis import __main__ as m

NETS = parse_networks(["10.20.30.0/24"])


def _write(path, events, mode="a"):
    with open(path, mode) as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


def test_tail_starts_at_end_then_follows(tmp_path):
    p = tmp_path / "eve.json"
    _write(p, [{"n": 1}])
    t = EveTail(str(p))
    assert t.read() == []            # old history is not replayed
    _write(p, [{"n": 2}])
    assert t.read() == [{"n": 2}]


def test_tail_resumes_from_saved_position(tmp_path):
    p = tmp_path / "eve.json"
    _write(p, [{"n": 1}])
    t = EveTail(str(p))
    t.read()
    _write(p, [{"n": 2}])
    t2 = EveTail(str(p), t.position())
    assert t2.read() == [{"n": 2}]


def test_tail_follows_rotation_and_skips_partial_line(tmp_path):
    p = tmp_path / "eve.json"
    _write(p, [{"n": 1}])
    t = EveTail(str(p))
    t.read()
    os.rename(p, tmp_path / "eve.json.1")
    _write(p, [{"n": 3}], mode="w")
    with open(p, "a") as f:
        f.write('{"n": 4')           # still being written
    assert t.read() == [{"n": 3}]
    with open(p, "a") as f:
        f.write('}\n')
    assert t.read() == [{"n": 4}]


def test_last_json_line(tmp_path):
    p = tmp_path / "stats.json"
    _write(p, [{"a": 1}, {"a": 2}])
    assert last_json_line(str(p)) == {"a": 2}


def _flow(src, dst, ts_b, tc_b, port=443):
    return {"event_type": "flow", "src_ip": src, "dest_ip": dst, "dest_port": port,
            "proto": "TCP", "app_proto": "tls",
            "flow": {"bytes_toserver": ts_b, "bytes_toclient": tc_b,
                     "pkts_toserver": 1, "pkts_toclient": 1},
            "ether": {"src_macs": ["aa:bb:cc:00:00:01"], "dest_macs": ["aa:bb:cc:00:00:02"]}}


def test_flow_direction_is_from_the_local_device():
    a = Aggregator(NETS)
    a.add(_flow("10.20.30.10", "1.1.1.1", 100, 5000))       # device -> internet
    inbound = _flow("8.8.8.8", "10.20.30.10", 70, 30, port=22)  # internet -> device
    inbound["ether"] = {"src_macs": ["aa:bb:cc:00:00:09"], "dest_macs": ["aa:bb:cc:00:00:01"]}
    a.add(inbound)
    s = a.summary()
    by_peer = {f["peer"]: f for f in s["flows"]}
    assert by_peer["1.1.1.1"]["out"] == 100 and by_peer["1.1.1.1"]["in"] == 5000
    assert by_peer["8.8.8.8"]["out"] == 30 and by_peer["8.8.8.8"]["in"] == 70
    assert s["macs"]["10.20.30.10"] == "aa:bb:cc:00:00:01"


def test_external_only_flow_is_ignored():
    a = Aggregator(NETS)
    a.add(_flow("1.1.1.1", "8.8.8.8", 1, 1))
    assert a.summary()["flows"] == []


def test_alerts_are_capped_and_counted():
    a = Aggregator(NETS)
    ev = {"event_type": "alert", "src_ip": "1.2.3.4", "dest_ip": "10.20.30.10",
          "alert": {"signature_id": 1, "signature": "x", "severity": 2,
                    "metadata": {"confidence": ["High"]}}}
    for _ in range(MAX_ALERTS + 3):
        a.add(ev)
    s = a.summary()
    assert len(s["alerts"]) == MAX_ALERTS and s["alerts_dropped"] == 3
    assert s["alerts"][0]["metadata"]["confidence"] == ["High"]


def test_dns_tls_http_counted_per_client():
    a = Aggregator(NETS)
    for _ in range(2):
        a.add({"event_type": "dns", "src_ip": "10.20.30.5",
               "dns": {"type": "query", "rrname": "Example.COM", "rrtype": "A"}})
    a.add({"event_type": "dns", "src_ip": "10.20.30.5", "dns": {"type": "answer", "rrname": "x"}})
    a.add({"event_type": "tls", "src_ip": "10.20.30.5", "tls": {"sni": "a.example"}})
    a.add({"event_type": "http", "src_ip": "10.20.30.5", "http": {"hostname": "b.example"}})
    s = a.summary()
    assert s["dns"] == [{"ip": "10.20.30.5", "name": "example.com", "type": "A", "n": 2}]
    assert s["tls"][0]["name"] == "a.example" and s["http"][0]["name"] == "b.example"


def test_only_whitelisted_commands_run(monkeypatch, tmp_path):
    monkeypatch.setattr(m.system, "unit_state", lambda name: {})
    ran = []
    monkeypatch.setattr(m.system, "run", lambda argv, timeout=0: (ran.append(argv), (0, "ok"))[1])
    cfg = m.load_config(None)
    cfg["state_dir"] = str(tmp_path)
    cfg["agent_config"] = str(tmp_path / "none.yaml")
    d = m.Daemon(cfg)
    d.run_commands([{"id": 1, "cmd": "rules_update"}, {"id": 2, "cmd": "rm -rf /"}])
    assert ran == [m.ALLOWED_COMMANDS["rules_update"]]
    assert [r["ok"] for r in d.command_results] == [False]      # the update is reported when its unit has finished


def test_one_read_is_limited_in_bytes_and_says_there_is_more(tmp_path):
    p = tmp_path / "eve.json"
    p.write_text("")
    t = EveTail(str(p), max_bytes=1000)
    t.read()
    with open(str(p), "a") as f:
        for i in range(100):
            f.write('{"n": %d, "pad": "%s"}\n' % (i, "x" * 90))
    seen = t.read()
    assert 0 < len(seen) < 100 and t.more
    while t.more:
        seen += t.read()
    assert [e["n"] for e in seen] == list(range(100))
