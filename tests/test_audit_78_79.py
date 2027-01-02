"""Findings of the independent audit: the DNS name of an alert, what leaves the sensor, and small failures."""
import io
import json
import urllib.error

import pytest

from sentinel_aegis import __main__ as m
from sentinel_aegis import block
from sentinel_aegis.aggregate import compact_alert


def _alert(**more):
    return compact_alert(dict({"event_type": "alert", "alert": {}}, **more))


@pytest.mark.parametrize("dns", [
    {"query": [{"type": "query", "id": 1, "rrname": "bad.example.org", "rrtype": "A"}]},                      # Suricata 7
    {"version": 3, "type": "request", "queries": [{"rrname": "bad.example.org", "rrtype": "A"}]},            # Suricata 8
])
def test_the_alert_of_a_dns_query_names_the_domain(dns):
    got = _alert(dns=dns)["dns"]
    assert (got["rrname"], got["rrtype"]) == ("bad.example.org", "A")


def test_a_long_or_odd_dns_name_list():
    assert len(_alert(dns={"queries": [{"rrname": "a" * 900}]})["dns"]["rrname"]) == 300
    for odd in ([], ["text"], [{}], "text", {"rrname": "x"}):
        assert "rrname" not in _alert(dns={"queries": odd})["dns"]


def test_only_named_fields_of_a_request_leave_the_sensor():
    got = _alert(http={"hostname": "a.example.org", "url": "/login", "http_method": "POST", "status": 200,
                       "http_request_body_printable": "password=hunter~2", "http_request_body": "cGFzcw==",
                       "http_response_body_printable": "secret"},
                 tls={"sni": "a.example.org", "certificate": "MIIB"},
                 dns={"rrname": "a.example.org", "rdata": "192.0.2.1"})
    assert got["http"] == {"hostname": "a.example.org", "url": "/login", "http_method": "POST", "status": "200"}
    assert got["tls"] == {"sni": "a.example.org"}
    assert got["dns"] == {"rrname": "a.example.org"}


@pytest.mark.parametrize("content", ["[]", "null", '"text"', '{"url": 5}'])
def test_a_remembered_connection_of_another_shape(tmp_path, content):
    (tmp_path / "agent_connection.json").write_text(content)
    own = tmp_path / "c.yaml"
    own.write_text("state_dir: %s\nagent_config: %s\n" % (tmp_path, tmp_path / "none"))
    assert m.load_config(str(own))["sentinel"]["url"] == ""


@pytest.mark.parametrize("api", ["text", "[1]", "{url: 5}", "{url: 'https://sentinel.example.org', hostname: [1]}"])
def test_agent_settings_of_another_shape_are_ignored_and_said(tmp_path, capsys, api):
    agent = tmp_path / "agent.yaml"
    agent.write_text("sentinel_api: %s\n" % api)
    own = tmp_path / "c.yaml"
    own.write_text("state_dir: %s\nagent_config: %s\n" % (tmp_path, agent))
    sc = m.load_config(str(own))["sentinel"]
    assert isinstance(sc["url"], str) and isinstance(sc["host"], str)
    assert "ignored" in capsys.readouterr().out


def test_a_full_disk_and_a_failing_nft_do_not_stop_the_cycle(tmp_path, monkeypatch, capsys):
    b = block.Blocker(str(tmp_path))
    b.items = [{"ip": "192.0.2.1", "until": 0}]
    monkeypatch.setattr(b, "_nft", lambda items: "nft is broken")

    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(block.os, "replace", full)
    b.verify()
    assert b.status()["error"] == "nft is broken"
    assert "No space left" in capsys.readouterr().out


def test_a_shrunk_report_limit_grows_again(tmp_path, monkeypatch):
    own = tmp_path / "c.yaml"
    own.write_text("state_dir: %s\nblocking: false\nagent_config: %s\n" % (tmp_path, tmp_path / "none"))
    d = m.Daemon(m.load_config(str(own)))
    clock = [1000.0]
    monkeypatch.setattr(m.time, "monotonic", lambda: clock[0])
    refuse = [True]

    def post(sc, payload):
        if refuse and refuse.pop():
            raise urllib.error.HTTPError("u", 413, "too big", {}, io.BytesIO())
        return {}
    monkeypatch.setattr(m, "post", post)
    payload = {"alerts": [], "flows": [], "http": [], "dns": [], "tls": [], "x": "a" * (3 * m.MIN_BODY)}
    d.send(dict(payload))
    small = d.max_body
    assert small < m.MAX_BODY
    d.send(json.loads(json.dumps(payload)))
    assert d.max_body == small                       # not at once
    for _ in range(20):
        clock[0] += 3600
        d.send(json.loads(json.dumps(payload)))
    assert d.max_body == m.MAX_BODY
