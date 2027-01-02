"""Home networks, never_block and interval from Sentinel: what is taken, what is refused, what stays local."""
import json

import pytest

from sentinel_aegis import __main__ as m
from sentinel_aegis import remote


def _daemon(tmp_path, monkeypatch, url="https://sentinel.example.org:5050", **over):
    cfg = json.loads(json.dumps(m.DEFAULTS))
    cfg.update(state_dir=str(tmp_path), eve=str(tmp_path / "eve.json"), home_networks=["192.168.7.0/24"],
               never_block=["203.0.113.7"], sentinel={"url": url, "host": "sensor-1", "verify_tls": True}, **over)
    monkeypatch.setattr(m.system, "ipv6_networks", lambda: [])
    d = m.Daemon(cfg)
    monkeypatch.setattr(d.blocker, "verify", lambda: None)
    d.blocker.protector.runner = None
    return d


@pytest.mark.parametrize("data", [
    {"never_block": ["0.0.0.0/0"]}, {"never_block": ["::/0"]}, {"never_block": ["203.0.0.0/8"]},
    {"home_networks": ["0.0.0.0/1"]}, {"home_networks": ["2001::/16"]}, {"home_networks": ["::ffff:0:0/96"]},
    {"home_networks": ["nonsense"]}, {"home_networks": "10.0.0.0/8"}, {"never_block": [1]},
    {"never_block": ["198.51.100.1"] * 101}, {"interval": 9}, {"interval": 151}, {"interval": "60"}, {"interval": True},
    {"interval": 60.5}, {"ports": ["lo"]}, {"blocking": False}, {"interval": 60, "sentinel": {"url": "x"}},
])
def test_refused(data):
    settings, why = remote.check(dict(data, rev="1"))
    assert settings is None and why


def test_accepted_and_normalized():
    settings, why = remote.check({"rev": "1", "home_networks": ["10.1.2.3/8", "fd00::/8", "198.51.100.0/24"],
                                  "never_block": ["203.0.113.9"], "interval": 30})
    assert why == ""
    assert settings == {"home_networks": ["10.0.0.0/8", "fd00::/8", "198.51.100.0/24"],
                        "never_block": ["203.0.113.9/32"], "interval": 30}


def test_applied_kept_over_restart_and_local_protection_stays(tmp_path, monkeypatch):
    d = _daemon(tmp_path, monkeypatch)
    d.apply_settings({"rev": "a", "home_networks": ["10.9.0.0/16"], "never_block": ["198.51.100.5"], "interval": 30})
    assert d.cfg["interval"] == 30 and [str(n) for n in d.agg.nets] == ["10.9.0.0/16"]
    for d in (d, _daemon(tmp_path, monkeypatch)):           # the second one: after a restart, no server
        why = d.blocker.protector.reason
        assert why("198.51.100.5") and why("203.0.113.7")   # remote and local exception
        assert why("192.168.7.20") and why("10.9.1.1")      # local and remote home network
        assert d.cfg["interval"] == 30 and d.settings_status()["rev"] == "a"
    d.apply_settings({"rev": ""})                           # cleared in Sentinel
    assert d.cfg["interval"] == 60 and d.cfg["home_networks"] == ["192.168.7.0/24"]
    assert not d.blocker.protector.reason("198.51.100.5") and remote.load(str(tmp_path)) == ({}, "")


def test_nonsense_changes_nothing_and_is_reported(tmp_path, monkeypatch, capsys):
    d = _daemon(tmp_path, monkeypatch)
    d.apply_settings({"rev": "a", "interval": 30})
    for bad in ("text", None, 7, [], {"rev": "b", "never_block": ["0.0.0.0/0"]}):
        d.apply_settings(bad)
        d.apply_settings(bad)
    assert d.cfg["interval"] == 30 and d.settings_status()["rev"] == "a"
    assert "too wide" in d.settings_status()["error"]
    assert capsys.readouterr().out.count("refused") == 1


@pytest.mark.parametrize("over,why", [({"remote_settings": False}, "local"),
                                      ({"url": "http://sentinel.example.org:5050"}, "unverified")])
def test_not_taken(tmp_path, monkeypatch, over, why):
    remote.save(str(tmp_path), {"interval": 30}, "a")
    d = _daemon(tmp_path, monkeypatch, **over)
    d.apply_settings({"rev": "b", "interval": 20})
    assert d.cfg["interval"] == 60 and d.settings_status()["why"] == why and not d.settings_status()["accepts"]


def test_damaged_file_means_local_settings(tmp_path, monkeypatch):
    (tmp_path / remote.FILE).write_text('{"never_block": ["0.0.0.0/0"], "interval": 20}')
    assert _daemon(tmp_path, monkeypatch).cfg["interval"] == 60
    (tmp_path / remote.FILE).write_text("{")
    assert _daemon(tmp_path, monkeypatch).cfg["interval"] == 60


def test_the_reply_of_a_report_is_applied(tmp_path, monkeypatch):
    d = _daemon(tmp_path, monkeypatch)
    monkeypatch.setattr(d, "collect", lambda: {"alerts": []})
    monkeypatch.setattr(d, "send", lambda payload: {"status": "ok", "settings": {"rev": "a", "interval": 45}})
    assert d.cycle() and d.cfg["interval"] == 45


def test_option_must_be_a_bool(tmp_path):
    (tmp_path / "c.yaml").write_text("remote_settings: 'no'\n")
    with pytest.raises(ValueError):
        m.read_config(str(tmp_path / "c.yaml"))
    (tmp_path / "c.yaml").write_text("remote_settings: false\n")
    assert m.read_config(str(tmp_path / "c.yaml"))["remote_settings"] is False


def test_own_ipv6_stays_protected_when_sentinel_lists_other_ipv6(tmp_path, monkeypatch):
    d = _daemon(tmp_path, monkeypatch)
    monkeypatch.setattr(m.system, "ipv6_networks", lambda: ["2001:db8:7::/64"])
    d._own_ipv6()
    assert d.blocker.protector.reason("2001:db8:7::20")
    d.apply_settings({"rev": "a", "home_networks": ["fd00::/8"]})
    assert d.blocker.protector.reason("2001:db8:7::20")
