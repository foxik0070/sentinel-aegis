import json
import os
import signal

from sentinel_aegis import __main__ as m
from sentinel_aegis import block
from sentinel_aegis.eve import EveTail

CONFIG = "state_dir: %s\nsentinel: {url: 'https://sentinel.example.org'}\nblocking: false\nagent_config: /nonexistent\n"


def _write(path, events, mode="a"):
    with open(path, mode) as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


def test_truncated_log_grown_past_the_position_is_read_from_the_start(tmp_path):
    p = tmp_path / "eve.json"
    _write(p, [{"n": 1}])
    t = EveTail(str(p))
    t.read()
    _write(p, [{"n": 2}])
    assert t.read() == [{"n": 2}]
    _write(p, [{"n": 30}, {"n": 31}, {"n": 32}], mode="w")       # same inode, longer than before
    again = EveTail(str(p), t.position())                        # also after a restart
    assert again.read() == [{"n": 30}, {"n": 31}, {"n": 32}]


def test_blocklist_file_is_written_only_when_it_changes(tmp_path, monkeypatch):
    b = block.Blocker(str(tmp_path))
    b.items = [{"ip": "192.0.2.1", "until": None}]
    monkeypatch.setattr(b, "_nft", lambda items: "nft is broken")
    b.verify()
    written = []
    monkeypatch.setattr(block.os, "replace", lambda *a: written.append(a))
    b.verify()
    assert written == []


def test_named_configuration_that_does_not_exist(tmp_path, capsys):
    assert m.main(["-c", str(tmp_path / "none.yaml"), "--once"]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_reload_takes_a_good_file_and_keeps_the_old_daemon_for_a_bad_one(tmp_path, capsys):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(CONFIG % tmp_path)
    old = object()
    new = m.reloaded(str(cfg), old)
    assert isinstance(new, m.Daemon)
    assert "home networks:" in capsys.readouterr().out
    cfg.write_text("blocking: maybe\n")
    assert m.reloaded(str(cfg), old) is old
    assert "not reloaded" in capsys.readouterr().out


def test_hangup_ends_the_loop_without_stopping(tmp_path, monkeypatch):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(CONFIG % tmp_path)
    d = m.reloaded(str(cfg), None)
    said = []
    monkeypatch.setattr(m.notify, "stopping", lambda: said.append("stopping"))
    monkeypatch.setattr(d, "cycle", lambda: m._on_reload(signal.SIGHUP, None))
    monkeypatch.setattr(m, "_reload", False)
    d.loop()
    assert m._reload and not said and os.path.exists(d.state_file)
