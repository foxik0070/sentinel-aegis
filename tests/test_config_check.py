"""A configuration that is wrong is said so at the start; `blocking: false` really turns blocking off."""
import pytest

from sentinel_aegis import __main__ as m
from sentinel_aegis.block import Blocker


def _load(tmp_path, text):
    own = tmp_path / "c.yaml"
    own.write_text("agent_config: %s\nstate_dir: %s\n%s" % (tmp_path / "none", tmp_path, text))
    return m.load_config(str(own))


@pytest.mark.parametrize("text,expected", [
    ("", True), ("blocking:\n", True), ("blocking: false\n", False), ("blocking: true\n", True),
    ("blocking: {enabled: false}\n", False), ("blocking: {}\n", True),
])
def test_blocking_as_bool_or_map(tmp_path, text, expected):
    assert _load(tmp_path, text)["blocking"] == {"enabled": expected}


@pytest.mark.parametrize("text", ["blocking: 'false'\n", "blocking: {enabled: 'false'}\n", "blocking: 0\n",
                                  "blocking: [false]\n"])
def test_blocking_in_another_form_is_refused(tmp_path, capsys, text):
    with pytest.raises(ValueError):
        _load(tmp_path, text)
    assert m.main(["-c", str(tmp_path / "c.yaml")]) == 2
    assert "blocking" in capsys.readouterr().err


def test_unknown_keys_and_wrong_types_are_named_and_ignored(tmp_path, capsys):
    cfg = _load(tmp_path, "ports:\ninterval: often\nnever_blok: [192.0.2.1]\nnever_block: [192.0.2.2, nonsense]\n"
                          "home_networks: {a: 1}\nsentinel:\n  verify_tsl: false\n  token: 12\n"
                          "blocking: {enabled: true, enable: false}\n")
    assert cfg["ports"] == m.DEFAULTS["ports"] and cfg["interval"] == 60
    assert cfg["home_networks"] == m.DEFAULTS["home_networks"]
    assert cfg["sentinel"]["token"] is None
    out = capsys.readouterr().out
    for word in ("ports", "interval", "never_blok", "nonsense", "home_networks", "sentinel.verify_tsl",
                 "sentinel.token", "blocking.enable"):
        assert word in out, word
    assert "12" not in out.split("sentinel.token")[1].split("\n")[0]      # the value of a token is never printed


def test_a_single_value_counts_as_a_list(tmp_path):
    assert _load(tmp_path, "never_block: 192.0.2.7\n")["never_block"] == ["192.0.2.7"]


def test_a_broken_file_is_reported(tmp_path, capsys):
    (tmp_path / "c.yaml").write_text("- a list\n")
    assert m.main(["-c", str(tmp_path / "c.yaml")]) == 2
    assert "configuration" in capsys.readouterr().err


def test_blocking_turned_off_removes_the_table_left_behind(tmp_path, monkeypatch):
    (tmp_path / "blocklist.json").write_text('{"rev": "1", "items": [{"ip": "192.0.2.9", "until": 0}]}')
    ran = []
    b = Blocker(str(tmp_path), enabled=False)
    monkeypatch.setattr(b, "_nft", lambda items: ran.append(items) or "")
    b.restore()
    assert ran == [[]]
    other = Blocker(str(tmp_path / "empty"), enabled=False)
    monkeypatch.setattr(other, "_nft", lambda items: ran.append(items) or "")
    other.restore()
    assert ran == [[]]
