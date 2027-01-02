import pytest

from sentinel_aegis import __main__ as m
from sentinel_aegis.block import Blocker


@pytest.mark.parametrize("text", ["[]", "null", "5", '{"items": 5}', "{broken"])
def test_blocklist_of_another_shape_is_taken_as_damaged(tmp_path, capsys, text):
    (tmp_path / "blocklist.json").write_text(text)
    b = Blocker(str(tmp_path))
    assert b.items == [] and b.rev == ""
    assert "blocklist.json is damaged" in capsys.readouterr().out


@pytest.mark.parametrize("text", ["[]", "null", "5", '{"eve": [1]}', "{broken"])
def test_state_of_another_shape_is_taken_as_damaged(tmp_path, capsys, text):
    d = m.Daemon.__new__(m.Daemon)
    d.state_file = str(tmp_path / "state.json")
    (tmp_path / "state.json").write_text(text)
    assert d._load_state() == {}
    assert "state.json is damaged" in capsys.readouterr().out
