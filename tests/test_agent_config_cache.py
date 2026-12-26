"""The connection taken over from the agent config survives the config becoming unreadable."""
from unittest import mock

from sentinel_aegis import __main__ as m


def test_remembered_when_the_agent_config_is_rewritten_without_the_grant(tmp_path):
    agent = tmp_path / "agent_config.yaml"
    agent.write_text("sentinel_api:\n  url: https://sentinel.example.org\n  hostname: h1\n  token: secret-token\n")
    own = tmp_path / "config.yaml"
    own.write_text("agent_config: %s\nstate_dir: %s\n" % (agent, tmp_path / "state"))
    (tmp_path / "state").mkdir()
    assert m.load_config(str(own))["sentinel"]["url"] == "https://sentinel.example.org"
    real = open

    def deny(path, *a, **k):
        if str(path) == str(agent):
            raise PermissionError(13, "Permission denied")
        return real(path, *a, **k)

    with mock.patch("builtins.open", deny):
        sc = m.load_config(str(own))["sentinel"]
    assert (sc["url"], sc["host"]) == ("https://sentinel.example.org", "h1")
    assert "secret-token" not in "".join(p.read_text() for p in (tmp_path / "state").iterdir())


def test_a_connection_removed_from_a_readable_config_is_forgotten(tmp_path):
    agent = tmp_path / "agent_config.yaml"
    agent.write_text("sentinel_api:\n  url: https://sentinel.example.org\n")
    own = tmp_path / "config.yaml"
    own.write_text("agent_config: %s\nstate_dir: %s\n" % (agent, tmp_path / "state"))
    (tmp_path / "state").mkdir()
    m.load_config(str(own))
    agent.write_text("checks: {}\n")
    assert m.load_config(str(own))["sentinel"]["url"] == ""
    assert not (tmp_path / "state" / "agent_connection.json").exists()
