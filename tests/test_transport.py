"""The sensor token is not sent unencrypted over the network."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel_aegis import __main__ as m  # noqa: E402


class _Sent(Exception):
    pass


def _would_send(monkeypatch, **sc):
    def urlopen(*a, **k):
        raise _Sent
    monkeypatch.setattr(m.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(m, "read_token", lambda sc: "secret")
    monkeypatch.setattr(m.ssl, "create_default_context", lambda **k: None)
    try:
        m.post(sc, {})
    except _Sent:
        return True
    except ValueError:
        return False


@pytest.mark.parametrize("url", ["https://sentinel.example.org:5050", "HTTPS://sentinel.example.org",
                                 "http://127.0.0.1:5050", "http://localhost:5050", "http://[::1]:5050"])
def test_encrypted_or_local_is_sent(monkeypatch, url):
    assert _would_send(monkeypatch, url=url) is True


@pytest.mark.parametrize("url", ["http://sentinel.example.org:5050", "http://192.0.2.1", "HTTP://192.0.2.1",
                                 "http://127.0.0.1.example.org", "http://localhost@192.0.2.1", "ftp://192.0.2.1",
                                 "sentinel.example.org"])
def test_unencrypted_is_refused(monkeypatch, url):
    assert _would_send(monkeypatch, url=url) is False


def test_plain_http_needs_an_explicit_opt_in(monkeypatch, tmp_path):
    own = tmp_path / "c.yaml"
    for value, expected in (("true", True), ("false", False), ("'no'", False)):
        own.write_text("agent_config: %s\nsentinel:\n  url: http://192.0.2.1\n  allow_http: %s\n"
                       % (tmp_path / "none", value))
        assert _would_send(monkeypatch, **m.load_config(str(own))["sentinel"]) is expected


def test_the_daemon_does_not_start_with_a_plain_http_server(monkeypatch, tmp_path, capsys):
    own = tmp_path / "c.yaml"
    own.write_text("agent_config: %s\nstate_dir: %s\nblocking: {enabled: false}\nsentinel:\n  url: http://192.0.2.1\n"
                   % (tmp_path / "none", tmp_path))
    monkeypatch.setattr(m.Daemon, "loop", lambda self: pytest.fail("started"))
    assert m.main(["-c", str(own)]) == 2
    assert "allow_http" in capsys.readouterr().err
