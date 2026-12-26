"""systemd notifications and the shape of the unit (the watchdog only works when the unit and the daemon agree)."""
import os
import re
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel_aegis import notify  # noqa: E402
from sentinel_aegis import __main__ as daemon  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _listen(tmp_path, monkeypatch):
    path = str(tmp_path / "notify.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind(path)
    srv.settimeout(2)
    monkeypatch.setenv("NOTIFY_SOCKET", path)
    return srv


def test_messages_reach_the_notify_socket(tmp_path, monkeypatch):
    srv = _listen(tmp_path, monkeypatch)
    assert notify.ready() and srv.recv(100) == b"READY=1"
    assert notify.watchdog() and srv.recv(100) == b"WATCHDOG=1"
    assert notify.stopping() and srv.recv(100) == b"STOPPING=1"


def test_without_systemd_it_does_nothing_and_never_raises(monkeypatch, tmp_path):
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert notify.send("READY=1") is False
    monkeypatch.setenv("NOTIFY_SOCKET", str(tmp_path / "nobody-listens"))
    assert notify.send("READY=1") is False


def test_the_loop_says_ready_once_and_keeps_the_watchdog_alive(monkeypatch, tmp_path):
    sent = []
    monkeypatch.setattr(notify, "send", lambda m: sent.append(m) or True)
    monkeypatch.setattr(daemon.time, "sleep", lambda s: None)
    d = daemon.Daemon.__new__(daemon.Daemon)
    d.cfg = {"interval": 10}
    calls = []
    d.cycle = lambda: calls.append(1) or (_ for _ in ()).throw(RuntimeError("a bad cycle")) if len(calls) == 1 else calls.append(1)
    d._save_state = lambda: None
    ticks = iter([0, 0, 11, 11, 11, 22, 22])
    monkeypatch.setattr(daemon.time, "time", lambda: next(ticks, 99))
    monkeypatch.setattr(daemon, "_stop", False)

    def stop_after(*a):
        daemon._stop = True
    original = daemon.notify.watchdog
    n = {"i": 0}

    def wd():
        n["i"] += 1
        if n["i"] > 3:
            stop_after()
        return original()
    monkeypatch.setattr(daemon.notify, "watchdog", wd)
    d.loop()
    assert sent.count("READY=1") == 1 and "WATCHDOG=1" in sent and sent[-1] == "STOPPING=1"
    daemon._stop = False


def test_the_unit_and_the_daemon_agree():
    unit = open(os.path.join(ROOT, "service", "sentinel-aegis.service")).read()
    assert re.search(r"^Type=notify$", unit, re.M) and re.search(r"^WatchdogSec=\d+$", unit, re.M)
    assert re.search(r"^NotifyAccess=main$", unit, re.M)
    wd = int(re.search(r"^WatchdogSec=(\d+)$", unit, re.M).group(1))
    assert wd > 2 * daemon.DEFAULTS["interval"], "the watchdog must be far longer than one cycle"
    caps = re.search(r"^CapabilityBoundingSet=(.*)$", unit, re.M).group(1).split()
    # S1 (BEZPECNOST-2026-12): CAP_DAC_READ_SEARCH would bypass permission checks for any file on the host, not
    # just the two this daemon actually reads; those two now come from a POSIX ACL set by the package instead.
    assert set(caps) == {"CAP_NET_ADMIN"}
    for must in ("NoNewPrivileges=yes", "ProtectSystem=strict", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"):
        assert must in unit
