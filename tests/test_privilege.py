"""The sensor reports the rights it measured on itself."""
from unittest import mock

from sentinel_aegis import __main__ as daemon


def level(tmp_path, euid, caps):
    f = tmp_path / "status"
    f.write_text("CapEff:\t%s\n" % caps)
    with mock.patch.object(daemon.os, "geteuid", return_value=euid):
        return daemon.privilege(str(f))


def test_levels(tmp_path):
    assert level(tmp_path, 0, "0") == "root"
    assert level(tmp_path, 990, "0000000000001000") == "limited"
    assert level(tmp_path, 990, "0000000000000000") == "none"
