import json
import os
import stat

from sentinel_aegis.block import Blocker, _duration, ruleset

NOW = 1_000_000


def test_empty_list_removes_table():
    s = ruleset([], now=NOW)
    assert s == "add table bridge sentinel_aegis\ndelete table bridge sentinel_aegis\n"


def test_ruleset_drops_both_directions_with_timeouts():
    s = ruleset([{"ip": "1.2.3.4", "until": NOW + 3600}, {"ip": "2001:db8::1", "until": 0},
                 {"ip": "5.6.7.8", "until": NOW - 1}, {"ip": "nonsense"}], now=NOW)
    assert "ip saddr @blocked4 counter drop" in s and "ip daddr @blocked4 counter drop" in s
    assert "add element bridge sentinel_aegis blocked4 { 1.2.3.4 timeout 3600s }" in s
    assert "add element bridge sentinel_aegis blocked6 { 2001:db8::1 }" in s, "until 0 = permanent"
    assert "5.6.7.8" not in s, "expired entries are left out"
    assert "nonsense" not in s
    # replace atomically: the table is deleted and recreated in one script
    assert s.index("delete table") < s.index("table bridge sentinel_aegis {")


def _fake_nft(tmp_path, rc=0):
    log = tmp_path / "nft.log"
    p = tmp_path / "nft"
    p.write_text("#!/bin/sh\ncat >> %s\necho --- >> %s\nexit %d\n" % (log, log, rc))
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p), log


def test_update_applies_persists_and_restores(tmp_path):
    nft, log = _fake_nft(tmp_path)
    b = Blocker(str(tmp_path), nft=nft)
    b.update({"rev": "r1", "items": [{"ip": "1.2.3.4", "until": 0}]})
    assert b.status() == {"enabled": True, "rev": "r1", "count": 1, "error": "", "skipped": []}
    assert json.load(open(tmp_path / "blocklist.json"))["rev"] == "r1"
    n = log.read_text().count("---")
    b.update({"rev": "r1", "items": [{"ip": "1.2.3.4", "until": 0}]})
    assert log.read_text().count("---") == n, "same revision is not applied again"
    b2 = Blocker(str(tmp_path), nft=nft)
    b2.restore()
    assert b2.rev == "r1" and log.read_text().count("---") == n + 1


def test_failed_nft_keeps_previous_revision(tmp_path):
    nft, _ = _fake_nft(tmp_path, rc=1)
    b = Blocker(str(tmp_path), nft=nft)
    b.update({"rev": "r2", "items": [{"ip": "1.2.3.4"}]})
    assert b.rev == "" and b.status()["error"]
    assert not os.path.exists(tmp_path / "blocklist.json")


def test_disabled_does_nothing(tmp_path):
    nft, log = _fake_nft(tmp_path)
    b = Blocker(str(tmp_path), enabled=False, nft=nft)
    b.update({"rev": "r1", "items": [{"ip": "1.2.3.4"}]})
    assert not log.exists()


def test_scoped_ipv6_address_is_dropped_not_sent_to_nft():
    # "fe80::1%eth0" is valid for ipaddress but not as an nft set element: one such entry would make nft refuse
    # the whole atomic transaction and none of the other addresses would be blocked.
    s = ruleset([{"ip": "fe80::1%eth0"}, {"ip": "203.0.113.5"}], now=NOW)
    assert "%" not in s and "203.0.113.5" in s


def test_ipv4_mapped_ipv6_is_blocked_as_ipv4():
    # ::ffff:a.b.c.d is IPv4 traffic; in the IPv6 set the `ip saddr` rules would never match it.
    s = ruleset([{"ip": "::ffff:203.0.113.9"}], now=NOW)
    assert "blocked4 { 203.0.113.9 }" in s and "add element bridge sentinel_aegis blocked6" not in s


def test_mapped_and_plain_forms_of_one_address_are_one_entry():
    s = ruleset([{"ip": "::ffff:203.0.113.9"}, {"ip": "203.0.113.9"}], now=NOW)
    assert s.count("203.0.113.9") == 1


def test_a_far_end_is_written_in_days():
    """nft answers "value too large" to 315360000s and refuses the whole list."""
    assert _duration(10 * 365 * 86400) == "3650d"
    assert _duration(90061) == "1d3661s"
    assert _duration(59) == "59s"
    assert _duration(0.2) == "1s"
