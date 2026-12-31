"""A sensor that starts before the network is up does not know its gateway yet: it must not drop it, not even for one revision of the list."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel_aegis import protect  # noqa: E402
from sentinel_aegis.block import Blocker, ruleset  # noqa: E402

GW, OTHER = "192.0.2.1", "203.0.113.9"


class Net:
    """What the machine sees; the list in the rules is what the fake nft was last given."""

    def __init__(self, tmp_path, monkeypatch):
        self.gateways, self.resolves = set(), False
        self.log = tmp_path / "nft.log"
        nft = tmp_path / "nft"
        nft.write_text('#!/bin/sh\n[ "$1" = list ] && { echo "table bridge sentinel_aegis"; exit 0; }\n'
                       '[ -e %s/fail ] && { cat >/dev/null; [ "$(cat %s/fail)" = all ] && exit 1; }\ncat > %s\n' % (tmp_path, tmp_path, self.log))
        nft.chmod(0o755)
        self.nft = str(nft)
        monkeypatch.setattr(protect, "default_gateways", lambda: set(self.gateways))
        monkeypatch.setattr(protect, "name_servers", lambda: set())
        monkeypatch.setattr(protect.socket, "getaddrinfo", self._resolve)

    def _resolve(self, host, port):
        if not self.resolves:
            raise OSError("no name server yet")
        return [(0, 0, 0, "", ("198.51.100.7", 0))]

    def rules(self):
        return self.log.read_text() if self.log.exists() else ""

    def blocker(self, tmp_path):
        return Blocker(str(tmp_path), nft=self.nft, protector=protect.Protector([], "https://sentinel.example.org", None))


def _stored(tmp_path, *ips):
    (tmp_path / "blocklist.json").write_text(json.dumps({"rev": "r1", "items": [{"ip": i, "until": 0} for i in ips]}))


def test_nothing_is_dropped_before_the_network_is_known(tmp_path, monkeypatch):
    net = Net(tmp_path, monkeypatch)
    _stored(tmp_path, GW, OTHER)
    b = net.blocker(tmp_path)
    b.restore()
    b.verify()
    assert net.rules() == "" and b.status()["count"] == 0 and b.status()["rev"] == "r1"


def test_the_list_goes_in_without_the_gateway_once_it_is_known_with_the_same_revision(tmp_path, monkeypatch):
    net = Net(tmp_path, monkeypatch)
    _stored(tmp_path, GW, OTHER)
    b = net.blocker(tmp_path)
    b.restore()
    net.gateways = {GW}
    b.verify()
    assert OTHER in net.rules() and GW not in net.rules() and b.status()["count"] == 1


def test_an_address_that_becomes_protected_leaves_the_rules_without_a_new_revision(tmp_path, monkeypatch):
    net = Net(tmp_path, monkeypatch)
    net.gateways = {"192.0.2.254"}
    b = net.blocker(tmp_path)
    b.update({"rev": "r1", "items": [{"ip": GW, "until": 0}, {"ip": OTHER, "until": 0}]})
    assert GW in net.rules()
    net.gateways = {GW}                                      # the router changed
    b.verify()
    assert GW not in net.rules() and OTHER in net.rules()
    net.gateways = {"192.0.2.254"}                           # and back: the list from Sentinel still names it
    b.verify()
    assert GW in net.rules()


def test_an_answer_from_sentinel_says_the_network_is_up_without_a_default_route(tmp_path, monkeypatch):
    net = Net(tmp_path, monkeypatch)
    _stored(tmp_path, OTHER)
    b = net.blocker(tmp_path)
    b.restore()
    b.online()
    b.verify()
    assert OTHER in net.rules()


def test_what_was_withheld_is_still_withheld_after_a_restart_while_names_do_not_resolve(tmp_path, monkeypatch):
    net = Net(tmp_path, monkeypatch)
    net.gateways, net.resolves = {GW}, True
    net.blocker(tmp_path).update({"rev": "r1", "items": [{"ip": "198.51.100.7", "until": 0}, {"ip": OTHER, "until": 0}]})
    assert "198.51.100.7" not in net.rules()
    net.log.unlink()
    net.resolves = False                                     # reboot: the route is there, the name server is not
    b = net.blocker(tmp_path)
    b.restore()
    assert OTHER in net.rules() and "198.51.100.7" not in net.rules()


def test_the_sentinel_address_is_remembered_while_the_name_does_not_resolve(tmp_path, monkeypatch):
    net = Net(tmp_path, monkeypatch)
    net.gateways, net.resolves = {GW}, True
    b = net.blocker(tmp_path)
    b.update({"rev": "r1", "items": [{"ip": OTHER, "until": 0}]})
    net.resolves = False
    b.update({"rev": "r2", "items": [{"ip": "198.51.100.7", "until": 0}, {"ip": OTHER, "until": 0}]})
    assert "198.51.100.7" not in net.rules()


def test_if_the_rules_cannot_be_reduced_the_table_is_removed(tmp_path, monkeypatch):
    net = Net(tmp_path, monkeypatch)
    net.gateways = {"192.0.2.254"}
    b = net.blocker(tmp_path)
    b.update({"rev": "r1", "items": [{"ip": GW, "until": 0}, {"ip": OTHER, "until": 0}]})
    sent = []

    def run(cmd, **kw):
        sent.append(kw.get("input") or "")
        ok = "add element" not in sent[-1]                   # nft refuses the new table, removing works

        class R:
            returncode, stdout, stderr = 0 if ok else 1, "table bridge sentinel_aegis\n", "" if ok else "refused"
        return R()
    monkeypatch.setattr("sentinel_aegis.block.subprocess.run", run)
    net.gateways = {GW}
    b.verify()
    assert sent[-1] == ruleset([]) and b.status()["error"] == "refused" and b.status()["count"] == 0
    b.verify()                                               # and it is tried again
    assert "add element" in sent[-2]


def test_an_until_out_of_range_leaves_the_rest_of_the_list(tmp_path):
    s = ruleset([{"ip": "203.0.113.5", "until": float("inf")}, {"ip": "203.0.113.6", "until": 10 ** 30},
                 {"ip": OTHER, "until": 0}])
    assert OTHER in s and "203.0.113.5" not in s and "203.0.113.6" not in s
