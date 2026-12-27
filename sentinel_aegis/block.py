"""Blocking on the sensor's bridge.

The sensor sits inline as an L2 bridge, so every packet between the router
and the LAN crosses it. When no router can block (or the operator chooses the
sensor), Sentinel sends the full list of blocked addresses in the reply to an
ingest; the daemon turns it into one nftables table in the `bridge` family
that drops traffic from and to those addresses.

The list is declarative: Sentinel always sends the complete set (only when
its revision differs from the one the sensor reports), and the table is
replaced in a single nft transaction. A lost reply or a reboot therefore
cannot leave a stale or partial state; the last list is also kept on disk
and applied again at start, before Sentinel is reachable.
"""
import ipaddress
import json
import os
import subprocess
import time

TABLE = "sentinel_aegis"


def _clean(items, now=None):
    """[(ip, until)] of valid, unexpired entries; until 0 = permanent."""
    now = now or time.time()
    out = {}
    for it in items or []:
        if not isinstance(it, dict):
            continue
        try:
            text = str(it.get("ip", "")).strip()
            if "%" in text:
                continue    # a scoped address (fe80::1%eth0) is not valid in an nft set and would fail the whole transaction
            ip = ipaddress.ip_address(text)
            until = int(it.get("until") or 0)
        except (ValueError, TypeError):
            continue
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped     # IPv4 traffic: only the IPv4 rules (`ip saddr`) can match it
        if until and until <= now:
            continue
        out[str(ip)] = until
    return sorted(out.items())


def ruleset(items, table=TABLE, now=None):
    """nft script that replaces the table atomically. With no entries the
    table is removed, so an unused sensor carries no rules at all."""
    now = now or time.time()
    lines = ["add table bridge %s" % table, "delete table bridge %s" % table]
    entries = _clean(items, now)
    if not entries:
        return "\n".join(lines) + "\n"
    lines += [
        "table bridge %s {" % table,
        "  set blocked4 { type ipv4_addr; flags timeout; }",
        "  set blocked6 { type ipv6_addr; flags timeout; }",
        "  chain drop_blocked {",
        "    type filter hook forward priority -10; policy accept;",
        "    ip saddr @blocked4 drop",
        "    ip daddr @blocked4 drop",
        "    ip6 saddr @blocked6 drop",
        "    ip6 daddr @blocked6 drop",
        "  }",
        "}",
    ]
    for family in (4, 6):
        elems = []
        for ip, until in entries:
            if ipaddress.ip_address(ip).version != family:
                continue
            elems.append("%s timeout %ds" % (ip, max(1, int(until - now))) if until else ip)
        if elems:
            lines.append("add element bridge %s blocked%d { %s }" % (table, family, ", ".join(elems)))
    return "\n".join(lines) + "\n"


class Blocker:
    def __init__(self, state_dir, enabled=True, table=TABLE, nft="nft", protector=None):
        self.protector = protector            # protect.Protector: addresses that are never dropped
        self.skipped = []                     # [{ip, reason}] of the entries left out of the last list
        self.enabled = enabled
        self.table = table
        self.nft = nft
        self.path = os.path.join(state_dir, "blocklist.json")
        self.rev = ""
        self.items = []
        self.error = ""
        try:
            with open(self.path) as f:
                d = json.load(f)
            self.rev, self.items = str(d.get("rev") or ""), list(d.get("items") or [])
        except (OSError, ValueError):
            pass

    def _filter(self, items):
        """Entries without the protected addresses; the protected ones are remembered with the reason."""
        if not self.protector:
            self.skipped = []
            return items
        keep, skipped = [], []
        for ip, until in _clean(items):
            why = self.protector.reason(ip)
            if why:
                skipped.append({"ip": ip, "reason": why})
            else:
                keep.append({"ip": ip, "until": until})
        self.skipped = skipped[:50]
        return keep

    def _apply(self, items):
        items = self._filter(items)
        try:
            p = subprocess.run([self.nft, "-f", "-"], input=ruleset(items, self.table),
                               capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            return str(e)[:300]
        return "" if p.returncode == 0 else (p.stderr or "nft exit %d" % p.returncode).strip()[:300]

    def restore(self):
        """At start: apply the last list kept on disk."""
        if self.enabled and self.items:
            self.error = self._apply(self.items)

    def verify(self):
        """The table is gone after `nft flush ruleset` (a restart of nftables.service): put the same list back."""
        if not self.enabled or self.error or not _clean(self.items):
            return
        try:
            p = subprocess.run([self.nft, "list", "tables", "bridge"], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            self.error = str(e)[:300]
            return
        if p.returncode == 0 and "table bridge %s" % self.table not in p.stdout.splitlines():
            print("[!] the blocking table was removed by something else, applying the list again", flush=True)
            self.error = self._apply(self.items)

    def update(self, blocklist):
        """Apply a list from Sentinel ({rev, items}); keep it only if nft accepted it."""
        if not self.enabled or not isinstance(blocklist, dict):
            return
        rev = str(blocklist.get("rev") or "")
        items = blocklist.get("items") or []
        if rev == self.rev and not self.error:
            return
        self.error = self._apply(items)
        if self.error:
            return
        self.rev, self.items = rev, [{"ip": ip, "until": u} for ip, u in _clean(items)]
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"rev": self.rev, "items": self.items}, f)
        os.replace(tmp, self.path)

    def status(self):
        return {"enabled": self.enabled, "rev": self.rev,
                "count": len(_clean(self.items)) - len(self.skipped), "error": self.error, "skipped": self.skipped}
