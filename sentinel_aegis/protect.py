"""Addresses the sensor never drops, whatever the list from Sentinel says.

The sensor is a bridge between the router and the LAN: a rule that drops the router, the name server, the machine that manages the sensor or Sentinel itself
cuts the network off, and the sensor then cannot even be reached to take the rule back. Sentinel keeps its own list of addresses it never blocks; this is the second,
independent line, in the daemon, computed from what this machine sees.

Protected: the default gateways, the name servers, the addresses of this machine, the address(es) of the Sentinel server, whatever `never_block` in the configuration names
(addresses and networks), and addresses that are never a source of an attack (loopback, link-local, multicast, unspecified).
"""
import ipaddress
import os
import socket
import time
from urllib.parse import urlparse


def _addr(text):
    try:
        return ipaddress.ip_address(str(text).strip().split("%")[0])
    except ValueError:
        return None


def _networks(items):
    out = []
    for it in items or []:
        try:
            out.append(ipaddress.ip_network(str(it).strip(), strict=False))
        except ValueError:
            continue
    return out


def default_gateways(route4="/proc/net/route", route6="/proc/net/ipv6_route"):
    found = set()
    try:
        with open(route4) as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) > 3 and p[1] == "00000000" and int(p[3], 16) & 2:        # destination 0.0.0.0, flag GATEWAY
                    found.add(str(ipaddress.ip_address(int.from_bytes(bytes.fromhex(p[2]), "little"))))
    except (OSError, ValueError):
        pass
    try:
        with open(route6) as f:
            for line in f:
                p = line.split()
                if len(p) > 4 and p[0] == "0" * 32 and p[1] == "00" and p[4] != "0" * 32:
                    found.add(str(ipaddress.ip_address(bytes.fromhex(p[4]))))
    except (OSError, ValueError):
        pass
    return found


def name_servers(paths=("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf")):
    found = set()
    for path in paths:
        try:
            with open(path) as f:
                for line in f:
                    p = line.split()
                    if len(p) >= 2 and p[0] == "nameserver" and _addr(p[1]):
                        found.add(str(_addr(p[1])))
        except OSError:
            continue
    return found


def own_addresses(runner):
    """Addresses of this machine from `ip -o addr` (`runner(cmd) -> (rc, output)`)."""
    rc, out = runner(["ip", "-o", "addr", "show"])
    found = set()
    for line in (out or "").splitlines():
        p = line.split()
        if len(p) > 3 and p[2] in ("inet", "inet6"):
            a = _addr(p[3].split("/")[0])
            if a:
                found.add(str(a))
    return found


class Protector:
    def __init__(self, never_block=None, sentinel_url="", runner=None, refresh=300):
        self.extra = _networks(never_block)
        self.host = (urlparse(sentinel_url).hostname or "") if sentinel_url else ""
        self.runner = runner
        self.refresh = refresh
        self._at = 0.0
        self._named = {}                               # address -> why it is protected

    def _collect(self):
        named = {}
        for a in default_gateways():
            named[a] = "default gateway"
        for a in name_servers():
            named.setdefault(a, "name server")
        if self.runner:
            for a in own_addresses(self.runner):
                named.setdefault(a, "address of this machine")
        if self.host:
            try:
                for info in socket.getaddrinfo(self.host, None):
                    named.setdefault(info[4][0].split("%")[0], "Sentinel server")
            except OSError:
                pass
            a = _addr(self.host)
            if a:
                named.setdefault(str(a), "Sentinel server")
        return named

    def reason(self, ip, now=None):
        """Why `ip` must not be dropped, or an empty string."""
        now = now if now is not None else time.time()
        if now - self._at > self.refresh:
            self._named, self._at = self._collect(), now
        a = _addr(ip)
        if a is None:
            return "not an address"
        if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
            return "never a source of an attack (loopback, link-local, multicast or unspecified)"
        if str(a) in self._named:
            return self._named[str(a)]
        for n in self.extra:
            if a in n:
                return "never_block in the configuration"
        return ""
