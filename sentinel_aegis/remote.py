"""The three settings Sentinel may change on the sensor: home networks, never dropped addresses, report interval.

Sentinel sends them in the reply to a report. This sensor does not trust them: a server that was taken over must not
be able to turn the sensor blind or point it elsewhere, so everything is checked here again (the server checks the
same), a settings object with one wrong entry is refused as a whole, and nothing but these three keys exists. Ports,
interfaces, paths and the connection stay in the local file. The last accepted settings are kept in the state
directory; `remote_settings: false` in the local file turns the whole thing off.
"""
import ipaddress
import json
import os
from urllib.parse import urlsplit

FILE = "remote_settings.json"
INTERVAL_MIN, INTERVAL_MAX = 10, 150        # Sentinel shows a sensor offline after 180 s without a report
MAX_NETWORKS = {"home_networks": 32, "never_block": 100}
_INSIDE = tuple(ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"))


def network(text):
    """(normalized network, "") or (None, why). Private networks may be as wide as their range, public ones /16 (IPv4)
    or /32 (IPv6): a wider one would take a large part of the internet out of blocking."""
    if not isinstance(text, str) or "%" in text or len(text) > 64:
        return None, "is not an address or a network"
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None, "is not an address or a network"
    inside = any(net.version == n.version and net.subnet_of(n) for n in _INSIDE)
    narrowest = (8 if net.version == 4 else 7) if inside else (16 if net.version == 4 else 32)
    if net.prefixlen < narrowest or (net.version == 6 and net.network_address.ipv4_mapped):
        return None, "is too wide" if net.prefixlen < narrowest else "is an IPv4-mapped address"
    return str(net), ""


def check(data):
    """(settings, "") or (None, why). A key that is absent or null means: as in the local file."""
    if not isinstance(data, dict):
        return None, "not a settings object"
    unknown = sorted(str(k)[:40] for k in data if k not in ("rev", "interval", *MAX_NETWORKS))
    if unknown:
        return None, "unknown setting %s" % ", ".join(unknown[:5])
    out = {}
    for key, limit in MAX_NETWORKS.items():
        items = data.get(key)
        if items is None:
            continue
        if not isinstance(items, list) or len(items) > limit:
            return None, "%s must be a list of at most %d entries" % (key, limit)
        nets = []
        for item in items:
            net, why = network(item)
            if why:
                return None, "%s: %r %s" % (key, str(item)[:64], why)
            if net not in nets:
                nets.append(net)
        if nets:
            out[key] = nets
    interval = data.get("interval")
    if interval is not None:
        if type(interval) is not int or not INTERVAL_MIN <= interval <= INTERVAL_MAX:
            return None, "interval must be a whole number from %d to %d seconds" % (INTERVAL_MIN, INTERVAL_MAX)
        out["interval"] = interval
    return out, ""


def refused_because(cfg):
    """Why this sensor takes no settings from Sentinel, or an empty string."""
    if not cfg.get("remote_settings", True):
        return "local"
    sc = cfg.get("sentinel") or {}
    url = urlsplit(sc.get("url") or "")
    if url.scheme == "https" and sc.get("verify_tls") is not False:
        return ""
    if url.scheme == "http" and url.hostname:
        try:
            if url.hostname == "localhost" or ipaddress.ip_address(url.hostname).is_loopback:
                return ""
        except ValueError:
            pass
    return "unverified"             # anybody on the way could send them


def load(state_dir):
    """(settings, rev) kept from the last run; ({}, "") when there are none or they are damaged."""
    path = os.path.join(state_dir, FILE)
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}, ""
    except (OSError, ValueError) as e:
        print("[!] %s is damaged or cannot be read, using the local settings: %s" % (path, e), flush=True)
        return {}, ""
    settings, why = check(data)
    if why:
        print("[!] %s refused, using the local settings: %s" % (path, why), flush=True)
        return {}, ""
    return settings, str(data.get("rev") or "")[:32]


def save(state_dir, settings, rev):
    path = os.path.join(state_dir, FILE)
    with open(path + ".tmp", "w") as f:
        json.dump(dict(settings, rev=rev), f)
    os.replace(path + ".tmp", path)
