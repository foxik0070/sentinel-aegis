"""Turn EVE events of one reporting interval into a compact summary.

Sentinel gets aggregates, not raw events: per-device traffic, DNS names, TLS
server names and HTTP hosts are counted, only IDS alerts are sent one by one
(and capped). On a home network a minute of EVE output is tens of thousands
of lines; the summary is a few kilobytes.
"""
import heapq
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timezone

MAX_ALERTS = 500
MAX_FLOWS = 3000
MAX_NAMES = 2000
MAX_MACS = 2000
LONG_NAME = 60              # a queried name longer than this is counted: names that carry data are long


def severity_rank(severity):
    """Suricata: 1 is the most serious. Without a usable number an alert ranks last."""
    return severity if isinstance(severity, int) else 255


def keep_serious(alerts, limit):
    """At most `limit` alerts: the least serious go first, the oldest of them first; the order is kept."""
    over = len(alerts) - limit
    if over <= 0:
        return alerts
    drop = set(sorted(range(len(alerts)), key=lambda i: (-severity_rank(alerts[i].get("severity")), i))[:over])
    return [a for i, a in enumerate(alerts) if i not in drop]


def parse_networks(cidrs):
    nets = []
    for c in cidrs or []:
        try:
            nets.append(ipaddress.ip_network(str(c), strict=False))
        except ValueError:
            pass
    return nets


def is_local(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def _clip(value, limit):
    return str(value if value is not None else "")[:limit]


def utc(timestamp):
    """The local time of Suricata (…+0100) in UTC: Sentinel compares the times as text."""
    try:
        return datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError):
        return timestamp


URL_FIELDS = ("url", "http_refer", "redirect")      # their query strings carry tokens and passwords


# Only these leave the sensor: with other settings Suricata also writes bodies, headers and certificates.
DETAIL_FIELDS = {
    "http": URL_FIELDS + ("hostname", "http_port", "http_method", "protocol", "status", "length", "http_user_agent",
                          "http_content_type"),
    "dns": ("type", "version", "rrname", "rrtype", "rcode"),
    "tls": ("sni", "version", "subject", "issuerdn", "serial", "fingerprint", "notbefore", "notafter", "ja4"),
}


def _with_query(dns):
    """In an alert the name stands in a list: `query` in Suricata 7, `queries` in Suricata 8. The first one is taken."""
    for key in ("query", "queries"):
        q = dns.get(key)
        if isinstance(q, list) and q and isinstance(q[0], dict):
            return dict(q[0], **dns)
    return dns


def _mask_params(text):
    return "&".join(p.split("=", 1)[0] + "=***" if "=" in p else "***" if p else "" for p in text.split("&"))


def mask_url(url):
    """The URL with the values of its parameters, its fragment and a user with password replaced by ***."""
    url, hashed, fragment = str(url).partition("#")
    url, asked, query = url.partition("?")
    url = re.sub(r"^([A-Za-z][A-Za-z0-9+.-]*://|//)[^/]*@", r"\1***@", url)
    fragment = _mask_params(fragment)
    return url + asked + _mask_params(query) + hashed + fragment


def compact_alert(ev):
    a = ev.get("alert") or {}
    out = {
        "ts": utc(ev.get("timestamp")),
        "flow_id": ev.get("flow_id"),
        "src_ip": ev.get("src_ip"),
        "src_port": ev.get("src_port"),
        "dest_ip": ev.get("dest_ip"),
        "dest_port": ev.get("dest_port"),
        "proto": ev.get("proto"),
        "app_proto": ev.get("app_proto"),
        "direction": ev.get("direction"),
        "sid": a.get("signature_id"),
        "gid": a.get("gid"),
        "rev": a.get("rev"),
        "signature": _clip(a.get("signature"), 300),
        "category": _clip(a.get("category"), 120),
        "severity": a.get("severity"),
        "action": a.get("action"),
    }
    # The counters at the moment of the alert, never added up between alerts: the server takes them as proof that
    # the source held the connection, and two forged one-way packets must not become one that was answered.
    flow = ev.get("flow")
    if isinstance(flow, dict):
        counts = {k: flow[k] for k in ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient")
                  if type(flow.get(k)) is int}
        if counts:
            out["flow"] = counts
    meta = a.get("metadata") or {}
    for k in ("signature_severity", "confidence", "attack_target", "deployment", "tag"):
        if k in meta:
            out.setdefault("metadata", {})[k] = [_clip(v, 60) for v in meta[k]][:5]
    for k, fields in DETAIL_FIELDS.items():
        d = ev.get(k)
        if not isinstance(d, dict):
            continue
        if k == "dns":
            d = _with_query(d)
        out[k] = {kk: _clip(mask_url(d[kk]) if k == "http" and kk in URL_FIELDS else d[kk], 300) for kk in fields
                  if isinstance(d.get(kk), (str, int, float))}
    eth = ev.get("ether") or {}
    if eth:
        out["src_mac"] = eth.get("src_mac")
        out["dest_mac"] = eth.get("dest_mac")
    return out


def _device_name(value):
    """A name a device gave itself: untrusted text, printable and short."""
    return "".join(c for c in _clip(value, 253) if c.isprintable()).strip().rstrip(".")


class Aggregator:
    EVENTS = ("alert", "anomaly", "flow", "dns", "tls", "http", "dhcp", "mdns")      # what add() counts

    def __init__(self, home_nets):
        self.nets = home_nets
        self.hostnames = {}        # MAC -> DHCP name, kept: the address is often assigned by a later event
        self.reset()

    def reset(self):
        self.alerts = []           # heap of (-rank, -arrival, alert): the top is the one that gives way
        self.alerts_seen = 0
        self.alerts_dropped = 0
        self.anomalies = defaultdict(int)
        self.names_dropped = 0
        self.flows_dropped = 0
        self.flows_dropped_bytes = 0
        # (local_ip, peer_ip, dest_port, proto, app_proto) -> counters
        self.flows = defaultdict(lambda: [0, 0, 0, 0, 0])  # out_b, in_b, out_p, in_p, n
        self.macs = {}
        self.dns = defaultdict(int)
        self.tls = defaultdict(int)
        self.http = defaultdict(int)
        self.device_names = {}     # (ip, name) -> MAC or None
        self.dns_odd = {}          # local_ip -> [answers NXDOMAIN, long names asked]

    def _mac(self, ip, mac):
        if ip and mac and (ip in self.macs or len(self.macs) < MAX_MACS) and is_local(ip, self.nets):
            self.macs[ip] = mac

    def add(self, ev):
        t = ev.get("event_type")
        if t == "alert":
            self._alert(ev)
        elif t == "anomaly":
            an = ev.get("anomaly") or {}
            self.anomalies[_clip(an.get("event") or an.get("type"), 80)] += 1
        elif t == "flow":
            self._flow(ev)
        elif t == "dns":
            d = ev.get("dns") or {}
            if d.get("type") in ("query", "request"):
                for q in ([d] if d.get("rrname") else d.get("queries") or []):      # Suricata 8 has a list
                    if q.get("rrname"):
                        name = _clip(q["rrname"], 253).lower()
                        self._name(self.dns, (ev.get("src_ip"), name, _clip(q.get("rrtype"), 10)))
                        if len(name) > LONG_NAME and not name.rstrip(".").endswith(".arpa"):
                            self._odd(ev.get("src_ip"), 1)
            elif d.get("type") in ("answer", "response") and d.get("rcode") == "NXDOMAIN":
                # the direction of an answer differs between Suricata versions: the device is not the one on port 53
                if ev.get("dest_port") == 53:
                    self._odd(ev.get("src_ip"), 0)
                elif ev.get("src_port") == 53:
                    self._odd(ev.get("dest_ip"), 0)
        elif t == "dhcp":
            self._dhcp(ev.get("dhcp") or {})
        elif t == "mdns":
            self._mdns(ev.get("mdns") or {})
        elif t == "tls":
            sni = (ev.get("tls") or {}).get("sni")
            if sni:
                self._name(self.tls, (ev.get("src_ip"), _clip(sni, 253).lower()))
        elif t == "http":
            host = (ev.get("http") or {}).get("hostname")
            if host:
                self._name(self.http, (ev.get("src_ip"), _clip(host, 253).lower()))

    def _odd(self, ip, what):
        if (ip in self.dns_odd or len(self.dns_odd) < MAX_MACS) and is_local(ip, self.nets):
            self.dns_odd.setdefault(ip, [0, 0])[what] += 1

    def _device(self, ip, name, mac=None):
        key = (ip, name)
        if name and (key in self.device_names or len(self.device_names) < MAX_MACS) and is_local(ip, self.nets):
            self.device_names[key] = mac or self.device_names.get(key)

    def _dhcp(self, d):
        """The host name is only in the extended DHCP log of Suricata."""
        mac = _clip(d.get("client_mac"), 17).lower()
        if not mac:
            return
        name = _device_name(d.get("hostname"))
        if name and (mac in self.hostnames or len(self.hostnames) < MAX_MACS):
            self.hostnames[mac] = name
        for key in ("assigned_ip", "client_ip"):
            ip = d.get(key)
            if ip and ip != "0.0.0.0":
                self._device(ip, self.hostnames.get(mac), mac)
                return

    def _mdns(self, m):
        """Address records of `name.local` in a response (Suricata 8); the value is keyed by the record type."""
        if m.get("type") != "response":
            return
        for rec in list(m.get("answers") or []) + list(m.get("additionals") or []):
            if not isinstance(rec, dict):
                continue
            name = _device_name(rec.get("rrname"))
            if not name.lower().endswith(".local"):
                continue
            for key in ("a", "aaaa"):
                values = rec.get(key)
                for ip in values if isinstance(values, list) else [values]:
                    if isinstance(ip, str):
                        self._device(ip, name)

    def _name(self, table, key):
        if key in table or len(table) < MAX_NAMES:
            table[key] += 1
        else:
            self.names_dropped += 1

    def _keep_big_flows(self):
        """The smallest flows give way, not the latest: a scan of many addresses must not hide a big transfer."""
        small = heapq.nsmallest(len(self.flows) - MAX_FLOWS, self.flows.items(), key=lambda kv: kv[1][0] + kv[1][1])
        for key, c in small:
            self.flows_dropped += c[4]
            self.flows_dropped_bytes += c[0] + c[1]
            del self.flows[key]

    def _alert(self, ev):
        self.alerts_seen += 1
        rank = severity_rank((ev.get("alert") or {}).get("severity"))
        if len(self.alerts) < MAX_ALERTS:
            heapq.heappush(self.alerts, (-rank, -self.alerts_seen, compact_alert(ev)))
            return
        self.alerts_dropped += 1
        if rank < -self.alerts[0][0]:     # more serious than the least serious one kept
            heapq.heapreplace(self.alerts, (-rank, -self.alerts_seen, compact_alert(ev)))

    def _flow(self, ev):
        f = ev.get("flow") or {}
        src, dst = ev.get("src_ip"), ev.get("dest_ip")
        eth = ev.get("ether") or {}
        smacs, dmacs = eth.get("src_macs") or [], eth.get("dest_macs") or []
        if smacs:
            self._mac(src, smacs[0])
        if dmacs:
            self._mac(dst, dmacs[0])
        ts_b, tc_b = f.get("bytes_toserver", 0), f.get("bytes_toclient", 0)
        ts_p, tc_p = f.get("pkts_toserver", 0), f.get("pkts_toclient", 0)
        port, proto, app = ev.get("dest_port"), ev.get("proto"), ev.get("app_proto")
        if is_local(src, self.nets):
            key, out_b, in_b, out_p, in_p = (src, dst, port, proto, app), ts_b, tc_b, ts_p, tc_p
        elif is_local(dst, self.nets):
            key, out_b, in_b, out_p, in_p = (dst, src, port, proto, app), tc_b, ts_b, tc_p, ts_p
        else:
            return
        if key not in self.flows and len(self.flows) >= 2 * MAX_FLOWS:
            self._keep_big_flows()
        c = self.flows[key]
        c[0] += out_b
        c[1] += in_b
        c[2] += out_p
        c[3] += in_p
        c[4] += 1

    def summary(self):
        if len(self.flows) > MAX_FLOWS:
            self._keep_big_flows()
        return {
            "flows_dropped": self.flows_dropped,
            "flows_dropped_bytes": self.flows_dropped_bytes,
            "names_dropped": self.names_dropped,
            "alerts": [a for _, _, a in sorted(self.alerts, key=lambda x: -x[1])],
            "alerts_dropped": self.alerts_dropped,
            "anomalies": dict(self.anomalies),
            "flows": [
                {"ip": k[0], "peer": k[1], "port": k[2], "proto": k[3], "app": k[4],
                 "out": v[0], "in": v[1], "out_pkts": v[2], "in_pkts": v[3], "n": v[4]}
                for k, v in self.flows.items()
            ],
            "macs": self.macs,
            "device_names": [{"ip": ip, "name": name, "mac": mac} for (ip, name), mac in self.device_names.items()],
            "dns_odd": [{"ip": ip, "nxdomain": n, "long": l} for ip, (n, l) in self.dns_odd.items()],
            "dns": [{"ip": k[0], "name": k[1], "type": k[2], "n": v} for k, v in self.dns.items()],
            "tls": [{"ip": k[0], "name": k[1], "n": v} for k, v in self.tls.items()],
            "http": [{"ip": k[0], "name": k[1], "n": v} for k, v in self.http.items()],
        }
