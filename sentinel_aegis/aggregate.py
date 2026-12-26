"""Turn EVE events of one reporting interval into a compact summary.

Sentinel gets aggregates, not raw events: per-device traffic, DNS names, TLS
server names and HTTP hosts are counted, only IDS alerts are sent one by one
(and capped). On a home network a minute of EVE output is tens of thousands
of lines; the summary is a few kilobytes.
"""
import heapq
import ipaddress
from collections import defaultdict

MAX_ALERTS = 500
MAX_FLOWS = 3000
MAX_NAMES = 2000
MAX_MACS = 2000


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


def compact_alert(ev):
    a = ev.get("alert") or {}
    out = {
        "ts": ev.get("timestamp"),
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
    meta = a.get("metadata") or {}
    for k in ("signature_severity", "confidence", "attack_target", "deployment", "tag"):
        if k in meta:
            out.setdefault("metadata", {})[k] = [_clip(v, 60) for v in meta[k]][:5]
    for k in ("http", "dns", "tls"):
        if isinstance(ev.get(k), dict):
            out[k] = {kk: _clip(vv, 300) for kk, vv in ev[k].items()
                      if isinstance(vv, (str, int, float))}
    eth = ev.get("ether") or {}
    if eth:
        out["src_mac"] = eth.get("src_mac")
        out["dest_mac"] = eth.get("dest_mac")
    return out


class Aggregator:
    def __init__(self, home_nets):
        self.nets = home_nets
        self.reset()

    def reset(self):
        self.alerts = []           # heap of (-rank, -arrival, alert): the top is the one that gives way
        self.alerts_seen = 0
        self.alerts_dropped = 0
        self.anomalies = defaultdict(int)
        # (local_ip, peer_ip, dest_port, proto, app_proto) -> counters
        self.flows = defaultdict(lambda: [0, 0, 0, 0, 0])  # out_b, in_b, out_p, in_p, n
        self.macs = {}
        self.dns = defaultdict(int)
        self.tls = defaultdict(int)
        self.http = defaultdict(int)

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
            if d.get("type") in ("query", "request") and d.get("rrname"):
                key = (ev.get("src_ip"), _clip(d.get("rrname"), 253).lower(), _clip(d.get("rrtype"), 10))
                if key in self.dns or len(self.dns) < MAX_NAMES:
                    self.dns[key] += 1
        elif t == "tls":
            sni = (ev.get("tls") or {}).get("sni")
            if sni:
                key = (ev.get("src_ip"), _clip(sni, 253).lower())
                if key in self.tls or len(self.tls) < MAX_NAMES:
                    self.tls[key] += 1
        elif t == "http":
            host = (ev.get("http") or {}).get("hostname")
            if host:
                key = (ev.get("src_ip"), _clip(host, 253).lower())
                if key in self.http or len(self.http) < MAX_NAMES:
                    self.http[key] += 1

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
        if key not in self.flows and len(self.flows) >= MAX_FLOWS:
            return
        c = self.flows[key]
        c[0] += out_b
        c[1] += in_b
        c[2] += out_p
        c[3] += in_p
        c[4] += 1

    def summary(self):
        return {
            "alerts": [a for _, _, a in sorted(self.alerts, key=lambda x: -x[1])],
            "alerts_dropped": self.alerts_dropped,
            "anomalies": dict(self.anomalies),
            "flows": [
                {"ip": k[0], "peer": k[1], "port": k[2], "proto": k[3], "app": k[4],
                 "out": v[0], "in": v[1], "out_pkts": v[2], "in_pkts": v[3], "n": v[4]}
                for k, v in self.flows.items()
            ],
            "macs": self.macs,
            "dns": [{"ip": k[0], "name": k[1], "type": k[2], "n": v} for k, v in self.dns.items()],
            "tls": [{"ip": k[0], "name": k[1], "n": v} for k, v in self.tls.items()],
            "http": [{"ip": k[0], "name": k[1], "n": v} for k, v in self.http.items()],
        }
