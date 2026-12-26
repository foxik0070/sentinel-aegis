"""Sentinel Aegis sensor daemon.

Every interval: read new EVE events, aggregate them, add port/Suricata/host
metrics and POST everything to Sentinel (/api/aegis/ingest). Sentinel may
ask for two things in its reply: a rules update (runs the local
suricata-rules.service, which stops Suricata for the update because of
memory) and, when the sensor is chosen as the blocking backend, the list of
addresses to drop on the bridge (see block.py).
"""
import argparse
import ipaddress
import json
import os
import signal
import socket
import ssl
import stat
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from . import version
from .aggregate import Aggregator, keep_serious, parse_networks
from .eve import EveTail, last_json_line
from . import system
from .block import Blocker
from .protect import Protector
from . import notify

DEFAULTS = {
    "interval": 60,
    "eve": "/var/log/suricata/eve.json",
    "stats": "/var/log/suricata/stats.json",
    "suricata_pidfile": "/run/suricata.pid",
    "rules_file": "/var/lib/suricata/rules/suricata.rules",
    "state_dir": "/var/lib/sentinel-aegis",
    "ports": ["aeg-mt", "aeg-sw", "br0", "eth0"],
    # Port facing the router: its rx is download, tx upload (UI charts).
    "uplink_port": "aeg-mt",
    "home_networks": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    "agent_config": "/etc/sentinel/agent_config.yaml",
    # Drop traffic of addresses blocked in Sentinel on the bridge (nftables).
    # Sentinel only sends a list when the sensor is chosen as the backend.
    "blocking": {"enabled": True},
    # Addresses and networks the sensor never drops, besides the ones it finds itself (gateway, name servers, own addresses, Sentinel).
    "never_block": [],
    "sentinel": {},
}
ALLOWED_COMMANDS = {"rules_update": ["systemctl", "start", "--no-block", "suricata-rules.service"]}
MAX_PENDING_ALERTS = 2000

_stop = False


def _on_signal(signum, frame):
    global _stop
    _stop = True


# the agent keeps its token in its own directory since 2026.12.075; before that it shared the server's
AGENT_TOKEN_FILES = ("/var/lib/sentinel-agent/agent_token", "/var/lib/sentinel/agent_token")


def agent_token_file():
    return next((p for p in AGENT_TOKEN_FILES if os.path.exists(p)), AGENT_TOKEN_FILES[-1])


def _remember_connection(state_dir, api, readable):
    """A rewritten agent config is a new file without the read grant for this service: keep what it said about the
    connection (never the token) and use it until the config can be read again."""
    path = os.path.join(state_dir or "", "agent_connection.json")
    keep = {k: api[k] for k in ("url", "hostname", "ca_bundle", "verify_tls") if k in api}
    try:
        if keep.get("url"):
            with open(path, "w") as f:
                json.dump(keep, f)
            return api
        if readable:                      # read fine and no connection in it: it was removed on purpose
            if os.path.exists(path):
                os.remove(path)
            return api
        with open(path) as f:
            old = json.load(f)
        print("[!] agent config not readable, using the connection remembered from it", flush=True)
        return old
    except (OSError, ValueError, TypeError):
        return api


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULTS))
    if path and os.path.exists(path):
        import yaml
        with open(path) as f:
            cfg.update(yaml.safe_load(f) or {})
    # Sentinel connection falls back to the agent's settings on the same host.
    api, readable = {}, False
    if os.path.exists(cfg["agent_config"]):
        try:
            import yaml
            with open(cfg["agent_config"]) as f:
                api = (yaml.safe_load(f) or {}).get("sentinel_api") or {}
            readable = True
        except Exception:
            api = {}
    api = _remember_connection(cfg.get("state_dir"), api, readable)
    s = cfg.get("sentinel") or {}
    cfg["sentinel"] = {
        "url": (s.get("url") or api.get("url") or "").rstrip("/"),
        "host": s.get("host") or api.get("hostname") or socket.gethostname(),
        "ca_bundle": s.get("ca_bundle", api.get("ca_bundle")),
        "verify_tls": s.get("verify_tls", api.get("verify_tls", True)),
        "token": s.get("token") or api.get("token"),
        "token_file": s.get("token_file"),
        "allow_http": s.get("allow_http") is True,       # only from the sensor's own configuration
    }
    return cfg


def read_token(sc):
    """Not configured: re-resolved on every call, not cached from process start - the agent can move its token
    file (to its own directory, once) while this process keeps running, and a stale cached path then reads
    nothing (found live: a sensor kept sending an empty token and was refused, until its own restart)."""
    path = sc["token_file"] or agent_token_file()
    try:
        with open(path) as f:
            t = f.read().strip()
            if t:
                return t
    except OSError:
        pass
    return sc.get("token") or ""


def _has_acl(path):
    try:
        return "system.posix_acl_access" in os.listxattr(path)
    except (OSError, AttributeError):
        return False


def check_token_file(sc):
    """At start: a token file that others can read is tightened to 0600 and the old mode is reported (never the token).
    -> "ok" / "tightened" / "missing" / "unchanged" (could not be changed)."""
    path = sc.get("token_file") or agent_token_file()
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except (OSError, TypeError):
        return "missing"
    # with an ACL the group bits are its mask (the grant to this service); without one, 0640 really lets the group read
    if not mode & 0o027 and (not mode & 0o040 or _has_acl(path)):
        return "ok"
    try:
        os.chmod(path, 0o600)
    except OSError as e:
        print(f"[-] token file {path} is readable by others (mode {mode:04o}) and cannot be tightened: {e}", flush=True)
        return "unchanged"
    print(f"[!] token file {path} was readable by others (mode {mode:04o}), now 0600", flush=True)
    return "tightened"


def ssl_context(sc):
    if not sc["url"].lower().startswith("https"):
        return None
    if sc.get("verify_tls") is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=sc.get("ca_bundle") or None)


def transport_allowed(sc):
    """The token travels in every report: https, or plain http only to this host or when explicitly allowed."""
    u = urlsplit(sc.get("url") or "")
    if u.scheme == "https":
        return True
    if u.scheme != "http" or not u.hostname:
        return False
    if sc.get("allow_http") is True or u.hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(u.hostname).is_loopback
    except ValueError:
        return False


REFUSED_URL = ("refusing to send the token to %s unencrypted: use https://, "
               "or set sentinel.allow_http: true in the sensor configuration")


def post(sc, payload, timeout=15):
    if not transport_allowed(sc):
        raise ValueError(REFUSED_URL % sc.get("url"))
    body = json.dumps(payload, separators=(",", ":")).encode()
    req = urllib.request.Request(
        sc["url"] + "/api/aegis/ingest", data=body, method="POST",
        headers={"Content-Type": "application/json"})
    req.add_unredirected_header("X-Aegis-Token", read_token(sc))  # never sent on to a redirect target
    with urllib.request.urlopen(req, timeout=timeout, context=ssl_context(sc)) as r:
        return json.loads(r.read() or b"{}")


def suricata_stats(path):
    obj = last_json_line(path) or {}
    st = obj.get("stats") or {}
    cap = st.get("capture") or {}
    det = st.get("detect") or {}
    eng = (det.get("engines") or [{}])[-1]
    return {
        "ts": obj.get("timestamp"),
        "uptime": st.get("uptime"),
        "packets": cap.get("kernel_packets"),
        "drops": cap.get("kernel_drops"),
        "alerts": det.get("alert"),
        "flows_active": (st.get("flow") or {}).get("active"),
        "bytes": (st.get("decoder") or {}).get("bytes"),
        "rules_loaded": eng.get("rules_loaded"),
        "rules_failed": eng.get("rules_failed"),
        "last_reload": eng.get("last_reload"),
    }


def privilege(status_path="/proc/self/status"):
    """The rights this process really runs with: "root", "limited" (holds capabilities) or "none"."""
    if os.geteuid() == 0:
        return "root"
    try:
        with open(status_path) as f:
            caps = next((int(line.split()[1], 16) for line in f if line.startswith("CapEff:")), 0)
    except (OSError, ValueError, IndexError):
        caps = 0
    return "limited" if caps else "none"


class Daemon:
    def __init__(self, cfg):
        self.cfg = cfg
        os.makedirs(cfg["state_dir"], exist_ok=True)
        self.state_file = os.path.join(cfg["state_dir"], "state.json")
        st = self._load_state()
        self.eve = EveTail(cfg["eve"], st.get("eve"))
        self.agg = Aggregator(parse_networks(cfg["home_networks"]))
        self.cpu = system.CpuUsage()
        self.pending_alerts = []
        self.command_results = []
        self.static = {}
        self.static_at = 0
        self.blocker = Blocker(cfg["state_dir"], bool((cfg.get("blocking") or {}).get("enabled", True)),
                               protector=Protector(cfg.get("never_block"), cfg["sentinel"].get("url", ""), system.run))
        self.blocker.restore()

    def _load_state(self):
        try:
            with open(self.state_file) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_state(self):
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"eve": self.eve.position()}, f)
        os.replace(tmp, self.state_file)

    def _static_info(self):
        # Things that change rarely: refreshed hourly.
        if time.time() - self.static_at > 3600 or not self.static:
            self.static = {
                "suricata_version": system.suricata_version(),
                "rule_sources": system.rule_sources(),
                # True only on a host where the ACL grants (BEZPECNOST-2026-12 S1) could not be set up and the
                # package's postinst fell back to a 10-package-run-as-root.conf drop-in instead.
                "running_as_root": os.geteuid() == 0,
                "privilege": privilege(),
            }
            self.static_at = time.time()
        return self.static

    def collect(self):
        for _ in range(64):                   # batches: a backlog is read without holding it all in memory
            for ev in self.eve.read():
                self.agg.add(ev)
            if not self.eve.more:
                break
        summary = self.agg.summary()
        self.agg.reset()
        waiting = self.pending_alerts + summary.pop("alerts")
        alerts = keep_serious(waiting, MAX_PENDING_ALERTS)
        if len(waiting) > len(alerts):
            summary["alerts_dropped"] = summary.get("alerts_dropped", 0) + len(waiting) - len(alerts)
        cfg = self.cfg
        mem = system.memory()
        return {
            "host": cfg["sentinel"]["host"],
            "version": version(),
            "interval": cfg["interval"],
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "status": dict(self._static_info(), **{
                "uptime": system.uptime(),
                "suricata": system.unit_active("suricata.service"),
                "rules_updating": system.unit_active("suricata-rules.service") == "activating",
                "rules_mtime": system.file_mtime(cfg["rules_file"]),
                "suricata_rss": system.process_rss(cfg["suricata_pidfile"]),
                "uplink_port": cfg.get("uplink_port") or "",
            }),
            "ports": {p: system.port(p) for p in cfg["ports"]},
            "suricata": suricata_stats(cfg["stats"]),
            "hw": {
                "temps": system.temperatures(),
                "cpu": self.cpu.usage(),
                "load1": system.load1(),
                "mem": mem,
                "disk": system.disk("/"),
                "npu": system.npu(),
            },
            "alerts": alerts,
            "command_results": self.command_results,
            "blocklist": self.blocker.status(),
            **summary,
        }

    def run_commands(self, commands):
        for c in commands or []:
            if not isinstance(c, dict):
                continue
            argv = ALLOWED_COMMANDS.get(c.get("cmd"))
            if argv is None:
                self.command_results.append({"id": c.get("id"), "ok": False, "output": "unknown command"})
                continue
            rc, out = system.run(argv, timeout=30)
            self.command_results.append({"id": c.get("id"), "ok": rc == 0, "output": out[-500:]})

    def cycle(self):
        payload = self.collect()
        try:
            resp = post(self.cfg["sentinel"], payload)
        except (urllib.error.URLError, OSError, ValueError) as e:
            print("[-] Sentinel push failed: %s" % e, flush=True)
            self.pending_alerts = payload["alerts"]
            self._save_state()
            return False
        self.pending_alerts = []
        self.command_results = []
        self.run_commands(resp.get("commands"))
        if "blocklist" in resp:
            self.blocker.update(resp["blocklist"])
        self._save_state()
        return True

    def loop(self):
        interval = max(10, int(self.cfg["interval"]))
        first = True
        while not _stop:
            start = time.time()
            try:
                self.cycle()
            except Exception as e:  # never die on a bad cycle
                print("[-] cycle error: %r" % e, flush=True)
            if first:
                notify.ready()
                first = False
            notify.watchdog()              # alive: the cycle returned (every network call has a time limit)
            while not _stop and time.time() - start < interval:
                time.sleep(1)
                notify.watchdog()
        notify.stopping()
        self._save_state()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sentinel-aegis")
    ap.add_argument("-c", "--config", default="/etc/sentinel-aegis/config.yaml")
    ap.add_argument("--once", action="store_true", help="collect once and print, do not send")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    d = Daemon(cfg)
    if a.once:
        d.eve.read()  # establish position
        time.sleep(2)
        out = d.collect()
        print(json.dumps({k: (v if k not in ("flows", "dns", "tls", "http") else len(v))
                          for k, v in out.items()}, indent=2, default=str))
        return 0
    if not cfg["sentinel"]["url"]:
        print("[-] no Sentinel URL (config sentinel.url or agent config)", file=sys.stderr)
        return 2
    if not transport_allowed(cfg["sentinel"]):
        print("[-] " + REFUSED_URL % cfg["sentinel"]["url"], file=sys.stderr)
        return 2
    check_token_file(cfg["sentinel"])
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    print("[+] sentinel-aegis %s -> %s as %s" % (version(), cfg["sentinel"]["url"], cfg["sentinel"]["host"]), flush=True)
    d.loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
