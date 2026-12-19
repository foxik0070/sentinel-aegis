"""Sentinel Aegis sensor daemon.

Every interval: read new EVE events, aggregate them, add port/Suricata/host
metrics and POST everything to Sentinel (/api/aegis/ingest). Sentinel may
ask for two things in its reply: a rules update (runs the local
suricata-rules.service, which stops Suricata for the update because of
memory) and, when the sensor is chosen as the blocking backend, the list of
addresses to drop on the bridge (see block.py).
"""
import argparse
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

from . import version
from .aggregate import Aggregator, parse_networks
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


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULTS))
    if path and os.path.exists(path):
        import yaml
        with open(path) as f:
            cfg.update(yaml.safe_load(f) or {})
    # Sentinel connection falls back to the agent's settings on the same host.
    api = {}
    if os.path.exists(cfg["agent_config"]):
        try:
            import yaml
            with open(cfg["agent_config"]) as f:
                api = (yaml.safe_load(f) or {}).get("sentinel_api") or {}
        except Exception:
            api = {}
    s = cfg.get("sentinel") or {}
    cfg["sentinel"] = {
        "url": (s.get("url") or api.get("url") or "").rstrip("/"),
        "host": s.get("host") or api.get("hostname") or socket.gethostname(),
        "ca_bundle": s.get("ca_bundle", api.get("ca_bundle")),
        "verify_tls": s.get("verify_tls", api.get("verify_tls", True)),
        "token": s.get("token") or api.get("token"),
        "token_file": s.get("token_file") or "/var/lib/sentinel/agent_token",
    }
    return cfg


def read_token(sc):
    try:
        with open(sc["token_file"]) as f:
            t = f.read().strip()
            if t:
                return t
    except OSError:
        pass
    return sc.get("token") or ""


def check_token_file(sc):
    """At start: a token file that others can read is tightened to 0600 and the old mode is reported (never the token).
    -> "ok" / "tightened" / "missing" / "unchanged" (could not be changed)."""
    path = sc.get("token_file")
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except (OSError, TypeError):
        return "missing"
    if not mode & 0o077:
        return "ok"
    try:
        os.chmod(path, 0o600)
    except OSError as e:
        print(f"[-] token file {path} is readable by others (mode {mode:04o}) and cannot be tightened: {e}", flush=True)
        return "unchanged"
    print(f"[!] token file {path} was readable by others (mode {mode:04o}), now 0600", flush=True)
    return "tightened"


def ssl_context(sc):
    if not sc["url"].startswith("https"):
        return None
    if sc.get("verify_tls") is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=sc.get("ca_bundle") or None)


def post(sc, payload, timeout=15):
    body = json.dumps(payload, separators=(",", ":")).encode()
    req = urllib.request.Request(
        sc["url"] + "/api/aegis/ingest", data=body, method="POST",
        headers={"Content-Type": "application/json", "X-Aegis-Token": read_token(sc)})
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
            }
            self.static_at = time.time()
        return self.static

    def collect(self):
        for ev in self.eve.read():
            self.agg.add(ev)
        summary = self.agg.summary()
        self.agg.reset()
        alerts = (self.pending_alerts + summary.pop("alerts"))[-MAX_PENDING_ALERTS:]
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
    check_token_file(cfg["sentinel"])
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    print("[+] sentinel-aegis %s -> %s as %s" % (version(), cfg["sentinel"]["url"], cfg["sentinel"]["host"]), flush=True)
    d.loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
