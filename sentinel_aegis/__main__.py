"""Sentinel Aegis sensor daemon.

Every interval: read new EVE events, aggregate them, add port/Suricata/host
metrics and POST everything to Sentinel (/api/aegis/ingest). Sentinel may
ask for two things in its reply: a rules update (runs the local
suricata-rules.service, which stops Suricata for the update because of
memory) and, when the sensor is chosen as the blocking backend, the list of
addresses to drop on the bridge (see block.py).
"""
import argparse
import heapq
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
from . import remote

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
    # Home networks, never_block and interval may be changed in Sentinel (see remote.py); false: only this file.
    "remote_settings": True,
    "sentinel": {},
}
ALLOWED_COMMANDS = {"rules_update": ["systemctl", "start", "--no-block", "suricata-rules.service"]}
RULES_UNIT = "suricata-rules.service"
RULES_TIMEOUT = 3600              # an update that did not finish by then is reported as failed
MAX_PENDING_ALERTS = 2000
MAX_BODY = 8 * 1024 * 1024        # Sentinel takes 16 MiB; a proxy in front of it may take less, see Daemon.send
MIN_BODY = 64 * 1024
BODY_RETRY = 3600                 # a limit lowered by a 413 is doubled again after this long
DEFAULT_CONFIG = "/etc/sentinel-aegis/config.yaml"
PROTOCOL = 1                      # shape of the report: raised when a field changes its meaning or is removed
SAY_AGAIN = 3600                  # an error that stays is said again after this long

_stop = False
_reload = False


def _on_signal(signum, frame):
    global _stop
    _stop = True


def _on_reload(signum, frame):
    global _reload
    _reload = True


# the agent keeps its token in its own directory since 2026.12.075; before that it shared the server's
AGENT_TOKEN_FILES = ("/var/lib/sentinel-agent/agent_token", "/var/lib/sentinel/agent_token")


def agent_token_file():
    return next((p for p in AGENT_TOKEN_FILES if os.path.exists(p)), AGENT_TOKEN_FILES[-1])


CONNECTION_KEYS = {"url": str, "hostname": str, "ca_bundle": str, "verify_tls": bool, "token": str}


def _connection(value, where):
    """(the usable keys of a connection written by somebody else, whether all of it was usable)."""
    if value is None:
        return {}, True
    if not isinstance(value, dict):
        _ignored(where, "is not a section")
        return {}, False
    good, whole = {}, True
    for k, v in value.items():
        kind = CONNECTION_KEYS.get(k)
        if kind is None or v is None:
            continue
        if isinstance(v, kind):
            good[k] = v
        else:
            _ignored("%s: %s" % (where, k), "is not %s" % ("true or false" if kind is bool else "a text"))
            whole = False
    return good, whole


def _remember_connection(state_dir, api, readable, write=True):
    """A rewritten agent config is a new file without the read grant for this service: keep what it said about the
    connection (never the token) and use it until the config can be read again."""
    path = os.path.join(state_dir or "", "agent_connection.json")
    keep = {k: api[k] for k in ("url", "hostname", "ca_bundle", "verify_tls") if k in api}
    try:
        if keep.get("url") and not write:
            return api
        if keep.get("url"):
            with open(path, "w") as f:
                json.dump(keep, f)
            return api
        if readable:                      # read fine and no connection in it: it was removed on purpose
            if write and os.path.exists(path):
                os.remove(path)
            return api
        with open(path) as f:
            old = _connection(json.load(f), path)[0]
        if not old:
            return api
        print("[!] agent config not readable, using the connection remembered from it", flush=True)
        return old
    except (OSError, ValueError, TypeError):
        return api


SENTINEL_KEYS = {"url": str, "host": str, "ca_bundle": str, "verify_tls": bool, "token": str, "token_file": str,
                 "allow_http": bool}


def _ignored(what, why):
    print("[!] configuration: %s %s, ignored" % (what, why), flush=True)


def _setting(key, value):
    """The value of one key as the daemon can use it, or None (said why)."""
    default = DEFAULTS[key]
    if key == "interval":
        try:
            if not isinstance(value, bool):
                return int(value)
        except (TypeError, ValueError, OverflowError):
            pass
        return _ignored(key, "is not a number")
    if isinstance(default, list):
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return _ignored(key, "is not a list of texts")
        if key != "ports":                  # lists of addresses and networks
            for v in value:
                if not parse_networks([v]):
                    _ignored("%s: %r" % (key, v), "is not an address or a network")
        return value
    if not isinstance(value, type(default)):
        return _ignored(key, "is not a %s" % ("section" if isinstance(default, dict) else "text"))
    return value


def _blocking(value):
    """`blocking: false` or `blocking: {enabled: false}`; anything else is refused rather than guessed."""
    if isinstance(value, dict):
        for k in value:
            if k != "enabled":
                _ignored("blocking.%s" % k, "is not a known key")
        value = value.get("enabled", True)
    if value is None:
        value = True
    if not isinstance(value, bool):
        raise ValueError("blocking (or blocking.enabled) must be true or false")
    return {"enabled": value}


def read_config(path):
    """The sensor's own file over the defaults."""
    cfg = json.loads(json.dumps(DEFAULTS))
    if not path or not os.path.exists(path):
        return cfg
    import yaml
    with open(path) as f:
        try:
            own = yaml.safe_load(f)
        except yaml.YAMLError as e:
            mark = getattr(e, "problem_mark", None)        # not the text of the line: it may hold the token
            raise ValueError("%s is not valid YAML%s" % (path, " (line %d)" % (mark.line + 1) if mark else ""))
    if own is None:
        return cfg
    if not isinstance(own, dict):
        raise ValueError("%s does not hold `key: value` settings" % path)
    for key, value in own.items():
        if key not in DEFAULTS:
            _ignored(key, "is not a known key")
        elif key == "blocking":
            cfg[key] = _blocking(value)
        elif key == "remote_settings":
            if value is not None and not isinstance(value, bool):
                raise ValueError("remote_settings must be true or false")     # a refusal must not be guessed
            cfg[key] = value is not False
        else:
            value = _setting(key, value)
            if value is not None:
                cfg[key] = value
    sentinel = {}
    for k, v in cfg["sentinel"].items():
        if k not in SENTINEL_KEYS:
            _ignored("sentinel.%s" % k, "is not a known key")
        elif v is not None and not isinstance(v, SENTINEL_KEYS[k]):
            _ignored("sentinel.%s" % k, "is not %s" % ("true or false" if SENTINEL_KEYS[k] is bool else "a text"))
        elif v is not None:
            sentinel[k] = v
    cfg["sentinel"] = sentinel
    return cfg


def load_config(path, remember=True):
    cfg = read_config(path)
    # Sentinel connection falls back to the agent's settings on the same host.
    api, readable = {}, False
    if os.path.exists(cfg["agent_config"]):
        try:
            import yaml
            with open(cfg["agent_config"]) as f:
                api = (yaml.safe_load(f) or {}).get("sentinel_api")
            # a value of another shape counts as unreadable, so the remembered connection is not thrown away for it
            api, readable = _connection(api, "%s: sentinel_api" % cfg["agent_config"])
        except Exception:
            api = {}
    api = _remember_connection(cfg.get("state_dir"), api, readable, remember)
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


def warn_weak_settings(cfg):
    if cfg["sentinel"].get("verify_tls") is False:
        print("[!] verify_tls is off: the certificate of Sentinel is not checked, anybody on the way can read the token "
              "and send this sensor a list of addresses to drop", flush=True)
    if (cfg.get("blocking") or {}).get("enabled") and not cfg.get("never_block"):
        print("[!] never_block is empty: the router of the inspected network is protected only when it is also the default "
              "gateway of this machine", flush=True)


def encode(payload):
    return json.dumps(payload, separators=(",", ":")).encode()


def fit(payload, limit):
    """Cuts the report to `limit` bytes and returns its size. Somebody in the network can make its texts long: the details go first, then the
    lists, then the least serious alerts; what was left out is said in `truncated`."""
    body = encode(payload)
    left_out = []

    def details():
        for a in payload["alerts"]:
            for k in ("http", "dns", "tls", "metadata"):
                a.pop(k, None)

    def names():
        payload.update(http=[], dns=[], tls=[], anomalies={}, device_names=[], dns_odd=[])

    def flows():
        payload["flows"] = heapq.nlargest(200, payload["flows"], key=lambda f: f["out"] + f["in"])
        payload["macs"] = {}

    for what, cut in (("details", details), ("names", names), ("flows", flows)):
        if len(body) <= limit:
            break
        cut()
        left_out.append(what)
        payload["truncated"] = left_out
        body = encode(payload)
    while len(body) > limit and payload["alerts"]:
        n = len(payload["alerts"])
        payload["alerts"] = keep_serious(payload["alerts"], n // 2)
        payload["alerts_dropped"] = payload.get("alerts_dropped", 0) + n - n // 2
        body = encode(payload)
    return len(body)


def post(sc, payload, timeout=15):
    if not transport_allowed(sc):
        raise ValueError(REFUSED_URL % sc.get("url"))
    body = encode(payload)
    req = urllib.request.Request(
        sc["url"] + "/api/aegis/ingest", data=body, method="POST",
        headers={"Content-Type": "application/json"})
    req.add_unredirected_header("X-Aegis-Token", read_token(sc))  # never sent on to a redirect target
    with urllib.request.urlopen(req, timeout=timeout, context=ssl_context(sc)) as r:
        return json.loads(r.read() or b"{}")


def explain(e, url=""):
    """Why a report was not taken, in words that say what to look at."""
    if isinstance(e, urllib.error.HTTPError):
        why = {401: "the token was refused: check the agent's token on this host (sentinel.token_file)",
               403: "this machine is not approved: approve its agent in Sentinel",
               404: "nothing takes reports at this address: check sentinel.url",
               413: "the report is too big for Sentinel or a proxy in front of it",
               429: "too many requests"}.get(e.code, "Sentinel or a proxy in front of it failed" if e.code >= 500 else "refused")
        return "HTTP %d, %s" % (e.code, why)
    reason = e.reason if isinstance(e, urllib.error.URLError) else e
    host = urlsplit(url).hostname or url
    if isinstance(reason, ssl.SSLCertVerificationError):
        return ("the certificate of %s was not accepted (%s): check the clock and sentinel.ca_bundle"
                % (host, getattr(reason, "verify_message", "") or reason))
    if isinstance(reason, ssl.SSLError):
        return "TLS with %s failed: %s" % (host, reason)
    if isinstance(reason, socket.gaierror):
        return "the name %s cannot be resolved: check DNS and sentinel.url" % host
    if isinstance(reason, ConnectionRefusedError):
        return "%s refused the connection: is Sentinel running, is the port right?" % host
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "%s did not answer in time" % host
    return str(reason)


class Repeated:
    """An error said once, then once an hour with a count, and once more when it is over."""
    text, count, said = "", 0, 0.0

    def failed(self, what, text):
        self.count += 1
        if text != self.text:
            print("[-] %s: %s" % (what, text), flush=True)
        elif time.monotonic() - self.said >= SAY_AGAIN:
            print("[-] %s still (%d times): %s" % (what, self.count, text), flush=True)
        else:
            return
        self.text, self.said = text, time.monotonic()

    def over(self, message):
        if self.count:
            print("[+] %s after %d failed" % (message, self.count), flush=True)
        self.text, self.count = "", 0


def suricata_stats(path):
    obj = last_json_line(path) or {}
    st = obj.get("stats") or {}
    cap = st.get("capture") or {}
    det = st.get("detect") or {}
    eng = (det.get("engines") or [{}])[-1]
    return {
        "ts": obj.get("timestamp"),
        "age": system.file_age(path),       # the numbers below are this old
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
    blind = False           # the log of events exists and may not be read
    ipv6_known = False      # an IPv6 network is among the home networks
    max_body = MAX_BODY
    body_lowered = 0.0

    def __init__(self, cfg, dry=False):
        self.cfg = cfg
        self.dry = dry                  # --once: look only, change neither the rules nor the files
        if not dry:
            os.makedirs(cfg["state_dir"], exist_ok=True)
        self.state_file = os.path.join(cfg["state_dir"], "state.json")
        st = self._load_state()
        self.eve = EveTail(cfg["eve"], st.get("eve"), wanted=Aggregator.EVENTS)
        self.agg = Aggregator(parse_networks(cfg["home_networks"]))
        self.cpu = system.CpuUsage()
        self.queue_file = os.path.join(cfg["state_dir"], "queue.json")
        self.queue_saved = ""
        self.pending_alerts, self.pending_dropped, self.command_results = [], 0, []
        self.unconfirmed = False
        self.rules = None               # a rules update that was started and has not finished
        self.rules_since = 0.0
        self._load_queue()
        self.static = {}
        self.static_at = 0
        self.push_errors = Repeated()
        self.members = {}               # bridge -> members ever seen in it
        self.down = set()
        self.ports_said = set()
        self.bad_events = 0
        self.blocker = Blocker(cfg["state_dir"], bool((cfg.get("blocking") or {}).get("enabled", True)),
                               protector=Protector(cfg.get("never_block"), cfg["sentinel"].get("url", ""), system.run,
                                                   home=self._protected_networks))
        self._init_settings()              # before restore: an address never to be dropped must not be dropped
        if not dry:
            self.blocker.restore()

    # --- settings from Sentinel (remote.py) ---------------------------

    def _init_settings(self):
        self.local = {k: self.cfg.get(k, DEFAULTS[k]) for k in ("home_networks", "never_block", "interval")}
        self.own_ipv6 = []
        self.refusal = remote.refused_because(self.cfg)
        self.remote, self.remote_rev, self.settings_error, self.refused_rev = {}, "", "", None
        if not self.refusal:
            self.remote, self.remote_rev = remote.load(self.cfg["state_dir"])
            if self.remote:
                print("[+] settings from Sentinel in use: %s" % ", ".join(sorted(self.remote)), flush=True)
                self._use_settings()

    def _protected_networks(self):
        """Devices never dropped: the networks in use and always those of the local file too, so that Sentinel can add
        to this protection but not take from it."""
        return self.agg.nets + parse_networks(self.local["home_networks"]) + self.own_ipv6

    def _use_settings(self):
        """The local file with what Sentinel changed on top; never_block is added to the local one."""
        self.cfg["home_networks"] = self.remote.get("home_networks", self.local["home_networks"])
        self.cfg["interval"] = self.remote.get("interval", self.local["interval"])
        protector = self.blocker.protector
        protector.extra = parse_networks(list(self.local["never_block"]) + self.remote.get("never_block", []))
        self._own_ipv6()
        protector.expire()

    def apply_settings(self, data):
        """Settings in a reply of Sentinel. Refused ones change nothing; the reason goes back with the next report."""
        if self.refusal or not isinstance(data, dict):
            return
        rev = str(data.get("rev") or "")[:32]
        if rev == self.refused_rev or (rev == self.remote_rev and not self.settings_error):
            return
        settings, why = remote.check(data)
        if why:
            self.settings_error, self.refused_rev = why[:200], rev
            print("[-] settings from Sentinel refused, nothing changed: %s" % why, flush=True)
            return
        self.settings_error, self.refused_rev = "", None
        changed = settings != self.remote
        self.remote, self.remote_rev = settings, rev
        if not self.dry:
            try:
                remote.save(self.cfg["state_dir"], settings, rev)
            except OSError as e:
                print("[-] cannot keep the settings from Sentinel over a restart: %s" % e, flush=True)
        if changed:
            self._use_settings()
            print("[+] settings changed by Sentinel: %s" % (json.dumps(settings) if settings else
                                                            "none, the local file applies"), flush=True)
            if not self.dry:
                self.blocker.verify()

    def settings_status(self):
        return {"accepts": not self.refusal, "why": self.refusal, "rev": self.remote_rev, "error": self.settings_error,
                "local": self.local}

    def _load_state(self):
        try:
            with open(self.state_file) as f:
                st = json.load(f)
            if not isinstance(st, dict) or not isinstance(st.get("eve") or {}, dict):
                raise ValueError("unexpected content")
            return st
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as e:
            print("[!] %s is damaged or cannot be read, starting without it: %s" % (self.state_file, e), flush=True)
            return {}

    def _load_queue(self):
        """What Sentinel has not taken yet, from before a restart."""
        try:
            with open(self.queue_file) as f:
                text = f.read()
            q = json.loads(text)
            self.pending_alerts = [a for a in q["alerts"] if isinstance(a, dict)][-MAX_PENDING_ALERTS:]
            self.command_results = [r for r in q["command_results"] if isinstance(r, dict)][-20:]
            self.pending_dropped = int(q["alerts_dropped"])
            if isinstance(q.get("rules"), dict):
                self.rules, self.rules_since = q["rules"], time.monotonic()
            self.queue_saved = text
        except (OSError, ValueError, TypeError, KeyError):
            pass

    def _save_queue(self):
        """Written only when it changes; no file when nothing waits."""
        text = ""
        if self.pending_alerts or self.pending_dropped or self.command_results or self.rules:
            q = {"alerts": self.pending_alerts, "alerts_dropped": self.pending_dropped, "command_results": self.command_results}
            if self.rules:
                q["rules"] = self.rules
            text = json.dumps(q, separators=(",", ":"))
        if text == self.queue_saved:
            return
        if text:
            tmp = self.queue_file + ".tmp"
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(text)
            os.replace(tmp, self.queue_file)
        elif os.path.exists(self.queue_file):
            os.remove(self.queue_file)
        self.queue_saved = text

    def _save(self):
        """The queue first: a position saved without it would lose what was read. A full disk must not stop reports."""
        try:
            self._save_queue()
            self._save_state()
        except OSError as e:
            print("[-] cannot save the state: %s" % e, flush=True)

    def _save_state(self):
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"eve": self.eve.position()}, f)
        os.replace(tmp, self.state_file)

    def _static_info(self):
        # Things that change rarely: refreshed hourly.
        hourly = not self.static_at or time.monotonic() - self.static_at > 3600
        # Started before the network or Suricata: an empty answer is asked again with the next report, not in an hour.
        if hourly or not self.ipv6_known:
            self._own_ipv6()
        if not hourly and not self.static.get("suricata_version"):
            self.static["suricata_version"] = system.suricata_version()
        if hourly:
            self.static = {
                "suricata_version": system.suricata_version(),
                "rule_sources": system.rule_sources(),
                # True means a drop-in put the unit back to root (the administrator's, or one an installation of the package wrote).
                "running_as_root": os.geteuid() == 0,
                "privilege": privilege(),
            }
            self.static_at = time.monotonic()
        # asked again while the clock is not synchronized: a board without a battery starts that way
        if hourly or self.static.get("ntp_synced") is False:
            synced = system.ntp_synced()
            if synced is False and self.static.get("ntp_synced") is None:
                print("[!] the clock is not synchronized (NTP): the times of alerts may be wrong", flush=True)
            self.static["ntp_synced"] = synced
        return self.static

    def _say_port(self, key, message):
        if key not in self.ports_said:
            self.ports_said.add(key)
            print("[!] " + message, flush=True)

    def _ports(self, bridges):
        """The configured interfaces. When none of them is in a bridge (another hardware than the default names),
        the network cards of the bridges are reported too."""
        ports = list(self.cfg["ports"])
        members = [m for b in bridges.values() for m in b]
        if members and not any(p in members for p in ports):
            found = sorted(m for m in members if system.physical(m))
            if found:
                ports += found
                self._say_port("ports", "none of the configured ports is in a bridge, reporting %s too: set ports and "
                                        "uplink_port in the configuration" % ", ".join(found))
        uplink = self.cfg.get("uplink_port")
        if uplink and members and system.port(uplink) is None:
            self._say_port("uplink", "uplink_port %s does not exist: download and upload cannot be told apart" % uplink)
        return {p: system.port(p) for p in ports}

    def _bridges(self, bridges):
        """{bridge: {member: up}} of the configured bridges; a member that left stays, as down."""
        out = {}
        for name in self.cfg["ports"]:
            seen = self.members.setdefault(name, set())
            now = bridges.get(name, {})
            seen.update(now)
            if not seen:
                continue
            out[name] = {m: now.get(m, False) for m in sorted(seen)}
            for member, up in out[name].items():
                key = (name, member)
                if not up and key not in self.down:
                    self.down.add(key)
                    print("[!] %s of the bridge %s is down or gone" % (member, name), flush=True)
                elif up and key in self.down:
                    self.down.discard(key)
                    print("[+] %s of the bridge %s is up again" % (member, name), flush=True)
        return out

    def _own_ipv6(self):
        """Devices have public IPv6 addresses: without the network of the sensor their traffic belongs to nobody. A
        configuration that names an IPv6 network itself is left alone."""
        nets = parse_networks(self.cfg["home_networks"])
        in_use = any(n.version == 6 for n in nets)
        local = any(n.version == 6 for n in parse_networks(self.local["home_networks"]))
        # the sensor's own IPv6 networks are looked up unless the local file names the IPv6 networks itself: they stay
        # protected even when Sentinel lists another one
        own = [] if local and in_use else parse_networks(system.ipv6_networks())
        if not in_use:
            nets += own
        self.own_ipv6 = [] if local else own
        self.ipv6_known = any(n.version == 6 for n in nets)
        self.agg.nets = nets

    def collect(self):
        static = self._static_info()          # also finds the own networks, before the first event is counted
        for _ in range(64):                   # batches: a backlog is read without holding it all in memory
            for ev in self.eve.read():
                try:
                    self.agg.add(ev)
                except Exception as e:        # one odd event must not take the rest of the batch with it
                    self.bad_events += 1
                    if self.bad_events == 1:
                        print("[-] event not understood (reported once): %r" % e, flush=True)
            if not self.eve.more:
                break
        if self.eve.error == "unreadable" and not self.blind:
            print("[-] %s cannot be read by this service: the sensor sees nothing" % self.cfg["eve"], flush=True)
        self.blind = self.eve.error == "unreadable"
        summary = self.agg.summary()
        self.agg.reset()
        waiting = self.pending_alerts + summary.pop("alerts")
        alerts = keep_serious(waiting, MAX_PENDING_ALERTS)
        dropped = self.pending_dropped + summary.get("alerts_dropped", 0) + len(waiting) - len(alerts)
        if dropped:
            summary["alerts_dropped"] = dropped
        self.pending_alerts, self.pending_dropped = alerts, dropped      # waits until Sentinel has taken it
        cfg = self.cfg
        mem = system.memory()
        if not self.dry:
            self.blocker.verify()
        self._finish_rules()
        bridges = system.bridges()
        return {
            "protocol": PROTOCOL,
            "host": cfg["sentinel"]["host"],
            "version": version(),
            "interval": cfg["interval"],
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "status": dict(static, **{
                # age: seconds since Suricata wrote the last event; error: "" / "missing" / "unreadable" / text
                "eve": {"age": self.eve.age(), "error": self.eve.error, "bad": self.bad_events},
                "uptime": system.uptime(),
                "suricata": system.unit_active("suricata.service"),
                "rules_updating": system.unit_active("suricata-rules.service") == "activating",
                "rules_mtime": system.file_mtime(cfg["rules_file"]),
                "suricata_rss": system.process_rss(cfg["suricata_pidfile"]),
                "uplink_port": cfg.get("uplink_port") or "",
                "tls_verify": cfg["sentinel"].get("verify_tls") is not False,
                "bridges": self._bridges(bridges),
            }),
            "ports": self._ports(bridges),
            "suricata": suricata_stats(cfg["stats"]),
            "hw": {
                "temps": system.temperatures(),
                "cpu": self.cpu.usage(),
                "load1": system.load1(),
                "mem": mem,
                "disk": system.disk("/"),
                "log_disk": system.disk(os.path.dirname(cfg["eve"])),
                "npu": system.npu(),
            },
            "alerts": alerts,
            "command_results": self.command_results,
            "blocklist": self.blocker.status(),
            "settings": self.settings_status(),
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
            before = system.unit_state(RULES_UNIT).get("InactiveExitTimestampMonotonic")
            rc, out = system.run(argv, timeout=30)
            if rc == 0:              # only queued: the result is known when the unit has finished
                self.rules, self.rules_since = {"id": c.get("id"), "stamp": before}, time.monotonic()
                continue
            self.command_results.append({"id": c.get("id"), "ok": rc == 0, "output": out[-500:]})

    def _finish_rules(self):
        """Report a started rules update once its unit has run to the end."""
        if not self.rules:
            return
        st = system.unit_state(RULES_UNIT)
        state = st.get("ActiveState")
        running = state in ("activating", "deactivating", "reloading") or st.get("SubState") == "running"
        if st and not running and st.get("InactiveExitTimestampMonotonic") != self.rules.get("stamp"):
            ok = st.get("Result") == "success" and state != "failed"
            out = "" if ok else "%s failed (%s), see journalctl -u %s" % (RULES_UNIT, st.get("Result") or state, RULES_UNIT)
        elif time.monotonic() - self.rules_since > RULES_TIMEOUT:
            ok, out = False, "%s did not finish" % RULES_UNIT
        else:
            return
        self.command_results.append({"id": self.rules.get("id"), "ok": ok, "output": out})
        self.rules = None

    def send(self, payload):
        """A report refused as too big (413) is sent again smaller, and the size that passed is kept for the next ones.
        A proxy may have been set wrong only for a while: after an hour a bigger size is tried again."""
        if self.max_body < MAX_BODY and time.monotonic() - self.body_lowered >= BODY_RETRY:
            self.max_body, self.body_lowered = min(MAX_BODY, self.max_body * 2), time.monotonic()
        while True:
            size = fit(payload, self.max_body)
            try:
                return post(self.cfg["sentinel"], payload)
            except urllib.error.HTTPError as e:
                if e.code != 413 or size <= MIN_BODY:
                    raise
                self.max_body, self.body_lowered = max(MIN_BODY, size // 2), time.monotonic()
                print("[!] report of %d bytes refused as too big, limit is now %d" % (size, self.max_body), flush=True)

    def cycle(self):
        payload = self.collect()
        self._save()                       # before sending: a restart now must not lose what was read
        try:
            resp = self.send(payload)
            if not isinstance(resp, dict):
                raise ValueError("unexpected answer, not a JSON object")
        except Exception as e:             # whatever went wrong on the way, the report was not taken
            self.push_errors.failed("Sentinel push failed", explain(e, self.cfg["sentinel"]["url"]))
            self._keep(payload)
            return False
        self.push_errors.over("Sentinel answers again")
        if resp.get("unconfirmed"):        # accepted, but its data were thrown away
            if not self.unconfirmed:
                print("[!] Sentinel does not take the data yet: a superadmin has to confirm this sensor in the Aegis "
                      "window. Alerts wait until then.", flush=True)
            self.unconfirmed = True
            self.blocker.online()
            self._keep(payload)
            return False
        self.unconfirmed = False
        self.pending_alerts, self.pending_dropped, self.command_results = [], 0, []
        self._save()
        self.blocker.online()
        if "settings" in resp:             # before the list of blocks: a new never_block applies to it
            try:
                self.apply_settings(resp["settings"])
            except Exception as e:
                print("[-] settings from Sentinel not applied: %r" % e, flush=True)
        self.run_commands(resp.get("commands"))
        self._save()                       # a result of a command is kept over a restart too
        if "blocklist" in resp:
            self.blocker.update(resp["blocklist"])
        return True

    def _keep(self, payload):
        """The alerts of a report that was not taken; `fit` may have left some out of it."""
        self.pending_alerts = payload["alerts"]
        self.pending_dropped = payload.get("alerts_dropped", 0)
        self._save()

    def loop(self):
        """Until a stop or a reload is asked for."""
        first = True
        errors = Repeated()
        while not (_stop or _reload):
            start = time.monotonic()       # the clock of a board without a battery jumps after the start
            try:
                self.cycle()
                errors.over("the cycle works again")
            except Exception as e:  # never die on a bad cycle
                errors.failed("cycle error", repr(e))
            if first and not self.blind:   # not ready = started again after a while, which renews the right to read
                notify.ready()
                first = False
            notify.watchdog()              # alive: the cycle returned (every network call has a time limit)
            interval = max(10, int(self.cfg["interval"]))       # Sentinel may have changed it in this cycle
            while not (_stop or _reload) and time.monotonic() - start < interval:
                time.sleep(1)
                notify.watchdog()
        if _stop:
            notify.stopping()
        self._save_state()


def describe(cfg, path):
    """The settings in effect, one block at the start; never the token."""
    sc = cfg["sentinel"]
    token = sc.get("token_file") or agent_token_file()
    for line in (
            "configuration: %s" % (path if os.path.exists(path) else "%s does not exist, defaults" % path),
            "Sentinel: %s as %s, token from %s, certificate %s" % (
                sc["url"], sc["host"], token if os.path.exists(token) else "the configuration",
                "not checked" if sc.get("verify_tls") is False else "checked"),
            "home networks: %s" % ", ".join(cfg["home_networks"]),
            "blocking: %s, never dropped besides the found ones: %s" % (
                "on" if cfg["blocking"]["enabled"] else "off", ", ".join(cfg["never_block"]) or "nothing"),
            "report every %d s, events from %s" % (max(10, int(cfg["interval"])), cfg["eve"])):
        print("[+] " + line, flush=True)


def reloaded(path, old):
    """The daemon with the configuration read again (SIGHUP); the running one when the new file cannot be used."""
    try:
        cfg = load_config(path)
        if not transport_allowed(cfg["sentinel"]):
            raise ValueError(REFUSED_URL % cfg["sentinel"]["url"])
        new = Daemon(cfg)
    except (OSError, ValueError) as e:
        print("[-] configuration not reloaded, the previous one stays: %s" % e, flush=True)
        return old
    warn_weak_settings(cfg)
    describe(cfg, path)
    return new


POLKIT_RULE = "/etc/polkit-1/rules.d/50-sentinel-aegis.rules"


def check(path):
    """--check: one line per thing the daemon needs; changes and reports nothing. -> 0 when all is well."""
    failed = []

    def line(ok, name, detail=""):
        print("%-4s %s%s" % ("OK" if ok else "FAIL", name, ": " + detail if detail else ""))
        if not ok:
            failed.append(name)

    try:
        cfg = load_config(path, remember=False)
    except (OSError, ValueError) as e:
        line(False, "configuration", str(e))
        return 1
    line(True, "configuration", path if os.path.exists(path) else "%s does not exist, defaults" % path)
    if os.geteuid() == 0:
        print("     run as root: the rights of the service user are not tested (see README)")
    try:
        with open(cfg["eve"], "rb"):
            pass
        age = system.file_age(cfg["eve"])
        line(True, "events of Suricata", "%s, written %s s ago" % (cfg["eve"], age))
    except OSError as e:
        line(False, "events of Suricata", "%s: %s" % (cfg["eve"], e.strerror))
    sc = cfg["sentinel"]
    token = read_token(sc)
    line(bool(token), "token", "read" if token else "none can be read (the agent's token or sentinel.token_file)")
    if cfg["blocking"]["enabled"]:
        rc, out = system.run(["nft", "list", "tables", "bridge"], timeout=10)
        line(rc == 0, "nftables", "" if rc == 0 else out.strip()[:200])
    rc, _ = system.run(["systemctl", "cat", RULES_UNIT], timeout=10)
    if rc == 0 and os.geteuid() != 0:           # root needs no rule, and the rules are not readable to others everywhere
        line(os.path.exists(POLKIT_RULE), "rules update", "polkit rule %s" % POLKIT_RULE)
    elif rc != 0:
        print("     %s is not installed: Sentinel cannot update the rules" % RULES_UNIT)
    if not sc["url"] or not transport_allowed(sc):
        line(False, "Sentinel", REFUSED_URL % sc["url"] if sc["url"] else "no URL (sentinel.url or the agent config)")
        return 1
    try:
        post(sc, {}, timeout=15)                # names no host: nothing is stored
        line(True, "Sentinel", sc["url"])
    except urllib.error.HTTPError as e:
        line(e.code == 400, "Sentinel", sc["url"] if e.code == 400 else explain(e, sc["url"]))
    except Exception as e:
        line(False, "Sentinel", explain(e, sc["url"]))
    return 1 if failed else 0


def main(argv=None):
    global _reload
    ap = argparse.ArgumentParser(prog="sentinel-aegis")
    ap.add_argument("-c", "--config", default=DEFAULT_CONFIG)
    ap.add_argument("--once", action="store_true", help="collect once and print, do not send")
    ap.add_argument("--check", action="store_true", help="check the configuration, the rights and the connection")
    ap.add_argument("--version", action="version", version="sentinel-aegis %s" % version())
    a = ap.parse_args(argv)
    # the default file may be absent (the agent's settings are enough then); a named one may not
    if a.config != DEFAULT_CONFIG and not os.path.exists(a.config):
        print("[-] configuration: %s does not exist" % a.config, file=sys.stderr)
        return 2
    if a.check:
        return check(a.config)
    try:
        cfg = load_config(a.config, remember=not a.once)
    except (OSError, ValueError) as e:
        print("[-] configuration: %s" % e, file=sys.stderr)
        return 2
    d = Daemon(cfg, dry=a.once)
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
    warn_weak_settings(cfg)
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGHUP, _on_reload)
    print("[+] sentinel-aegis %s -> %s as %s" % (version(), cfg["sentinel"]["url"], cfg["sentinel"]["host"]), flush=True)
    describe(cfg, a.config)
    while True:
        d.loop()
        if _stop:
            return 0
        _reload = False
        d = reloaded(a.config, d)


if __name__ == "__main__":
    sys.exit(main())
