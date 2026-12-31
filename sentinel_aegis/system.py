"""Sensor host metrics read from /proc and /sys (no extra dependencies)."""
import ipaddress
import os
import re
import subprocess
import time

_SYS_NET = "/sys/class/net"


def _read(path, default=None):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return default


def _int(path, default=None):
    v = _read(path)
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def port(name):
    base = os.path.join(_SYS_NET, name)
    if not os.path.isdir(base):
        return None
    st = os.path.join(base, "statistics")
    speed = _int(os.path.join(base, "speed"))
    return {
        "up": _read(os.path.join(base, "operstate")) == "up",
        "speed": speed if speed and speed > 0 else None,
        "rx_bytes": _int(os.path.join(st, "rx_bytes"), 0),
        "tx_bytes": _int(os.path.join(st, "tx_bytes"), 0),
        "rx_packets": _int(os.path.join(st, "rx_packets"), 0),
        "tx_packets": _int(os.path.join(st, "tx_packets"), 0),
        "rx_dropped": _int(os.path.join(st, "rx_dropped"), 0),
        "rx_errors": _int(os.path.join(st, "rx_errors"), 0),
        "mac": _read(os.path.join(base, "address")),
    }


def bridges():
    """{bridge: {member: up}} of the bridges of this machine."""
    out = {}
    try:
        names = os.listdir(_SYS_NET)
    except OSError:
        return out
    for name in names:
        try:
            members = os.listdir(os.path.join(_SYS_NET, name, "brif"))
        except OSError:
            continue
        out[name] = {m: _read(os.path.join(_SYS_NET, m, "operstate")) == "up" for m in members}
    return out


def physical(name):
    """A network card, not a virtual interface (veth of a container, tap of a virtual machine)."""
    return os.path.exists(os.path.join(_SYS_NET, name, "device"))


def ntp_synced():
    """True/False as systemd says the clock is synchronized, None when it does not say."""
    if os.path.exists("/run/systemd/timesync/synchronized"):
        return True
    rc, out = run(["timedatectl", "show", "-p", "NTPSynchronized"], timeout=5)
    return {"NTPSynchronized=yes": True, "NTPSynchronized=no": False}.get(out.strip()) if rc == 0 else None


def temperatures():
    out = {}
    base = "/sys/class/thermal"
    try:
        zones = sorted(z for z in os.listdir(base) if z.startswith("thermal_zone"))
    except OSError:
        return out
    for z in zones:
        t = _int(os.path.join(base, z, "temp"))
        kind = _read(os.path.join(base, z, "type"), z)
        if t is not None:
            out[kind] = round(t / 1000.0, 1)
    return out


class CpuUsage:
    """Per-core busy percentage between two calls."""

    def __init__(self):
        self.prev = self._sample()

    @staticmethod
    def _sample():
        cores = {}
        try:
            with open("/proc/stat") as f:
                for line in f:
                    if line.startswith("cpu") and line[3:4].isdigit():
                        parts = line.split()
                        vals = list(map(int, parts[1:]))
                        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                        cores[parts[0]] = (sum(vals), idle)
        except OSError:
            pass
        return cores

    def usage(self):
        cur = self._sample()
        out = []
        for name in sorted(cur, key=lambda n: int(n[3:])):
            total, idle = cur[name]
            ptotal, pidle = self.prev.get(name, (total, idle))
            dt = total - ptotal
            out.append(round(100.0 * (dt - (idle - pidle)) / dt, 1) if dt > 0 else 0.0)
        self.prev = cur
        return out


def memory():
    info = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                info[k] = int(v.split()[0]) * 1024
    except (OSError, ValueError):
        return {}
    return {
        "total": info.get("MemTotal"),
        "available": info.get("MemAvailable"),
        "swap_total": info.get("SwapTotal"),
        "swap_free": info.get("SwapFree"),
    }


def process_rss(pidfile):
    pid = _read(pidfile)
    if not pid or not pid.isdigit():
        return None
    st = _read("/proc/%s/status" % pid, "")
    m = re.search(r"^VmRSS:\s+(\d+) kB", st or "", re.M)
    return int(m.group(1)) * 1024 if m else None


def npu():
    """RKNPU load (debugfs, root only) and current frequency."""
    out = {}
    load = _read("/sys/kernel/debug/rknpu/load")
    if load:
        nums = [int(x) for x in re.findall(r"(\d+)%", load)]
        if nums:
            out["load"] = max(nums)
    for dev in ("/sys/class/devfreq/fde40000.npu",):
        f = _int(os.path.join(dev, "cur_freq"))
        if f:
            out["freq_mhz"] = f // 1000000
    return out


def disk(path="/"):
    try:
        s = os.statvfs(path)
    except OSError:
        return {}
    total = s.f_blocks * s.f_frsize
    free = s.f_bavail * s.f_frsize
    return {"total": total, "free": free}


def file_age(path):
    """Seconds since the file changed, None when it cannot be seen."""
    try:
        return max(0, int(time.time() - os.path.getmtime(path)))
    except OSError:
        return None


def ipv6_networks():
    """The IPv6 networks this machine has an address in, without link-local ones and single addresses."""
    rc, out = run(["ip", "-o", "-6", "addr", "show"], timeout=5)
    found = set()
    for line in out.splitlines() if rc == 0 else []:
        p = line.split()
        if len(p) > 3 and p[2] == "inet6" and not p[3].endswith("/128"):
            try:
                net = ipaddress.ip_network(p[3], strict=False)
            except ValueError:
                continue
            if not net.is_link_local:
                found.add(str(net))
    return sorted(found)


def uptime():
    v = _read("/proc/uptime")
    try:
        return int(float(v.split()[0]))
    except (AttributeError, ValueError, IndexError):
        return None


def load1():
    try:
        return os.getloadavg()[0]
    except OSError:
        return None


def run(cmd, timeout=20):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)


def suricata_version():
    rc, out = run(["suricata", "-V"])
    m = re.search(r"version\s+([\w.\-]+)", out)
    return m.group(1) if m else None


def rule_sources():
    rc, out = run(["suricata-update", "list-enabled-sources"])
    if rc != 0:
        return []
    return [l.strip()[2:] for l in out.splitlines() if l.strip().startswith("- ")]


def file_mtime(path):
    try:
        return int(os.path.getmtime(path))
    except OSError:
        return None


def unit_active(name):
    rc, out = run(["systemctl", "is-active", name], timeout=5)
    return out.strip()


def unit_state(name):
    """State, result and start stamp of a unit; {} when systemd does not say."""
    rc, out = run(["systemctl", "show", name, "-p", "ActiveState", "-p", "SubState", "-p", "Result",
                   "-p", "InactiveExitTimestampMonotonic"], timeout=5)
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line) if rc == 0 else {}


def now():
    return time.time()
