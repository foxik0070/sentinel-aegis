"""Sentinel Aegis sensor daemon: reads Suricata output on the sensor and
reports status, traffic and IDS alerts to Sentinel."""
import os

_VERSION_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "VERSION")


def version():
    try:
        with open(_VERSION_FILE) as f:
            return f.read().strip()
    except OSError:
        return "unknown"
