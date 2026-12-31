"""The drop-in that takes root away from Suricata: what a real Suricata needs to start, and to start again."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _dropin():
    with open(os.path.join(ROOT, "service", "suricata", "aegis-unprivileged.conf")) as f:
        return f.read()


def test_capabilities_are_limited_to_what_the_start_needs():
    caps = re.search(r"^CapabilityBoundingSet=(.*)$", _dropin(), re.M).group(1).split()
    assert set(caps) == {"CAP_NET_RAW", "CAP_NET_ADMIN", "CAP_SYS_NICE", "CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP",
                         "CAP_DAC_OVERRIDE"}


def test_a_restart_is_possible_and_the_user_can_write():
    d = _dropin()
    assert "ExecStartPre=+/bin/rm -f /run/suricata.pid" in d
    assert "-o suricata -g suricata -m 750 /run/suricata" in d and "chown -R -h suricata:suricata /var/log/suricata" in d
    assert "ExecStart=" not in d.replace("ExecStartPre=", "")      # the sensor's own command line stays


def test_the_readme_says_how():
    with open(os.path.join(ROOT, "README.md")) as f:
        readme = f.read()
    assert "run-as:" in readme and "aegis-unprivileged.conf" in readme
