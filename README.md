# Sentinel Aegis

![Sentinel Aegis](assets/banner.gif)

Network sensor for [Sentinel](https://github.com/foxik0070/Sentinel-Commander). A small
computer sits **inline as a transparent L2 bridge** between the router and the
LAN switch. Suricata inspects a copy of every packet, and the `sentinel-aegis`
daemon reports what it saw to Sentinel. It covers devices that cannot run an
agent: cameras, smart plugs, phones, TVs.

```
 Internet ── router ──[ aeg-mt  ⟷ br0 ⟷  aeg-sw ]── switch ── LAN devices
                              Aegis sensor
                     (Suricata + sentinel-aegis)
                              │  HTTPS, outbound only
                              ▼
                           Sentinel
```

The bridge has no IP address, so it cannot be reached from the inspected
network. A separate management interface carries the outbound connection to
Sentinel. The sensor never accepts incoming connections.

## What it catches and what happens then

| What Suricata sees | What happens |
|---|---|
| an alert of severity 1 | a finding in Sentinel; the outside address can be blocked by itself, with exceptions (private addresses, name servers, forged senders), or it is only offered to a person |
| traffic from an address on a public list of attackers | the address is blocked, once blocking is set up in Sentinel |
| other alerts | shown in the Aegis window of Sentinel, no finding |
| the sensor is silent, Suricata stopped or no events come | a finding in Sentinel, so a dead sensor does not look like a quiet network |

Sentinel decides; the block happens on the router (through [Sentinel Alert](https://github.com/foxik0070/sentinel-alert)) or on this
bridge.

## What the daemon does

Every `interval` seconds (default 60) the daemon:

1. reads new events from Suricata's `eve.json`, starting where it left off
   (the position survives restarts; old history is not replayed);
2. aggregates them:
   - traffic per inside device (bytes, flows, MAC addresses);
   - DNS queries, TLS SNI and HTTP hosts;
   - IDS alerts: at most 500 per interval, and at most 2000 waiting while Sentinel is unreachable, so a burst cannot exhaust memory;
   - names of devices, from DHCP and from mDNS answers;
   - per device, how many DNS answers said the name does not exist and how many long names were asked for;
3. adds sensor health:
   - Suricata state, version, loaded/failed rules, kernel drops and memory;
   - port counters and whether the members of the bridge are up;
   - whether the clock is synchronized;
   - temperatures, CPU, load, memory and disk;
4. POSTs everything to Sentinel at `/api/aegis/ingest`, authenticated with the
   agent token of the host.

If Sentinel is unreachable, or the sensor is not yet confirmed by a superadmin,
the alerts are kept (also over a restart, in `/var/lib/sentinel-aegis/queue.json`)
and sent with a later report. Values of URL parameters in alerts are replaced by
`***` before they leave the sensor.

Sentinel can ask the sensor for two things in its reply:

| Request | What the sensor does |
|---|---|
| `rules_update` | starts the local `suricata-rules.service`, which stops Suricata, updates the rules and starts it again (a full ET Open ruleset does not fit into memory twice on a 4 GB board, so there is no live reload) |
| `blocklist` | drops traffic from and to the listed addresses on the bridge (see below) |

Nothing else can be run: unknown requests are refused.

## Blocking on the bridge

When no router can block, or the Sentinel operator chooses the sensor as the
blocking backend, Sentinel sends the complete list of blocked addresses
whenever it changes. The daemon replaces one nftables table in the `bridge`
family in a single transaction:

```
table bridge sentinel_aegis {
  set blocked4 { type ipv4_addr; flags timeout; }
  set blocked6 { type ipv6_addr; flags timeout; }
  chain drop_blocked {
    type filter hook forward priority -10; policy accept;
    ip saddr @blocked4 counter drop
    ip daddr @blocked4 counter drop
    ...
  }
}
```

How the list is handled:

- **Expiry.** Entries expire on their own (nftables timeouts).
- **Persistence.** The last list is stored in `/var/lib/sentinel-aegis/blocklist.json` and applied again at start, before Sentinel is reachable, as soon as the sensor has a default route (or Sentinel has answered); until then nothing is dropped.
- **Empty list.** The table is removed, so an unused sensor has no rules at all.
- **Reporting.** The daemon reports the applied revision, the number of entries, any nft error and how many packets and bytes the rules dropped since the list was put in place, so Sentinel can show whether the block is really in place.
- **A second line of protection.** The sensor sits between the router and the LAN, so a rule that drops the router, the name server, the machine that manages the sensor or Sentinel
  would cut the network off, and the sensor could not even be reached to take the rule back. Whatever the list says, the daemon never drops: the default gateways, the name servers, the
  addresses of the sensor itself, the address(es) of the Sentinel server, addresses and networks named in `never_block`, devices of the home networks, and loopback, link-local, multicast and unspecified addresses. The list is checked against this every cycle, not only when it changes; an address that becomes protected leaves the rules, and if that fails the whole table is removed.
  A list of more than 50 000 entries is refused and the one in place stays. Entries left out are reported (`skipped`, with the reason) next to the revision and the count, so Sentinel can show what was not applied and why.
- **Disabling.** Set `blocking.enabled: false` (or `blocking: false`) to turn the feature off on the sensor; the table of an earlier run is removed at start.

Changes reach the sensor with its next report, so within `interval` seconds.

## Settings from Sentinel

A superadmin can change three settings of a confirmed sensor in the Aegis window (tab *Sensor settings*). They arrive
in the reply to a report, so there is no extra connection and no incoming one.

| Setting | Effect on the sensor |
|---|---|
| `home_networks` | replaces the local list for counting devices; the local networks stay protected from blocking |
| `never_block` | added to the local list, never replaces it |
| `interval` | replaces the local value, 10 to 150 seconds |

Ports, interfaces, paths, the connection and the on/off switch of blocking can only be set in the local file.

The sensor checks everything itself, whatever the server says:

- one wrong entry refuses the whole change, and the reason is shown in Sentinel;
- nothing but these three keys is accepted;
- a private network may be as wide as its range, a public one at most /16 (IPv4) or /32 (IPv6); at most 32 home
  networks and 100 exceptions;
- nothing is taken over a connection that does not check the certificate (`verify_tls: false`, or plain http to
  another host);
- `remote_settings: false` in the local file refuses all of it.

The last accepted values are kept in `/var/lib/sentinel-aegis/remote_settings.json` and used after a restart, also
while Sentinel is unreachable. Delete the file (and set `remote_settings: false`) to go back to the local file without
Sentinel. Every change and refusal is written to the journal.

## Installation

The daemon is pure Python (3.9 or newer) with distribution dependencies only
(`python3-yaml`, `nftables`, `acl`).

Signed packages (the last three versions) are in the package repository <https://repo.foxik-iot.cz/sentinel>.
Add it once; updates then come with the usual system upgrade.

```bash
# RHEL and derivatives
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -m 644 sentinel-release.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-sentinel-release
sudo curl -fsSo /etc/yum.repos.d/sentinel.repo https://repo.foxik-iot.cz/sentinel.repo
sudo dnf install sentinel-aegis

# Debian and Ubuntu
curl -fsSLO https://repo.foxik-iot.cz/sentinel-release.asc
gpg --show-keys --fingerprint sentinel-release.asc       # must match the fingerprint below
sudo install -D -m 644 sentinel-release.asc /etc/apt/keyrings/sentinel-release.asc
echo "deb [signed-by=/etc/apt/keyrings/sentinel-release.asc] https://repo.foxik-iot.cz/sentinel/deb stable main" \
  | sudo tee /etc/apt/sources.list.d/sentinel.list
sudo apt update && sudo apt install sentinel-aegis
```

Fingerprint of the release key:

```
A221 EB81 4566 FCCE 99B1  9EBF 240E E2E1 1D07 03AC
```

The package installs:

- the code to `/opt/sentinel-aegis`;
- the unit `sentinel-aegis.service`;
- `/etc/sentinel-aegis/config.yaml` from the example, only if it is missing.

The Sentinel connection (URL, TLS, token) defaults to the
[sentinel-agent](https://github.com/foxik0070/sentinel-agent) configuration on
the same host, so a sensor that already runs the agent needs no extra
settings.

Suricata, the bridge and the network setup are not part of this package.
The [Sentinel documentation](https://github.com/foxik0070/sentinel-docs)
(component *Aegis*) describes the hardware, the bridge, Suricata tuning and
virtualised deployments.

## Configuration

`/etc/sentinel-aegis/config.yaml`. Every key is optional. Unknown keys and values
of a wrong type are listed in the log at start and ignored; a wrong `blocking`
value stops the start. `systemctl reload sentinel-aegis` reads the file again
(a file that cannot be used leaves the previous settings in place). A file named
with `-c` must exist.

| Key | Default | Meaning |
|---|---|---|
| `interval` | `60` | seconds between reports |
| `home_networks` | RFC 1918 ranges | networks treated as inside; devices are counted per address from these |
| `ports` | `[aeg-mt, aeg-sw, br0, eth0]` | interfaces reported in traffic statistics; when none of them is in a bridge, the network cards of the bridges are reported too |
| `uplink_port` | `aeg-mt` | port facing the router: its rx is shown as download, tx as upload |
| `eve`, `stats` | `/var/log/suricata/eve.json`, `stats.json` | Suricata output |
| `suricata_pidfile`, `rules_file` | `/run/suricata.pid`, `/var/lib/suricata/rules/suricata.rules` | where the sensor reads Suricata's memory and the age of its rules |
| `state_dir`, `agent_config` | `/var/lib/sentinel-aegis`, `/etc/sentinel/agent_config.yaml` | the sensor's own files; the agent configuration the connection is taken from |
| `blocking.enabled` | `true` | apply blocklists from Sentinel on the bridge |
| `never_block` | `[]` | addresses and networks the sensor never drops, besides the ones it finds itself (see above) |
| `sentinel.url`, `host`, `ca_bundle`, `verify_tls`, `token_file` | from the agent config | Sentinel connection |
| `sentinel.allow_http` | `false` | send to a plain `http://` server that is not this host (the token travels unencrypted); without it the sensor does not start |

Suricata must write `alert`, `flow`, `dns`, `tls`, `http` and `stats` events
to EVE. Other event types are skipped without being parsed; leaving them out of
the EVE output saves writes too. The daemon needs `ethernet: yes` on alerts to report MAC addresses.

Device names need `dhcp: {extended: yes}` in the EVE output (the basic record
has no host name); mDNS names need `mdns` events, which Suricata writes from
version 8.

Sentinel blocks by itself only an outside address whose connection the alert
shows in both directions. Keep `stream.midstream` and `stream.async-oneside`
off (the default): with them Suricata follows connections whose handshake it
never saw.

## Suricata without root

Suricata parses whatever crosses the bridge, so it should not keep root. Its
own `run-as` does that: it starts as root and switches to an unprivileged user,
keeping only `CAP_NET_RAW`, `CAP_NET_ADMIN` and `CAP_SYS_NICE`. The package
does not change Suricata by itself; on the sensor:

1. Create the user: `useradd --system --no-create-home --shell /usr/sbin/nologin suricata`.
2. Add to the Suricata configuration:

   ```yaml
   run-as:
     user: suricata
     group: suricata
   ```

3. Put the command socket where that user may create it:
   `unix-command: {enabled: yes, filename: /run/suricata/command.socket}` (and the
   same path wherever `suricatasc` is called, e.g. in `ExecStop=`).
4. Install the drop-in and restart:

   ```bash
   install -D -m 644 /opt/sentinel-aegis/service/suricata/aegis-unprivileged.conf \
       /etc/systemd/system/suricata.service.d/aegis-unprivileged.conf
   systemctl daemon-reload && systemctl restart suricata
   ```

The drop-in expects the pid file in `/run/suricata.pid` and the logs in
`/var/log/suricata`. Log rotation with `kill -HUP` keeps working. Check with
`ps -o user= -C Suricata-Main` (or `grep ^Uid /proc/$(cat /run/suricata.pid)/status`)
and that `eve.json` grows. The rules and the configuration have to be readable
by the user. The bridge does not depend on any of this: it forwards in the
kernel, a Suricata that fails to start only stops the inspection.

`run-as` also applies to test runs. `suricata-update` checks new rules with
`suricata -T` and a temporary log directory of root, which the unprivileged
user cannot write to: the update fails with `Permission denied` on `eve.json`
and keeps the old rules. In `/etc/suricata/update.yaml` let the test stay root:

```yaml
test-command: >-
  d=$(mktemp -d) && "$SURICATA_PATH" -T -c /etc/suricata/suricata.yaml -S "$OUTPUT_FILENAME" -l "$d"
  --user root --group root; r=$?; rm -rf "$d"; exit $r
```

Then run `suricata-update` once and check that it ends without an error.

## The unit

`sentinel-aegis.service` is `Type=notify` with a watchdog: the daemon reports READY after its first cycle and keeps the watchdog alive while its loop runs, so a hung daemon is restarted
(the blocking rules stay in nftables meanwhile, they do not depend on the process). It runs with these restrictions:

- one capability, `CAP_NET_ADMIN` (nft); the Suricata logs and the agent's token are read through ACL entries; `NoNewPrivileges`, address families limited to unix, inet, inet6 and netlink, no namespaces,
  no realtime, no setuid files, kernel, kernel log and clock protected, system calls limited to `@system-service`, no memory that is both writable and executable, files private (`UMask=0077`);
- `ProtectSystem=strict`, private `/tmp`, only its state directory is writable;
- read-only access to `/var/log/suricata`;
- a 300 MB memory cap and at most 64 tasks;
- pinned to CPU 0, so it keeps off the cores Suricata workers use.

Check what it would send without sending anything:

```bash
cd /opt/sentinel-aegis && python3 -m sentinel_aegis --once
```

`--once` changes nothing: no nftables rules, no files.

Check the configuration, the rights and the connection, with the rights of the service:

```bash
cd /opt/sentinel-aegis && sudo setpriv --reuid=sentinel-aegis --regid=sentinel-aegis --init-groups \
    --inh-caps=+net_admin --ambient-caps=+net_admin python3 -m sentinel_aegis --check
```

It prints `OK` or `FAIL` line by line and stores nothing in Sentinel. `--version` prints the version.

## Limits

- It sees only traffic that passes the bridge. Devices talking to each other behind the switch, or connected at the router, are not covered.
- It does not decrypt. From encrypted traffic it knows the addresses, the amounts and the server name.
- The reports hold who asked for which name and which servers a device contacted, and for alerts the details of the request (host name, address with masked
  parameter values, method, status, user agent; DNS name; TLS server name and certificate names; never bodies or other content).
  Treat them as personal data.
- When the computer is off, the traffic does not pass unless the network card has a hardware bypass.
- Detection is only as good as the rules of Suricata; it needs 2.5 GB of memory or more with the full ET Open ruleset.

## Tests

```bash
python3 -m pytest tests
```

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Copyright © 2026 foxik0070.
