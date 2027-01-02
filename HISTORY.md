# Change history

## v2027.01.002

### Fixes

- The alert of a DNS query carries the queried name again (Suricata 7 and 8 write it into a list, which was dropped).
- Agent settings or a remembered connection of an unexpected shape are reported and ignored instead of stopping the start.
- A full disk together with an nftables error no longer stops the reports.
- A report limit lowered by one refusal (413) is raised again step by step, once an hour.

### Security

- Of HTTP, DNS and TLS details an alert sends only named fields: request and response bodies (with
  `http-body-printable` of Suricata, form passwords among them) and certificates no longer leave the sensor.

## v2027.01.001

### New

- Home networks, `never_block` and the report interval can be changed in Sentinel (superadmin, per sensor). The sensor
  checks them itself, refuses wide public networks and unknown keys, keeps the local protection and keeps the last
  accepted values over a restart. `remote_settings: false` refuses them; ports and interfaces stay in the local file.

## 2026.12.022

### Documentation

- README and the example configuration: Python version, the remaining settings, the path of the agent token.

## 2026.12.021

### Fixes

- A state file with valid JSON of another shape (`state.json`, `blocklist.json`) no longer stops the daemon at start; it is reported and treated as damaged.

## 2026.12.020

### Fixes

- A log that is truncated and grows past the old position between two reads is read from its beginning.
- A lasting nftables error no longer rewrites `blocklist.json` every cycle.
- A configuration file named with `-c` that does not exist is an error instead of silent defaults.

### Improvements

- The settings in effect are written to the log at the start.
- `systemctl reload sentinel-aegis` reads the configuration again; a file that cannot be used leaves the previous one.

## 2026.12.019

### Fixes

- A block that ends years from now no longer makes nft refuse the whole list.

### Improvements

- `--check` checks the configuration, the rights and the connection line by line; `--version` prints the version.
- A report that was not taken is explained in words; a lasting error is said once, then hourly with a count.
- When none of the configured ports is in a bridge, the network cards of the bridges are reported too.
- The report carries device names (DHCP, mDNS), per device counts of names that do not exist and of long names, the state of
  the bridge members and of clock synchronization, what the drop rules dropped, and the version of its shape.

### Security

- The unit is restricted further (system calls, writable and executable memory, kernel log, file mode).
- Addresses of the home networks are never dropped, and a list of more than 50 000 entries is refused.
- A disabled certificate check and an empty `never_block` are said at start; the report carries `tls_verify`.
- Values of URL parameters (tokens, passwords) in alerts are masked before they are sent.

### Fixes

- `--once` changes neither the nftables rules nor any file.
- Started before the network or Suricata, the sensor asks again with the next report for its IPv6 networks and the Suricata version.
- A rules update is reported when its unit has finished, with a failure as a failure.
- Event types that are not used are no longer parsed.
- Suricata statistics are read also when their line is longer than 64 KiB.
- Alerts waiting for Sentinel are kept on disk: a restart during an outage or an unexpected answer no longer loses them.
- A sensor not yet confirmed keeps its alerts and says in the log that a superadmin has to confirm it.
- `blocking: false` turns blocking off; any other form than true or false stops the start with a message.
- Unknown keys, wrong types and addresses that do not parse in the configuration are listed at start.

## 2026.12.018

### Security

- Alerts carry the packet and byte counts of their connection, so that Sentinel can block by itself only a source
  seen in both directions; without them it blocks nothing automatically.
- A sensor started before the network is up no longer drops the router or other protected addresses: the list is applied
  once the network is known and checked again every cycle.
- A drop-in and a description to run Suricata as an unprivileged user are included (the sensor's administrator installs them).

### Fixes

- One entry of a blocklist with an end out of range no longer stops the whole list.

## 2026.12.017

### Security

- Long texts sent by a device in the network no longer stop the reports: a report is limited in size, and one refused as
  too big is sent again without its details.

### Improvements

- The sensor reports how old the last event of Suricata and its statistics are, whether the log can be read, and the free
  space where the logs are, so a sensor that sees nothing can be told from a healthy one.
- The right to read the logs and the configuration is renewed at every start: logs kept in RAM are read again after a reboot.
- A device's traffic over IPv6 is counted in the sensor's own IPv6 networks, unless the configuration names some.
- The number of flows and names left out over the limit is reported.
- DNS queries of Suricata 8 are read.

### Fixes

- With too many flows in a minute the smallest are left out, not the latest.
- Blocks removed from the bridge by a restart of nftables are put back within a minute.
- A clock set back no longer pauses the reports.
- Events written just before a log rotation are read; one odd event no longer discards the rest.
- The time of alerts is sent in UTC.

## 2026.12.016

### Security

- The sensor no longer sends its token unencrypted: a plain `http://` server other than this host is refused and the
  sensor does not start. Such a setup has to move to `https://` or set `sentinel.allow_http: true`. `https://`
  installations are not affected.

## 2026.12.015

- **Security:** over the limit of alerts (500 per interval, 2000 waiting for an unreachable server) the least serious are
  dropped first, so a flood of minor alerts no longer pushes out a serious one. Dropped ones are counted.
- **Security:** the table of hardware addresses holds at most 2000 entries.

## 2026.12.014

- **Security:** the sensor token is no longer sent on when the server answers with a redirect.
- The sensor reports the rights it measured on itself (`root`, `limited`, `none`); Sentinel 163 shows them.

## 2026.12.013

- The connection taken from the agent configuration is remembered, so rewriting that file no longer leaves the sensor without it.

## 2026.12.012

- **A backlog of Suricata events is read in batches**, so a long outage or a flood no longer exceeds the unit's
  memory limit and loops.
- A token file readable by the group only (the ACL mask of the grant to this service) is no longer reported or
  changed.

## 2026.12.011

- **The status report now includes `running_as_root`** (whether the ACL grants from 009/010 could be set up, or
  the package's postinst fell back to running the daemon as root): a plain boolean next to the rest of the
  status, no protocol change. Lets Sentinel show the same root/no-root indicator for Aegis sensors it already
  shows for agents.

## 2026.12.010

- **Packaging only: the ACL added in 009 was still missing two files the removed capability used to cover for
  free.** Found on the first real deploy (2026-12-23): without read access to its OWN config
  (`/etc/sentinel-aegis/config.yaml`, root-owned 0600) the daemon would not even start; without the agent's
  config (`/etc/sentinel/agent_config.yaml`, the fallback source of the Sentinel URL) it started but could not
  reach Sentinel. Both added to the same install/upgrade ACL step as the other two.

## 2026.12.009

- **No longer carries `CAP_DAC_READ_SEARCH`.** The capability bypassed file permission checks for ANY file on
  the host, not just the two it actually needed (Suricata's logs, the agent's token); replaced with POSIX ACLs
  granting read access to exactly those two, set by the package on install and upgrade (a default ACL on the
  log directory too, so log rotation stays covered).
  **Package revision (found on first real deploy, 2026-12-23):** the ACL list was still missing two more files
  the capability used to cover for free — its OWN config (`/etc/sentinel-aegis/config.yaml`, root-owned 0600;
  without it the daemon would not even start) and the agent's config (`/etc/sentinel/agent_config.yaml`, the
  fallback source of the Sentinel URL when its own config has none). Both added to the same install/upgrade
  ACL step.

## 2026.12.008

- **The agent's token file path is no longer cached for the whole process lifetime** when not explicitly
  configured. Found live: the agent moving its token (once, to its own directory) while a long-running sensor
  kept the old, now-gone path in memory sent an empty token and was refused by the server until its own restart.

## 2026.12.007

- **Fixed:** the same installation-abort and LDAP/SSSD UID/GID safety issue as sentinel-agent 2026.12.076 (shared
  packaging code); the fixed account number moved into the system range and is now checked by number, not by name.

## 2026.12.006

- **The sensor daemon no longer runs as root.** It runs as its own user `sentinel-aegis` with exactly the two
  capabilities it needs: `CAP_NET_ADMIN` (nftables blocking rules) and `CAP_DAC_READ_SEARCH` (the agent's token,
  Suricata's log). If polkit 0.106 or newer is present, a rule lets it start the rules-update unit on its own;
  otherwise, or if the user cannot be created, the package falls back to running as root, as before.

## 2026.12.005

- **Token file:** at start a token file that others can read is tightened to `0600` and the old mode is logged (never the token). Tests also pin the alert queue: oldest first, no resend after delivery, bounded to 2000 with the newest kept.

## 2026.12.004

- A scoped IPv6 address (`fe80::1%eth0`) in the block list is skipped; before, it went into the nft set, nft refused the transaction and none of the addresses on the list was applied.
- An IPv4-mapped address (`::ffff:203.0.113.9`) is blocked as IPv4; before, it landed in the IPv6 set where the IPv4 rules never match it.

## 2026.12.003

- The unit is `Type=notify` with a watchdog (a hung daemon is restarted), limited to two capabilities and a stricter sandbox.
- The daemon never drops the default gateways, the name servers, its own addresses, the Sentinel server and addresses named in `never_block`, whatever the list from Sentinel says; the entries it left out are reported with the reason (`skipped`).
- More tests (protection, notifications, the agreement of the unit and the daemon).

## 2026.12.002

- Blocking on the bridge: Sentinel sends the list of blocked addresses in the reply to a report (only when it changed); the daemon replaces one nftables table in the `bridge` family that drops traffic from and to those addresses. Entries expire on their own, the last list is restored at start, the applied revision is reported back. `blocking.enabled: false` turns it off.
- Packages `.deb` / `.rpm` (code in `/opt/sentinel-aegis`, unit `sentinel-aegis.service`, config from the example when missing).
- README; the design documents moved into the Sentinel documentation.

## 2026.12.001

- Sensor daemon: reads Suricata EVE and stats, aggregates traffic per device, DNS/TLS/HTTP names and IDS alerts, reports sensor health and everything to Sentinel.
