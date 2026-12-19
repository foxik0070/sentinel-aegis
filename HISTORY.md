# Change history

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
