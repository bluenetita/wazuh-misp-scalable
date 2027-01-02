# Wazuh → MISP

[![Tests](https://github.com/bluenetita/wazuh-misp-scalable/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/bluenetita/wazuh-misp-scalable/actions/workflows/test.yml)

Tells you when something Wazuh 5 has seen is known to your MISP, **without exporting MISP's IoCs**.

An SSH login fails on a server. Seconds later the same address, known to MISP only as part of a /24,
is a finding in Wazuh, with the campaign, the group and the ATT&CK technique:

```
Malicious connection detected - 45.83.64.9        level: medium
  matched     source.ip = 45.83.64.9
  indicator   45.83.64.0/24      confidence 80      TLP:GREEN
  context     APT28 (G0007) · Emotet · T1566.001 Spearphishing Attachment
  reference   https://misp.example.local/events/view/1
```

> **Which version?** Version 2 (`main`) needs **Wazuh 5** and **MISP 3**. It does not support MISP 2.x, and
> refuses to start with it, nor Wazuh 4: for that use the
> [`1.x` branch](https://github.com/bluenetita/wazuh-misp-scalable/tree/1.x).
>
> **Release candidate.** So far it has been tested in a lab only. Try it beside production before relying on it.

## Quick start

On the host of the Wazuh indexer, with a [read-only MISP key](INSTALL.md#1-prepare-misp) at hand:

```bash
git clone https://github.com/bluenetita/wazuh-misp-scalable && cd wazuh-misp-scalable
sudo ./install.sh                                 # creates the accounts and the configuration
sudoedit /etc/wazuh-misp/wazuh-misp.env           # MISP_URL
sudoedit /etc/wazuh-misp/credentials/misp_api_key # the key
sudo ./install.sh                                 # tests the connections and starts
```

The [installation guide](INSTALL.md) covers certificates, a first test, updates and removal.

## How it works

```
Wazuh 5 indexer (wazuh-events-v5-*)
   │  every 10 s: the DISTINCT public IPs, domains, URLs and hashes of the new events
   ▼
wazuh-misp ── drops what MISP answered in the last hour
   │  one request for up to 500 values
   ▼
MISP 3
   │  matches only
   ▼
wazuh-events-v5-security ── Wazuh's own "wazuh-ioc" detector ──► finding
```

- **The cost follows the distinct values, not the events.** A million events from the same hundred
  addresses are a hundred values, asked once an hour.
- **Nothing is lost in an outage.** The events are already stored in the indexer. If MISP is down the
  service waits, then catches up from where it was.
- **Little to run.** One Python file and one systemd unit, with no packages to install.
- **Least privilege.** A read-only MISP key, and an indexer account that reads events and three inventories,
  and adds events.

## Options

All off at first. Add them when you need them.

| | |
|---|---|
| [Levels by context](INSTALL.md#levels-by-context) | a login from a malicious address, or a connection to one, is high; a refused attempt is low |
| [Alert when it stops](INSTALL.md#alert-when-it-stops) | a finding in Wazuh if events are not being checked |
| [Sightings](INSTALL.md#sightings) | MISP shows when its IoCs were last seen on your network |
| [Standby instance](INSTALL.md#standby-instance) | with the state on Redis, a second instance takes over by itself |

## What it matches

| Seen in Wazuh | MISP attributes |
|---|---|
| Public IP, with or without a port | `ip-src`, `ip-dst`, their `\|port` forms, `domain\|ip`, CIDR blocks holding it |
| Domain | `domain`, `hostname`, `domain\|ip`, `hostname\|port`; its parent domains against `domain` |
| URL (`http`, `https`, `ftp`) | `url`, with or without the scheme and the last slash; case and `#fragment` ignored |
| MD5, SHA-1, SHA-256 | the hash, `filename\|hash`, `malware-sample` |
| Sender of an email * | `email-src`, `email-reply-to` |
| TLS certificate * | `x509-fingerprint-sha256`, `-sha1`, `-md5` |
| JA3, JA3S * | `ja3-fingerprint-md5` |

\* Only with [our rules](INSTALL.md#rules) in place, as Wazuh has none for them.

Only published attributes with `to_ids` count, unless they are on a warninglist or expired for a
decaying model enabled in MISP.

Once a day the last 30 days are checked again, so an IoC published today still finds last week's
connection. To do it now: `sudo wazuh-misp --retro 7`.

Files are also looked up **where they are**: once a day the hashes in Wazuh's file inventory are checked too, so
malware that was on a disk long before its IoC was published is found as well.

## What a finding tells you

- **What MISP knows**: event, organisation, TLP, score, ATT&CK techniques, groups and software.
- **Since when, and who else**: first and last time the value was seen in the last 30 days, how often, and on
  which hosts.
- **If [the host is exposed](INSTALL.md#is-this-host-exposed)**: whether it has a vulnerability that the campaign
  exploits, and which failed SCA checks are about its techniques.
- **If it is part of something bigger.** Different IoCs of the same MISP event in one day raise one more
  finding, [critical](INSTALL.md#several-iocs-of-one-campaign).

To see [which feeds are worth it](INSTALL.md#which-feeds-are-worth-it): `sudo wazuh-misp --report 30`.

## Beside Wazuh's CTI, or instead of it

Wazuh 5 has its own IoC feed. It covers domains, URLs and hashes, but addresses only as `ip:port`.

| `MODE` | Wazuh's own IoC lookups | Findings from |
|---|---|---|
| `enrich` (default) | on | Wazuh's CTI **and** MISP |
| `replace` | off | MISP only |

After changing it run `sudo ./install.sh --apply-mode`. The engine follows within two minutes, and
GeoIP is never touched.

## Documentation

| | |
|---|---|
| [Installation](INSTALL.md) | MISP key, installation, first test, options, update, removal |
| [Configuration](docs/CONFIGURATION.md) | every setting, and which ones to change first |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | reading the log, missing findings, too many findings |
| [Architecture](docs/ARCHITECTURE.md) | design, fields written, guarantees and limits |
| [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) | |

## License

AGPLv3, see [LICENSE](LICENSE).
