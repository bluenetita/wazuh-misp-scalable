# Configuration

Settings are in `/etc/wazuh-misp/wazuh-misp.env`. Only `MISP_URL` is required. Restart after a change:
`sudo systemctl restart wazuh-misp`. For `MODE` run `sudo ./install.sh --apply-mode` instead.

Secrets are files in `/etc/wazuh-misp/credentials/`: `misp_api_key`, `indexer_password` (made by the
installer) and `state_password` (only for Redis).

## Which ones to change first

| You want | Change |
|---|---|
| Findings from MISP only | `MODE=replace` |
| No lookups for your own domains | `IGNORE_DOMAINS=example.com,example.org` |
| Fewer repeated findings | raise `SUPPRESS_SECONDS`, for example `86400` |
| New IoCs noticed sooner | lower `CACHE_TTL_SECONDS`, at the cost of more requests |
| Levels that tell a scan from a break-in | nothing: [install the rules](../INSTALL.md#levels-by-context) |
| To leave some IoCs out | `EXCLUDE_TAGS=tlp:red,my-tag` |
| MISP to know which IoCs you saw | `SIGHTINGS=1`, after [these steps](../INSTALL.md#sightings) |
| A standby instance | `STATE=rediss://…` |

## Connections

| Setting | Default | |
|---|---|---|
| `MISP_URL` | | address of MISP, `https://` only |
| `MISP_CA` | public CAs | CA file for MISP |
| `MISP_TLS_VERIFY` | `1` | `0` ignores certificate errors of MISP, **for testing purposes only**: anyone on the network path can then read the MISP key and forge its answers. The indexer is always verified |
| `MISP_TIMEOUT` | `60` | seconds to wait for an answer |
| `INDEXER_URL` | `https://127.0.0.1:9200` | address of the indexer |
| `INDEXER_USER` | `wazuh-misp` | its account |
| `INDEXER_CA` | public CAs | CA file for the indexer; the installer sets it |
| `EVENTS_INDEX` | `wazuh-events-v5-*` | where events are read |
| `OUTPUT_INDEX` | `wazuh-events-v5-security` | where matches are written. The `wazuh-ioc` detector must read it |

## What counts as a match

| Setting | Default | |
|---|---|---|
| `MODE` | `enrich` | `enrich`: beside Wazuh's own IoC lookups. `replace`: instead of them |
| `PUBLISHED_ONLY` | `1` | only published MISP events |
| `WARNINGLISTS` | `1` | drop values on the warninglists enabled in MISP |
| `DECAY` | `exclude` | `exclude`: drop expired IoCs and report the score. `score`: only report it. `off`: ignore it |
| `EXCLUDE_TAGS` | | MISP tags to leave out, comma separated |
| `IGNORE_DOMAINS` | | domains never looked up, with their subdomains, in URLs too |
| `PARENT_DOMAINS` | `1` | `a.b.evil.com` also matches the MISP domain `evil.com` |
| `MIN_CIDR_V4`, `MIN_CIDR_V6` | `8`, `19` | ignore IoC networks wider than this prefix |
| `MAX_ENRICHMENTS` | `10` | MISP attributes reported for one value, newest first |

`to_ids` is always required.

## Timing

| Setting | Default | |
|---|---|---|
| `POLL_SECONDS` | `10` | pause between polls |
| `OVERLAP_SECONDS` | `120` | how far back each poll reads again, for events indexed late |
| `CACHE_TTL_SECONDS` | `3600` | how long an answer from MISP holds, match or not |
| `SUPPRESS_SECONDS` | `3600` | the same value on the same agent, in the same [context](../INSTALL.md#levels-by-context), is reported again after this long |
| `RETRO_DAYS` | `30` | days checked again for late IoCs; `0` turns it off. More than the events' retention is useless |
| `RETRO_INTERVAL_HOURS` | `24` | how often |
| `MAX_CATCHUP_HOURS` | `168` | after an outage, how far back to go |
| `MAX_WINDOW_SECONDS` | `3600` | size of each step when catching up or checking past events |
| `HEALTH_MINUTES` | `30` | [tell Wazuh](../INSTALL.md#alert-when-it-stops) when nothing has been checked for this long; `0` never does |

## Sightings

| Setting | Default | |
|---|---|---|
| `SIGHTINGS` | `0` | `1` adds a sighting a day in MISP for each IoC seen. The key needs [a permission](../INSTALL.md#sightings) |
| `SIGHTINGS_SOURCE` | `wazuh` | name written in them. Use a different one for each Wazuh that shares a MISP |

## Load

| Setting | Default | |
|---|---|---|
| `MISP_BATCH` | `500` | values per request |
| `MISP_RESULT_LIMIT` | `5000` | attributes per answer; a fuller answer is asked again in halves |

## State

| Setting | Default | |
|---|---|---|
| `STATE` | `/var/lib/wazuh-misp/state.db` | a file for one instance, `redis://` or `rediss://` for more |
| `STATE_CA` | public CAs | CA file for `rediss://` |
| `STATE_PREFIX` | `wazuh-misp` | start of the Redis keys; change it if two Wazuh share a Redis |
| `LEASE_SECONDS` | `90` | a crashed instance is replaced after this long; must exceed `MISP_TIMEOUT` |

`LOG_LEVEL` is `INFO`; `DEBUG` also logs the polls that had nothing to do.
