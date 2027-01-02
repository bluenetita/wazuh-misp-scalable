# Troubleshooting

Start here:

```bash
sudo wazuh-misp --check
journalctl -u wazuh-misp -n 50
```

## Reading the log

```
INFO poll {"values": 812, "asked": 37, "matched": 1, "events": 1, "misp_requests": 3, "ms": 190}
```

| | |
|---|---|
| `values` | distinct values in the window |
| `asked` | those not answered recently, sent to MISP |
| `matched` | those MISP knows, answers from the cache included |
| `events` | matches written; `0` with a match means it was already reported |
| `misp_requests`, `ms` | requests made and total time |

Polls with nothing to ask or write are not logged at `INFO`. `retro` lines are the daily check.

## It does not start or connect

| Message | Cause |
|---|---|
| `MISP_URL is not set`, `MISP_API_KEY is not set` | the setting or the credential file is missing or empty |
| `events refused, written without their details` | the indexer does not take a field of the original event: the finding is there, and `matched.id` and `matched.index` lead to the original |
| `too many values in the second from …` | a flood of made-up values: look for its source in the events of that second |
| `CERTIFICATE_VERIFY_FAILED` | wrong `MISP_CA`, or `MISP_URL` uses a name the certificate does not have |
| `/servers/getVersion: HTTP 403` | wrong key, or this host is not in its *Allowed IPs* |
| `MISP 3.0 or later is required` | MISP 2 would ignore the network search and return every IP |
| `indexer: … events refused` | the message has the reason, usually a mapping or a permission. Run `install.sh` again to restore the role |
| `HTTP 429 … circuit_breaking_exception`, `partial answer` | the indexer is short of memory for a moment: the service tries again. If it is frequent, give the indexer more heap |
| `trying again in …s, nothing is lost` | a passing failure: the service retries and catches up |
| `the MISP key cannot add sightings` | the key is still read-only, or its role lacks *Sighting Creator*: see [Sightings](../INSTALL.md#sightings) |
| `sightings: … they stay queued` | MISP did not take them: they are sent later, lookups go on |
| `no events checked since …` | from the timer: the service is stopped or keeps failing, its own log has the reason |
| `standing by, … is active` | normal with Redis: the other instance is working |

## MISP has the IoC but there is no finding

In the order to check:

1. **Is the value in a field that is read?** See the list `FIELDS` in `src/wazuh_misp.py`. An address
   that is only in the text of the log is not enough: a Wazuh decoder must extract it. Private
   addresses are never looked up.
2. **Does MISP offer it?** The event must be published and the attribute must have `to_ids`, be of a
   [supported type](../README.md#what-it-matches), not be on a warninglist and not be expired.
3. **Was it asked before the IoC arrived?** The old answer holds for `CACHE_TTL_SECONDS`. After that,
   `sudo wazuh-misp --retro 1` checks the day again.
4. **Was it reported already?** The same value on the same agent is silent for `SUPPRESS_SECONDS`.
5. **Is there an event but no finding?** Search `wazuh-events-v5-*` for
   `wazuh.integration.name: misp`. If it is there, the service did its part: give the `wazuh-ioc`
   detector a couple of minutes, then check that it is enabled.

## A finding has the wrong level

This is about the [levels by context](../INSTALL.md#levels-by-context). Without those rules every address is medium.

- **All are medium.** Look for the integration `wazuh-misp` in Wazuh's custom space. If it is not there, run
  `sudo ./install.sh --rules` again.
- **Only some are.** The event must say what happened: see [how each context is recognized](ARCHITECTURE.md#context).
  Many firewall logs do not say whether the packet was dropped.
- **`the draft space has other changes waiting`.** Someone is working on Wazuh's rules. Promote or discard those
  changes, then run the command again.

## Too many findings

Scanners knocking on an exposed server are normal: give them [a low level](../INSTALL.md#levels-by-context).

For the rest, look at the `reference` of a few: they usually share a MISP feed. Then, in MISP, enable the warninglist
that covers them, enable a decaying model, or untick `to_ids` on the feed. Otherwise use `EXCLUDE_TAGS`,
`IGNORE_DOMAINS` or a higher `SUPPRESS_SECONDS`.

## Starting over

To forget cursor, cache and reported matches, and check the last 30 days from scratch:

```bash
sudo systemctl stop wazuh-misp
sudo rm /var/lib/wazuh-misp/state.db*
sudo systemctl start wazuh-misp
```

Matches already reported come up a second time.
