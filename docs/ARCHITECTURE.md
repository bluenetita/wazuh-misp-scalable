# Architecture

## One poll

1. **Fields.** `_field_caps` tells which of the known fields any event has. Wazuh maps fields on
   demand, so most do not exist and are not queried.
2. **Distinct values.** A single search with one `composite` aggregation per field, for the window
   `[cursor - OVERLAP_SECONDS, now)`. No event is downloaded.
3. **Filter.** Values are normalized; private addresses and malformed names are dropped. Values come
   from logs, so an attacker can choose them: the strict patterns also keep MISP's filter syntax
   (`!x`, `%x`) out of the query.
4. **Cache.** Answers, matches and misses alike, are valid for `CACHE_TTL_SECONDS`.
5. **MISP.** The rest goes to `/attributes/restSearch` in batches. IPs use `value_cidr`, which also
   finds the blocks holding them. If an answer reaches the limit the batch is halved and asked
   again, so a popular value cannot hide another.
6. **Exposure.** For each match, the CVEs of its MISP events (one more request, cached like the rest) and
   the ATT&CK techniques in the tags are looked up in Wazuh's vulnerability and SCA inventories, for that
   agent alone. Nothing is asked when nothing matches.
7. **History.** One more search counts the events and hosts of the matching values in the last `RETRO_DAYS`.
8. **Report.** For each matching value, the newest event of each agent and [context](#context) is
   copied, with MISP's data in `wazuh.threat.enrichments[]`, to `wazuh-events-v5-security`. The
   detector does the rest.

## The event written

A copy of the original, with `wazuh.integration.name: misp` and `event.kind: enrichment`.

| Field | Content |
|---|---|
| `event.id` | `event.id` of the original, or else its `wazuh.event.id` |
| `…indicator.type` | `connection`, `url_domain`, `url_full`, `hash_*`: the types the detector knows; or the [context](#context) |
| `…indicator.name`, `.id`, `.description` | attribute value and UUID, MISP event title |
| `…indicator.reference` | link to the MISP event |
| `…indicator.tags`, `.marking.tlp`, `.feed.name` | tags, TLP, creator organisation |
| `…indicator.confidence` | highest decay score, 0-100, if a decaying model covers the type |
| `…indicator.software.name` | malware and tools, from the galaxy tags |
| `wazuh.threat.technique`, `.group`, `.software` | the same tags as ATT&CK fields, added to what the event had |
| `vulnerability.id`, `.severity` | the CVEs of the campaign found on this host |
| `check.id`, `.name`, `.result` | the failed SCA checks about the techniques of the campaign |
| `…matched.*` | field, value, id, index and time of the original event |

## Campaigns

After writing the matches, the service reads those of the last 24 hours for the same MISP events. If at least
two different values come from at least two different events it writes one more event, with
`event.action: wazuh-misp-campaign`. Its id comes from the MISP event and the day, so there is one a day. The
hashes of one file are a single clue.

## Files already on the hosts

Events tell of files that change. A file that was there before its IoC was published raises none, so after
the daily check of the past the distinct hashes of Wazuh's file inventory are looked up too, page by page,
with a poll between pages. What was reported is not reported again on the same host.

## Context

In Wazuh the rule sets the level, not the event. So the service only says what happened, in the indicator
type, and a rule of its own gives each case a level:

| Type | Recognized by |
|---|---|
| `connection_login` | the address is the source, `event.category: authentication`, `event.outcome: success` |
| `connection_outbound` | the address is the destination, and `network.direction` is `egress` or `outbound`; without a direction, the local port is a client's (32768 or more) and the remote one is not |
| `connection_exposed` | the host has a CVE listed in the MISP event; it wins over the others |
| `connection_failed` | the address is the source, and `event.outcome: failure` or `event.type: denied` |
| `connection` | none of these: Wazuh's own rule applies |

- One type, one rule: an event never raises two findings.
- A context is used only if its rule exists, checked when there is a match. Without the rules the service
  works as before, so a missing rule cannot hide a match.
- Each context is suppressed on its own. A scan does not silence the login that follows it.

## Guarantees

- **Nothing is lost in an outage.** The cursor moves only after a complete window, for up to
  `MAX_CATCHUP_HOURS`. A partial indexer answer counts as a failure.
- **Nothing is repeated.** A value is reported again on the same agent in the same context, only for an event
  newer than the last one by `SUPPRESS_SECONDS`. Document ids are deterministic, which covers a crash between
  writing and recording.
- **New events do not wait for old ones.** The daily check of the past goes in steps of `MAX_WINDOW_SECONDS`,
  with a poll between them.
- **It does not stop in silence.** The [check](../INSTALL.md#alert-when-it-stops) runs outside the service and
  reads the age of the cursor. The id of its event comes from the cursor, so an outage is reported once.
- **Least privilege.** The indexer account reads events, rules, vulnerabilities, SCA
  results and the file inventory, and adds events:
  it cannot change or delete them. MISP needs a read-only key,
  or one that can also add sightings if they are on.
- **Hostile content cannot stop it.** A window with too many values is read in halves, and matches are written in
  parts. An event that cannot be copied is reported without its details. Impossible dates of a feed are left out.
- **Sightings never hold up the lookups.** They wait in the state until MISP takes them. Their ids are made
  from the attribute, the day and `SIGHTINGS_SOURCE`, so sending one twice adds it once.

## State and high availability

The state is small: one cursor, the answers of the last hour, the matches already reported and, if they
are on, the sightings to send. Events never pass through it, so its load follows the distinct values, not
the number of agents.

| `STATE` | Use |
|---|---|
| a path (default) | SQLite, one instance |
| `redis://` or `rediss://` | shared by several instances on different hosts |

With Redis one instance holds a lease and works; the others stand by. A clean stop hands over at the
next poll, a crash after `LEASE_SECONDS`. The new one starts from the shared cursor. If Redis is down
nobody works, and the cursor makes up for it later. Running instances do not add speed.

## Limits

- A match shows up after the indexer's refresh, the poll and the detector's one-minute run.
- A new IoC is noticed when the cached miss expires, and for older events at the next retro run.
- An event indexed later than `OVERLAP_SECONDS` after its `@timestamp` is found by the retro run.
- Suppressed repetitions are not counted; the original events are all still in the indexer.
- Without a direction, an outbound connection to a port from 32768 up stays medium. A firewall log that does
  not say whether the packet was dropped stays medium too.
- A URL matches only as a whole, and only if the event has it whole: a bare path such as `/login.php`
  is not enough.
- The file inventory has only the folders that Wazuh's FIM watches.
- Exposure is as good as the MISP event: CVEs only in its text or tags are not read.
- ATT&CK tactics are not filled: galaxy tags name techniques, not tactics.
- With the state in a file, run one instance only.
