# Changelog

## 2.0.0-rc1 - 2027-01-02

Release candidate: tested in a lab only.

Rewritten for Wazuh 5 and MISP 3. Wazuh 4 users stay on the 1.x line.

**Lookups**

- Read the distinct values of new events from the indexer instead of receiving one alert at a time.
- Look values up in batches of 500 instead of one request per value.
- Look up full URLs, match IPs against CIDR blocks and subdomains against their parent domain.
- Drop IoCs expired for MISP's decaying models, and report the score.
- Check past events again for IoCs that reached MISP later.
- Look up the files that are on the hosts, from Wazuh's inventory, even if older than their IoC.
- Look up email senders, TLS certificates and JA3 fingerprints, with our rules in place.

**Findings**

- Say since when a value is seen, how often and on which hosts.
- Raise one critical finding for several IoCs of the same MISP event in a day.
- Report matches through `wazuh.threat.enrichments`, so Wazuh's own detector raises the findings.
- Report MITRE ATT&CK techniques, groups and software from MISP's galaxies.
- Add `MODE`: `enrich` beside Wazuh's CTI lookups, or `replace` them.
- Say if the host is exposed: the vulnerabilities it has among those the campaign exploits, and the failed
  SCA checks about its ATT&CK techniques.
- Add levels by context, optional (`./install.sh --rules`): high for a login from a malicious
  address, a connection to one or a campaign the host is vulnerable to, low for refused attempts.

**Operation**

- Raise a finding in Wazuh when no event has been checked for `HEALTH_MINUTES`.
- Add `wazuh-misp --report DAYS`: what each MISP organisation matched.
- Add `SIGHTINGS`, off by default: report to MISP, once a day each, the IoCs seen by Wazuh.
- Share the state on Redis, optionally, for a standby instance that takes over.
- Remove the C forwarder, Redis Streams, the DLQ, the YAML extractors, the XML rules and every required
  dependency.

## 1.8 - 2027-01-02

- Match only `to_ids` attributes and apply MISP warninglists. Context-only
  attributes no longer raise alerts; set `MISP_DETECTION_FILTERS=0` to restore.
- Fix Sysmon extractors: match the field casing Wazuh emits (`hashes`, `sourceIp`,
  `destinationIp`, `destinationHostname`, `queryName`). Update custom
  `misp_extractors.yml` files that copied the capitalized names.

## 1.7 - 2026-08-05

- Leave messages pending when the circuit breaker prevents a MISP query instead of
  acknowledging them as unmatched or consuming a DLQ retry.
- Enable periodic, circuit-aware pending recovery by default and retain its existing
  idle-time and batch-size controls.
- Document production sizing, duplicate-delivery, and outage-recovery guidance.

## 1.6 - 2026-08-05

- Keep MISP failures pending until the configured DLQ retry threshold and
  acknowledge the source only after a successful DLQ write.
- Allow retries of the same stream message through short-window deduplication.
- Complete one cursor-based pending scan during startup recovery.
- Limit circuit-breaker half-open state to one probe at a time.
- Add focused regression tests for delivery-state behavior.

## 1.5 - 2026-08-05

- Namespace detailed enrichment data under `misp_context` to prevent
  OpenSearch mapping conflicts with generic Wazuh fields such as `data.source`.
- Preserve flat `misp_*` fields used by Wazuh rules and dashboards.
- Extract Falco connection IPs from `data.output_fields.fd.sip` and
  `data.output_fields.fd.cip` by default.
- Correct installation paths, MISP base URL guidance, permissions, integration
  scope, and worker reload behavior in `README.md` and `INSTALL.md`.
