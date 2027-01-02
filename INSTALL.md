# Installation

You need:

- Wazuh 5, with root access to the host of the indexer. Wazuh 4 is not supported: use the
  [`1.x` branch](https://github.com/bluenetita/wazuh-misp-scalable/tree/1.x)
- MISP 3.0 or later, reachable from that host over HTTPS. MISP 2.x is not supported, and the service refuses to
  start with it
- Python 3.9 or later

## 1. Prepare MISP

1. **User.** *Administration → Add User*, with the **Read Only** role.
2. **Key.** *Administration → List Auth Keys → Add authentication key* for that user. Tick
   *Read only* and, in *Allowed IPs*, put the address of the Wazuh host.
3. **Warninglists.** They ship disabled. Enable at least the public DNS resolvers, the RFC address
   blocks and the known false-positive hashes. Think twice about cloud providers and top sites: they would also hide malware hosted there.
4. **Decaying** (optional). Enable a model under *Global Actions → List Decaying Models*, for example
   *NIDS Simple Decaying Model*. Only the attribute types of an enabled model expire.
5. **IoCs.** The service finds what MISP has: enable feeds or a sync server if it is still empty.

## 2. Install

```bash
git clone https://github.com/bluenetita/wazuh-misp-scalable && cd wazuh-misp-scalable
sudo ./install.sh
```

This creates the `wazuh-misp` system user, an indexer account that can only read events and add them,
and `/etc/wazuh-misp/`. The administrator password of the indexer is read from
`/etc/wazuh-indexer/export/credentials.env`, or from the file named in `INDEXER_ADMIN_ENV`, and is not
kept.

## 3. Configure

| File in `/etc/wazuh-misp/` | Content |
|---|---|
| `wazuh-misp.env` | `MISP_URL`, `MODE` and the [other settings](docs/CONFIGURATION.md) |
| `credentials/misp_api_key` | the key, alone |
| `misp-ca.pem` | the CA of MISP, or its self-signed certificate. With a public CA set `MISP_CA=` instead |

`MISP_URL` must use a name or address that the certificate contains: TLS is always verified.

## 4. Start

```bash
sudo ./install.sh
```

It tests both connections, applies `MODE` and starts the service. The first thing it does is check the
last 30 days.

## 5. Try it

1. In MISP publish an event with an `ip-dst` attribute, `to_ids` ticked. Use a public address that
   your hosts never contact.
2. On a host with an agent write a log line with that address:

   ```bash
   logger -p auth.info -t 'sshd[1]' 'Failed password for invalid user test from ADDRESS port 50000 ssh2'
   ```

3. Within about 15 seconds `journalctl -u wazuh-misp` shows `"events": 1`. The finding *Malicious
   connection detected* follows in a minute or two.
4. Delete the MISP event.

## Everyday use

```bash
sudo wazuh-misp --check        # test both connections
sudo wazuh-misp --retro 7      # check the last 7 days again
sudo wazuh-misp --report 30    # what each feed matched in the last 30 days
journalctl -u wazuh-misp -f    # follow the log
```

### Which feeds are worth it

`--report` counts the matches of each MISP organisation, and of the ten MISP events that matched most:

```
 matches     iocs    hosts  serious  refused  ORGANISATION
      41        6        3        2       30  CIRCL
```

`serious` are logins and outbound connections, `refused` are failed attempts: both need the
[levels by context](#levels-by-context). Many matches, all refused, are mostly scanners. Many matches of few
IoCs on all hosts are often a false positive. A feed that is not listed matched nothing.

### Since when, and who else?

| Field | Content |
|---|---|
| `wazuh.threat.indicator.first_seen`, `.last_seen` | first and last event with this value in the last `RETRO_DAYS` |
| `wazuh.threat.indicator.sightings` | how many events |
| `related.hosts` | the hosts that saw it, up to 50 |

A finding of today with a `first_seen` of twelve days ago means that MISP learned of it late, and that the
contact is not new.

For a file found in the inventory (`event.action: file-present`) there is one finding, not one for each host.
`event.reason` says on how many hosts it is.

### Is this host exposed?

An IoC belongs to a MISP event, which often says how the campaign works. For each match the service compares
that with what Wazuh knows about the host, and adds to the finding:

| In MISP | In Wazuh | In the finding |
|---|---|---|
| the CVEs of the event (`vulnerability` attributes) | vulnerability detection: is one of them on this host? | `vulnerability.id`, `vulnerability.severity` |
| the ATT&CK techniques of the event and the IoC | SCA: which failed checks are about them? | `check.id`, `check.name`: up to five, the most specific first |

The first says that the campaign can work here: patch first. With the [levels by context](#levels-by-context)
it makes the finding high. The second says what to harden, and does not change the level.

There is nothing to turn on. It needs MISP events that carry CVEs or techniques, and many feeds do not.

## Options

None is needed. Each can be added later.

### Rules

```bash
sudo ./install.sh --rules
```

Adds nine rules to Wazuh's custom space: four for the [levels by context](#levels-by-context), three for
senders, TLS certificates and JA3, one for [campaigns](#several-iocs-of-one-campaign) and one for the
[health](#alert-when-it-stops) of the service. They work at once, with no restart. You can change their levels
there.

If the draft or test space has other changes waiting the command stops, because promoting the rules would
publish those too.

### Levels by context

Wazuh gives every malicious address the same level, medium. These [rules](#rules) tell a knock on the
door from a break-in:

| What the event says | Level |
|---|---|
| A login from a malicious address succeeded | high |
| A host opened a connection to a malicious address | high |
| The address belongs to a campaign that exploits [a vulnerability of this host](#is-this-host-exposed), whatever the event | high |
| A login or a request from a malicious address was refused | low |
| Anything else with a malicious address | medium |

If you delete one, its events go back to medium.

### Several IoCs of one campaign

One IoC can be noise. Two different ones of the same MISP event, in two different events of one day, hardly
are: a [rule](#rules) raises a **critical** finding, *Several indicators of the same campaign*, with the IoCs in
`wazuh.threat.indicator.name` and the hosts in `related.hosts`. One a day for each MISP event.

Only strong clues count: files, domains, URLs, senders, certificates, logins and outbound connections. Refused
attempts and addresses with no context do not, because some MISP events are just long lists of scanners.

### Alert when it stops

Every 10 minutes a timer checks that the service is keeping up. If nothing has been checked for 30 minutes
(`HEALTH_MINUTES`) it writes an event, and a [rule](#rules) turns it into a finding of level high:
*wazuh-misp is not checking events*. One outage gives one finding. Without the rule, the timer's unit still
shows as failed: `systemctl --failed`.

It cannot tell you that the whole host or the indexer is down: watch those from outside.

### Sightings

Off by default. With `SIGHTINGS=1` the service tells MISP which of its IoCs were seen: one sighting a day
for each matched attribute, however many agents saw it. MISP receives the date and the name in
`SIGHTINGS_SOURCE`, never agents, hosts or logs.

1. *Administration → Add Role*: permission **Read Only**, with **Sighting Creator** ticked. Give that
   role to the service's user.
2. Edit its key and untick *Read only*: MISP takes every permission away from read-only keys. Keep the
   *Allowed IPs*.
3. Set `SIGHTINGS=1` in `/etc/wazuh-misp/wazuh-misp.env` and run `sudo ./install.sh`. It refuses to start
   the service if the key cannot add sightings.

Know this first:

- **Expiry.** A sighting restarts the decay of an IoC in the models that use them. What you keep seeing
  does not expire: put the false positives on a warninglist.
- **Sharing.** MISP forwards new sightings to the linked servers that have *Push sightings* on. Who can
  see them is set by `Plugin.Sightings_policy`.

### Standby instance

1. On each host install redis-py (`python3-redis`).
2. On the first, set `STATE` to the Redis URL, put its password in
   `/etc/wazuh-misp/credentials/state_password`, and run `sudo ./install.sh` again.
3. Copy the first host's `/etc/wazuh-misp` to the second. Set `INDEXER_URL` there if the indexer is on
   another host, and run `sudo ./install.sh`. It needs no administrator access.
4. Allow the second host's address in the MISP key too.

The log says which one is the `active instance` and which one is `standing by`.

## Update

```bash
git pull && sudo ./install.sh
```

Configuration, secrets and state are kept. If you added the rules, run
`sudo ./install.sh --rules` too. It writes them again: redo your changes to them, if any.

## Coming from 1.x

Nothing carries over: Wazuh 5 has no `integratord`, queue socket or XML rules. Remove the forwarder,
the worker and, if nothing else uses it, Redis. Of the old settings only `MISP_API_KEY` and the MISP
address still make sense, in the files above.

## Remove

First give Wazuh its own lookups back, if you used `replace`: set `MODE=enrich` and run
`sudo ./install.sh --apply-mode`. Then:

```bash
sudo systemctl disable --now wazuh-misp wazuh-misp-health.timer
sudo rm -r /opt/wazuh-misp /etc/wazuh-misp /var/lib/wazuh-misp \
  /etc/systemd/system/wazuh-misp.service /etc/systemd/system/wazuh-misp-health.* /usr/local/sbin/wazuh-misp
sudo userdel wazuh-misp
```

Last, delete the `wazuh-misp` internal user and the `wazuh_misp` role from the indexer, the key from
MISP and, if you added the rules, the `wazuh-misp` detector and integration from Wazuh.
