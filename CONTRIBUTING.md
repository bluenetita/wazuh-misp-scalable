# Contributing

Thanks for helping. Contributions are licensed like the project, under the **GNU AGPL v3**.

Found a vulnerability? Do not open an issue: see [SECURITY.md](SECURITY.md).

## Issues

Search the existing ones first. For a bug, include:

- the output of `sudo wazuh-misp --check` and the last lines of `journalctl -u wazuh-misp`
- what you expected, and what happened
- the versions of Wazuh, MISP and wazuh-misp

Remove keys, internal names and addresses before you post.

## Repository

| | |
|---|---|
| `src/wazuh_misp.py` | the service |
| `install.sh`, `systemd/`, `config/` | deployment |
| `tests/test_wazuh_misp.py` | unit tests, with MISP and the indexer replaced by fakes |
| `tests/live.py` | check of a real installation, from an event to its finding |
| `docs/` | configuration, troubleshooting, architecture |

`main` is version 2, for Wazuh 5. Fixes for Wazuh 4 go to the `1.x` branch.

## Development

Python 3.9 or later; there is nothing to install. To run against real servers, export `MISP_URL`,
`MISP_API_KEY`, `INDEXER_PASSWORD`, the two CAs and `STATE`, then:

```bash
python3 src/wazuh_misp.py --check
LOG_LEVEL=DEBUG python3 src/wazuh_misp.py --once
```

- Standard library only; redis-py just for the shared state.
- Values come from logs, so an attacker can choose them: accept only what is strictly valid.
- A new setting goes in `config/wazuh-misp.env.example` and in `docs/CONFIGURATION.md`.

## Tests

```bash
python3 -m unittest discover -s tests
shellcheck --exclude=SC1091 install.sh
```

GitHub runs these on every pull request, from the oldest to the newest Python supported.

The fakes cannot tell whether Wazuh and MISP still behave as we think. After a change to queries, rules
or the installer, also test a real installation that is not in production. Run this on the Wazuh host,
with a public address that MISP matches:

```bash
sudo ./install.sh
sudo python3 tests/live.py ADDRESS
```

It indexes four made-up events, waits for their findings, compares the levels and deletes what it wrote.
It takes two to five minutes.

## Pull requests

One change each, on a branch of its own. Say what changes and why, how to test it, and which settings
it adds or alters. Commit messages look like `fix: halve the batch when MISP cuts the answer`.
