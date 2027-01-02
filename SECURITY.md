# Security Policy

This project is security-adjacent (log ingestion, enrichment, and incident-response pipelines). We take vulnerabilities seriously.

## Supported Versions

The latest release of each line: 2.x for Wazuh 5, 1.x for Wazuh 4. If you run an older one, upgrade before reporting when possible.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security reports.

Instead, use one of the following private channels:

1) **GitHub Security Advisories** (preferred, if enabled on the repository)
- Go to the repository → **Security** → **Advisories** → **Report a vulnerability**

2) **Email**
- If the repository owner provides a security contact address in the README, email that address.
- If no address is available, open a GitHub Security Advisory request (option 1).

### What to include

To help us triage quickly, please include:

- A clear description of the vulnerability and potential impact
- Affected component(s) (service, installer, systemd unit, docs)
- Version / commit hash
- Configuration details relevant to the issue (redact secrets)
- Reproduction steps (preferably minimal)
- Proof of concept (PoC) if available (keep it safe)
- Any proposed fix or mitigation
- Whether you plan to disclose publicly, and when

**Please redact**:
- `MISP_API_KEY` and any credentials
- Internal hostnames / IPs / domains
- Sensitive logs or alert payloads

If you need to share data, anonymize it and/or share only the smallest subset required.

## Coordinated Disclosure

We aim to acknowledge reports within **72 hours** and will work with you on a coordinated disclosure timeline.
If the issue is critical and actively exploitable, we may publish a mitigation advisory sooner.

## Security Best Practices (Operators)

### Secrets handling
- Never commit real API keys.
- Keep the two secrets in `/etc/wazuh-misp/credentials/` (`0640 root:wazuh-misp`, as the installer
  sets them), not in `wazuh-misp.env`.

### TLS
- For a private CA set `MISP_CA` and `INDEXER_CA`.
- `MISP_TLS_VERIFY=0` is for testing purposes only: it exposes the MISP key and lets anyone on the network
  path forge MISP's answers. The service logs a warning at every start. The indexer is always verified.

### What goes to MISP
- The addresses, domains, URLs, hashes and senders in your events, in requests that MISP may log. URLs go with
  their query string, which can hold tokens or personal data. Use a MISP that you trust with them.

### Who can cause a finding
- Whoever can write into your logs, for example with a forged `X-Forwarded-For`, and whoever can publish in the
  MISP events you receive. A finding is a lead to check, not proof: think twice before you block on it automatically.

### Least privilege
- Give the service a MISP key with the Read Only role, limited to the Wazuh host's address. For
  [sightings](INSTALL.md#sightings) the role also needs *Sighting Creator*, and nothing else.
- The service never uses the indexer administrator; only `install.sh` does. Its own account can add events, not
  change or delete them.

## Scope

This policy applies to:
- The Python service, its installer and its configuration
- The systemd unit provided in this repository
- Documentation and example configs

It does not apply to:
- Wazuh itself
- MISP itself

Thank you for helping keep this project secure.
