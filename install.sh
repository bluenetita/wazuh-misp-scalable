#!/usr/bin/env bash
# Installs or updates wazuh-misp on the host of the Wazuh 5 indexer. Run as root.
#
#   ./install.sh              install or update, then apply MODE
#   ./install.sh --apply-mode only apply MODE from the configuration
#   ./install.sh --rules      add the rules for levels and health (INSTALL.md)
#
# Administrator access to the indexer is used here only. It is read from
# INDEXER_ADMIN_ENV (default /etc/wazuh-indexer/export/credentials.env).
set -euo pipefail
umask 077

CONF=/etc/wazuh-misp
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ADMIN_ENV=${INDEXER_ADMIN_ENV:-/etc/wazuh-indexer/export/credentials.env}

die() { echo "error: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root"
command -v python3 >/dev/null || die "python3 is missing"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "Python 3.9 or later is required"
ADMIN_PASSWORD=
if [[ -r $ADMIN_ENV ]]; then
    ADMIN_PASSWORD=$(sed -n 's/^WAZUH_INDEXER_ADMIN_PASSWORD=//p' "$ADMIN_ENV" | tr -d "\"'")
    [[ -n $ADMIN_PASSWORD ]] || die "WAZUH_INDEXER_ADMIN_PASSWORD not found in $ADMIN_ENV"
elif [[ ! -s $CONF/credentials/indexer_password || ! -s $CONF/indexer-ca.pem || -n ${1:-} ]]; then
    # A standby host has no administrator access: it gets a copy of the first host's /etc/wazuh-misp
    die "$ADMIN_ENV not found: set INDEXER_ADMIN_ENV, or copy $CONF from the first host"
fi

as_admin() (
    set -a; . "$CONF/wazuh-misp.env"; set +a
    export INDEXER_USER=admin INDEXER_PASSWORD=$ADMIN_PASSWORD
    MISP_API_KEY=$(cat "$CONF/credentials/misp_api_key"); export MISP_API_KEY
    python3 -I /opt/wazuh-misp/wazuh_misp.py "$1"
)

case ${1:-} in
    --apply-mode) as_admin --apply-mode; exit ;;
    --rules) as_admin --apply-rules; exit ;;
esac
[[ $# -eq 0 ]] || die "unknown option: $1"

# --- files and system user
id wazuh-misp &>/dev/null || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin wazuh-misp
install -d -m 0750 -o root -g wazuh-misp "$CONF" "$CONF/credentials"
chown -R root:wazuh-misp "$CONF"
install -d -m 0755 /opt/wazuh-misp
install -m 0644 "$HERE/src/wazuh_misp.py" /opt/wazuh-misp/wazuh_misp.py
install -m 0644 -t /etc/systemd/system "$HERE"/systemd/wazuh-misp.service "$HERE"/systemd/wazuh-misp-health.{service,timer}
[[ -e $CONF/wazuh-misp.env ]] || install -m 0640 -o root -g wazuh-misp "$HERE/config/wazuh-misp.env.example" "$CONF/wazuh-misp.env"
[[ -e $CONF/indexer-ca.pem ]] || install -m 0644 /etc/wazuh-indexer/certs/root-ca.pem "$CONF/indexer-ca.pem"
install -m 0755 /dev/stdin /usr/local/sbin/wazuh-misp <<'WRAPPER'
#!/bin/sh
# Runs wazuh-misp by hand, as the service does: wazuh-misp --check, --retro 7 ...
set -a; . /etc/wazuh-misp/wazuh-misp.env; set +a
export CREDENTIALS_DIRECTORY=/etc/wazuh-misp/credentials
cd / && exec runuser -u wazuh-misp -- /usr/bin/python3 -I /opt/wazuh-misp/wazuh_misp.py "$@"
WRAPPER

# --- indexer account: reads events, adds events, nothing else. It cannot change those written
if [[ ! -s $CONF/credentials/indexer_password ]]; then
    python3 -c 'import secrets; print(secrets.token_urlsafe(32))' | install -m 0640 -o root -g wazuh-misp /dev/stdin "$CONF/credentials/indexer_password"
fi
[[ -z $ADMIN_PASSWORD ]] || ADMIN_PASSWORD=$ADMIN_PASSWORD python3 -I - "$CONF" <<'PY'
import base64, json, os, ssl, sys, urllib.request
conf = sys.argv[1]
env = dict(l.strip().split("=", 1) for l in open(f"{conf}/wazuh-misp.env") if "=" in l and not l.startswith("#"))
url = env.get("INDEXER_URL", "https://127.0.0.1:9200")
if not url.startswith("https://"):
    sys.exit("error: INDEXER_URL must be https://")  # the administrator's password goes there
auth = base64.b64encode(("admin:" + os.environ["ADMIN_PASSWORD"]).encode()).decode()
ctx = ssl.create_default_context(cafile=f"{conf}/indexer-ca.pem")
def put(path, body):
    r = urllib.request.Request(f"{url}/_plugins/_security/api/{path}", json.dumps(body).encode(),
                               {"Authorization": "Basic " + auth, "Content-Type": "application/json"}, method="PUT")
    urllib.request.urlopen(r, context=ctx, timeout=60).read()
put("roles/wazuh_misp", {
    "cluster_permissions": ["indices:data/write/bulk", "indices:data/read/msearch"],
    "index_permissions": [
        {"index_patterns": ["wazuh-events-v5-*", "wazuh-threatintel-rules*",
                            "wazuh-states-vulnerabilities*", "wazuh-states-sca*",
                            "wazuh-states-fim-files*"], "allowed_actions": ["read"]},
        {"index_patterns": ["wazuh-events-v5-security"], "allowed_actions": [
            "indices:data/write/bulk*", "indices:data/write/index", "indices:admin/mapping/auto_put"]}]})
put("internalusers/wazuh-misp", {"password": open(f"{conf}/credentials/indexer_password").read().strip(),
                                 "description": "MISP lookups for Wazuh events"})
put("rolesmapping/wazuh_misp", {"users": ["wazuh-misp"]})
print("indexer account wazuh-misp ready")
PY

systemctl daemon-reload
if [[ ! -s $CONF/credentials/misp_api_key ]]; then
    cat <<MSG
Two steps left, then run this script again:
  1. set MISP_URL and MODE in $CONF/wazuh-misp.env, and put MISP's CA in the MISP_CA file
  2. write the MISP key in $CONF/credentials/misp_api_key (the key is not echoed):
     read -rs K; printf %s "\$K" > $CONF/credentials/misp_api_key
MSG
    exit 0
fi
chown root:wazuh-misp "$CONF/credentials/misp_api_key"; chmod 0640 "$CONF/credentials/misp_api_key"
install -d -m 0750 -o wazuh-misp -g wazuh-misp /var/lib/wazuh-misp
/usr/local/sbin/wazuh-misp --check
[[ -z $ADMIN_PASSWORD ]] || as_admin --apply-mode
systemctl enable --quiet wazuh-misp
systemctl restart wazuh-misp
systemctl enable --quiet --now wazuh-misp-health.timer
echo "wazuh-misp is running: journalctl -u wazuh-misp -f"
