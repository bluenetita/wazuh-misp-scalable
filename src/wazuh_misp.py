#!/usr/bin/env python3
"""wazuh-misp v2: look up in MISP what Wazuh 5 has seen, without exporting MISP's IoCs.

Every cycle asks the indexer for the DISTINCT public IPs, domains, URLs and hashes of
the new events, drops those answered recently, looks the rest up in MISP in batches, and
indexes one enriched event per match. Wazuh's own "wazuh-ioc" detector turns those
events into findings. Standard library only, plus redis-py when the state is shared.
"""
import argparse
import hashlib
import http.client
import ipaddress
import json
import logging
import os
import re
import signal
import sqlite3
import ssl
import sys
import socket
import threading
import time
import uuid
from base64 import b64encode
from datetime import datetime, timezone
from urllib.parse import urlsplit

__version__ = "2.0.0-rc1"
log = logging.getLogger("wazuh-misp")

INTEGRATION = "misp"
IP, DOMAIN, URL, HASH = "ip", "domain", "url", "hash"
EMAIL, CERTIFICATE, JA3 = "email", "certificate", "ja3"

# More specific fields first: the first one holding the value is reported as matched.field.
FIELDS = {
    IP: ["source.ip", "destination.ip", "client.ip", "server.ip", "source.nat.ip",
         "destination.nat.ip", "client.nat.ip", "server.nat.ip", "dns.resolved_ip",
         "network.forwarded_ip", "related.ip"],
    DOMAIN: ["dns.question.name", "url.domain", "destination.domain", "source.domain",
             "server.domain", "client.domain", "tls.client.server_name", "related.hosts"],
    URL: ["url.full", "url.original"],
    HASH: [f"{o}.hash.{a}" for o in ("file", "process", "process.parent", "dll",
                                     "email.attachments.file")
           for a in ("sha256", "sha1", "md5")] + ["related.hash"],
    EMAIL: ["email.from.address", "email.sender.address", "email.reply_to.address"],
    CERTIFICATE: [f"tls.{o}.hash.{a}" for o in ("server", "client") for a in ("sha256", "sha1", "md5")],
    JA3: ["tls.client.ja3", "tls.server.ja3s"],
}
MISP_TYPES = {
    IP: ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port", "domain|ip"],
    DOMAIN: ["domain", "hostname", "domain|ip", "hostname|port"],
    URL: ["url"],
    HASH: ["md5", "sha1", "sha256", "filename|md5", "filename|sha1", "filename|sha256",
           "malware-sample"],
    EMAIL: ["email-src", "email-reply-to"],
    CERTIFICATE: ["x509-fingerprint-sha256", "x509-fingerprint-sha1", "x509-fingerprint-md5"],
    JA3: ["ja3-fingerprint-md5"],
}
HASH_TYPES = {32: "hash_md5", 40: "hash_sha1", 64: "hash_sha256"}
NATIVE_IOC = ["connection", "url_full", "url_domain", "hash_md5", "hash_sha1", "hash_sha256"]
# What happened with a malicious address. Each name goes in the indicator type, where a rule of its own
# gives it a level; an address in none of them stays a "connection", for Wazuh's own rule (medium).
CONTEXT_RULES = {
    "connection_login": ("high", "Login from a malicious address - {{source.ip}}",
                         "A login from an address known to MISP succeeded."),
    "connection_outbound": ("high", "Connection to a malicious address - {{destination.ip}}",
                            "This host opened a connection to an address known to MISP."),
    "connection_failed": ("low", "Failed attempt from a malicious address - {{source.ip}}",
                          "An address known to MISP tried something and was refused."),
    "connection_exposed": ("high", "Malicious address of a campaign that this host is vulnerable to",
                           "The campaign exploits a vulnerability found on this host: see vulnerability.id."),
}
# Wazuh's own rules do not know these: they are looked up only if our rule for them is in place
EXTRA_RULES = {
    "email_sender": ("medium", "Email from a malicious sender", "The sender of this email is known to MISP."),
    "tls_certificate": ("high", "Malicious TLS certificate", "This certificate is known to MISP."),
    "tls_ja3": ("medium", "TLS client or server of known malware",
                "MISP knows this JA3 fingerprint. Harmless programs can share it."),
}
EXTRA_TYPES = {EMAIL: "email_sender", CERTIFICATE: "tls_certificate", JA3: "tls_ja3"}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
STALLED = "wazuh-misp-stalled"  # event.action of the event written when nothing is being checked
HEALTH_RULE = ("high", "wazuh-misp is not checking events",
               "Nothing has been looked up in MISP for a while: the service is stopped, or cannot reach what it needs.")
CAMPAIGN = "wazuh-misp-campaign"  # event.action of the event written for several IoCs of one MISP event
CAMPAIGN_RULE = ("critical", "Several indicators of the same campaign",
                 "Different IoCs of one MISP event were seen in a day: see event.reason and related.hosts.")
# What counts towards a campaign. Not refused attempts, nor addresses alone: some MISP events are just long
# lists of scanners
STRONG = {"connection_login", "connection_outbound", "connection_exposed", "url_domain", "url_full",
          "hash_md5", "hash_sha1", "hash_sha256", "email_sender", "tls_certificate"}
FILES_INDEX = "wazuh-states-fim-files*"
FILE_FIELDS = ("hash", "size", "owner", "group", "mtime")  # an event cannot have all those of the inventory
FILE_HASHES = ["file.hash.sha256", "file.hash.sha1", "file.hash.md5"]
RULES_INTEGRATION = "wazuh-misp"
EPHEMERAL = 32768  # first port Linux gives to a client; the other systems start higher
# MISP galaxies by the Wazuh field they fill. Cluster tags: misp-galaxy:<type>="<name> - <ATT&CK id>"
GALAXY_RE = re.compile(r'misp-galaxy:([a-z0-9-]+)="(.+?)(?: - ([TGS]\d{4}(?:\.\d{3})?))?"', re.I)
GROUP_GALAXIES = {"threat-actor", "mitre-intrusion-set", "microsoft-activity-group"}
SOFTWARE_GALAXIES = {"mitre-malware", "mitre-tool", "malpedia", "tool", "ransomware", "rat", "stealer",
                     "botnet", "banker", "backdoor", "cryptominers", "exploit-kit"}
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
DOMAIN_RE = re.compile(rf"(?:{LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{2,59}})")
# Names that only exist inside a network: MISP cannot know them
PRIVATE_TLDS = {"local", "localhost", "localdomain", "internal", "intranet", "lan", "home", "corp", "arpa"}
# An empty file is in many malware reports, and on every host
EMPTY_FILE = {hashlib.new(a, b"", usedforsecurity=False).hexdigest() for a in ("md5", "sha1", "sha256")}
EMAIL_RE = re.compile(r"[a-z0-9_.+=~-][a-z0-9_.+=~'&/-]{0,63}@(.+)")
HASH_RE = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")


class RemoteError(Exception):
    """The indexer, MISP or Redis could not answer: the cycle is retried, nothing is lost."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class Crowded(Exception):
    """A window holds more values than fit in memory: it is read in halves."""


class NotLeader(Exception):
    """Another instance holds the lease: this one stands by."""


# ---------------------------------------------------------------- configuration

DEFAULTS = {
    "MODE": "enrich",
    "INDEXER_URL": "https://127.0.0.1:9200",
    "INDEXER_USER": "wazuh-misp",
    "INDEXER_PASSWORD": "",
    "INDEXER_CA": "",
    "MISP_URL": "",
    "MISP_API_KEY": "",
    "MISP_CA": "",
    "MISP_TLS_VERIFY": 1,
    "EVENTS_INDEX": "wazuh-events-v5-*",
    "OUTPUT_INDEX": "wazuh-events-v5-security",
    "STATE": "/var/lib/wazuh-misp/state.db",
    "STATE_PREFIX": "wazuh-misp",
    "STATE_PASSWORD": "",
    "STATE_CA": "",
    "LEASE_SECONDS": 90,
    "POLL_SECONDS": 10,
    "OVERLAP_SECONDS": 120,
    "MAX_WINDOW_SECONDS": 3600,
    "MAX_CATCHUP_HOURS": 168,
    "CACHE_TTL_SECONDS": 3600,
    "SUPPRESS_SECONDS": 3600,
    "MISP_BATCH": 500,
    "MISP_RESULT_LIMIT": 5000,
    "MISP_TIMEOUT": 60,
    "MIN_CIDR_V4": 8,
    "MIN_CIDR_V6": 19,
    "PARENT_DOMAINS": 1,
    "WARNINGLISTS": 1,
    "PUBLISHED_ONLY": 1,
    "DECAY": "exclude",
    "EXCLUDE_TAGS": "",
    "IGNORE_DOMAINS": "",
    "MAX_ENRICHMENTS": 10,
    "RETRO_DAYS": 30,
    "RETRO_INTERVAL_HOURS": 24,
    "HEALTH_MINUTES": 30,
    "SIGHTINGS": 0,
    "SIGHTINGS_SOURCE": "wazuh",
    "LOG_LEVEL": "INFO",
}
SECRETS = ("INDEXER_PASSWORD", "MISP_API_KEY", "STATE_PASSWORD")


def load_config(env=os.environ):
    cfg = {}
    for key, default in DEFAULTS.items():
        raw = env.get(key)
        try:
            cfg[key] = default if raw in (None, "") else type(default)(raw)
        except ValueError:
            raise SystemExit(f"{key}: a whole number is required") from None
    # systemd LoadCredential= keeps the secrets out of the environment
    creds = env.get("CREDENTIALS_DIRECTORY")
    for key in SECRETS:
        path = creds and os.path.join(creds, key.lower())
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                cfg[key] = f.read().strip()
    for key in ("MISP_URL", "INDEXER_PASSWORD", "MISP_API_KEY"):
        if not cfg[key]:
            raise SystemExit(f"{key} is not set")
    if cfg["MODE"] not in ("enrich", "replace"):
        raise SystemExit("MODE must be enrich or replace")
    if cfg["DECAY"] not in ("exclude", "score", "off"):
        raise SystemExit("DECAY must be exclude, score or off")
    for key in ("SIGHTINGS", "MISP_TLS_VERIFY"):
        if cfg[key] not in (0, 1):
            raise SystemExit(f"{key} must be 0 or 1")
    for key in ("POLL_SECONDS", "MAX_WINDOW_SECONDS", "MISP_BATCH", "MISP_RESULT_LIMIT"):
        if cfg[key] < 1:
            raise SystemExit(f"{key} must be at least 1")
    if cfg["LEASE_SECONDS"] <= max(cfg["MISP_TIMEOUT"], cfg["POLL_SECONDS"]):
        raise SystemExit("LEASE_SECONDS must be higher than MISP_TIMEOUT and POLL_SECONDS")
    if cfg["OVERLAP_SECONDS"] >= cfg["MAX_WINDOW_SECONDS"]:
        raise SystemExit("OVERLAP_SECONDS must be lower than MAX_WINDOW_SECONDS")
    return cfg


# ------------------------------------------------------------------------ HTTP

class Http:
    """One keep-alive connection, over TLS only."""

    def __init__(self, url, headers, ca="", timeout=60, verify=True):
        u = urlsplit(url)
        if u.scheme != "https" or not u.hostname:
            raise SystemExit(f"an https:// URL is required, got {url!r}")
        self.name = u.netloc
        self.base = u.path.rstrip("/")
        self.headers = {"Accept": "application/json", "Content-Type": "application/json", **headers}
        context = ssl.create_default_context(cafile=ca if ca and verify else None)
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=context)

    def request(self, method, path, body=None):
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        for attempt in (1, 2):
            reused = self.conn.sock is not None
            try:
                self.conn.request(method, self.base + path, data, self.headers)
                resp = self.conn.getresponse()
                raw = resp.read()
                break
            except (OSError, http.client.HTTPException) as e:
                self.conn.close()
                # an idle connection closed by the server is not a failure
                if attempt == 2 or not reused or isinstance(e, TimeoutError):
                    raise RemoteError(f"{self.name}: {type(e).__name__}: {e}") from e
        if resp.status >= 300:
            raise RemoteError(f"{self.name}{path.partition('?')[0]}: HTTP {resp.status}: {raw[:300]!r}", resp.status)
        try:
            return json.loads(raw), resp.headers
        except ValueError as e:
            raise RemoteError(f"{self.name}{path}: the answer is not JSON") from e


# ----------------------------------------------------------------- observables

def normalize(kind, raw):
    """Canonical form of a value, or None when it is not worth (or safe) asking about.

    Values come from logs, so an attacker can choose them. The strict patterns also keep
    out MISP's filter syntax ("!x" negates, "%x" is a wildcard).
    """
    value = str(raw).strip().lower()
    if kind == IP:
        if "%" in value:  # an IPv6 zone can be any text
            return None
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return str(ip) if ip.is_global and not ip.is_multicast else None
    if kind == DOMAIN:
        value = value.rstrip(".")
        if len(value) > 253 or not DOMAIN_RE.fullmatch(value) or value.rpartition(".")[2] in PRIVATE_TLDS:
            return None
        return value
    if kind == URL:
        return normalize_url(value)
    if kind == EMAIL:
        m = EMAIL_RE.fullmatch(value)
        return value if m and normalize(DOMAIN, m[1]) == m[1] else None
    return value if HASH_RE.fullmatch(value) and value not in EMPTY_FILE else None


def normalize_url(value):
    """scheme://host[:port]/path?query, lower case as MISP and Wazuh compare it."""
    value = value.partition("#")[0]
    # MISP would take a "%" at the end for a wildcard
    if len(value) > 2048 or value.endswith("%") or not re.fullmatch(r"(?:https?|ftp)://[!-~]+", value):
        return None
    try:
        u = urlsplit(value)
        host, port = u.hostname, u.port
    except ValueError:
        return None
    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if not normalize(DOMAIN, host):
            return None
    else:
        if not normalize(IP, host):
            return None
        host = f"[{ip}]" if ip.version == 6 else host
    if port and port != {"http": 80, "https": 443, "ftp": 21}[u.scheme]:
        host = f"{host}:{port}"
    return f"{u.scheme}://{host}{u.path or '/'}{'?' + u.query if u.query else ''}"


def candidates(kind, value, parents=True):
    """What to ask MISP for a value: a.b.evil.com is also covered by the domain evil.com."""
    if kind == URL:
        # MISP keeps URLs as they were typed: with or without the scheme and the last slash
        forms = {value, value.partition("://")[2]}
        forms |= {f[:-1] for f in forms if f.endswith("/")}
        return sorted(f for f in forms if not f.endswith("%"))  # it would be a wildcard
    if kind != DOMAIN or not parents:
        return [value]
    labels = value.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def attribute_networks(attribute, min_v4, min_v6):
    """The addresses and blocks an attribute holds, blocks too wide to mean anything left out."""
    nets = []
    for part in str(attribute.get("value", "")).split("|"):
        try:
            net = ipaddress.ip_network(part.strip(), strict=False)
        except ValueError:
            continue
        if net.prefixlen >= (min_v4 if net.version == 4 else min_v6):
            nets.append(net)
    return nets


def dig(doc, path):
    """Every value at a dotted path, through lists and dotted keys."""
    if isinstance(doc, list):
        return [v for d in doc for v in dig(d, path)]
    if not path:
        return [] if doc is None else [doc]
    if not isinstance(doc, dict):
        return []
    parts = path.split(".")
    for i in range(1, len(parts) + 1):
        key = ".".join(parts[:i])
        if key in doc:
            return dig(doc[key], ".".join(parts[i:]))
    return []


# ----------------------------------------------------------------------- state

# Cursor, answers already had from MISP, matches already reported and sightings to send. Two stores with the
# same methods: SQLite for one instance, Redis for an active one with others standing by.

def open_state(cfg):
    if cfg["STATE"].startswith(("redis://", "rediss://")):
        return RedisState(cfg)
    return SqliteState(cfg["STATE"])


class SqliteState:
    def hold(self):
        """One instance only: always the leader."""

    def release(self):
        pass

    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v REAL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS cache(kind TEXT, value TEXT, expires REAL, hits TEXT,
                PRIMARY KEY(kind, value)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS cache_expires ON cache(expires);
            CREATE TABLE IF NOT EXISTS reported(value TEXT, agent TEXT, occurred REAL,
                PRIMARY KEY(value, agent)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS sightings(uuid TEXT PRIMARY KEY, event TEXT, attribute TEXT,
                seen INTEGER, sent INTEGER DEFAULT 0) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS sightings_pending ON sightings(sent) WHERE sent=0;
        """)

    def get(self, key, default=None):
        row = self.db.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return row[0] if row else default

    def set(self, key, value):
        with self.db:
            self.db.execute("REPLACE INTO meta VALUES(?,?)", (key, value))

    def cached(self, kind, values, now):
        """{value: attributes} for the values with a valid answer (an empty list is a miss)."""
        found, values = {}, list(values)
        for i in range(0, len(values), 500):
            chunk = values[i:i + 500]
            rows = self.db.execute(
                f"SELECT value, hits FROM cache WHERE kind=? AND expires>? AND value IN "
                f"({','.join('?' * len(chunk))})", (kind, now, *chunk))
            found.update((v, json.loads(h) if h else []) for v, h in rows)
        return found

    def store(self, kind, answers, expires):
        with self.db:
            self.db.executemany(
                "REPLACE INTO cache VALUES(?,?,?,?)",
                [(kind, v, expires, json.dumps(h) if h else None) for v, h in answers.items()])

    def last_reported(self, value):
        """{agent: time of the last event reported}"""
        return dict(self.db.execute("SELECT agent, occurred FROM reported WHERE value=?", (value,)))

    def report(self, rows):
        with self.db:
            self.db.executemany(
                "INSERT INTO reported VALUES(?,?,?) ON CONFLICT(value, agent) "
                "DO UPDATE SET occurred=max(occurred, excluded.occurred)", rows)

    def queue_sightings(self, rows):
        """rows: (uuid, event, attribute, seen). Those queued or sent before are left alone."""
        with self.db:
            self.db.executemany("INSERT OR IGNORE INTO sightings(uuid, event, attribute, seen) VALUES(?,?,?,?)", rows)

    def pending_sightings(self):
        return self.db.execute("SELECT uuid, event, attribute, seen FROM sightings WHERE sent=0").fetchall()

    def sightings_done(self, uuids):
        with self.db:
            self.db.executemany("UPDATE sightings SET sent=1 WHERE uuid=?", [(u,) for u in uuids])

    def purge(self, now, reported_days):
        with self.db:
            self.db.execute("DELETE FROM sightings WHERE seen<?", (now - reported_days * 86400,))
            self.db.execute("DELETE FROM cache WHERE expires<=?", (now,))
            self.db.execute("DELETE FROM reported WHERE occurred<?", (now - reported_days * 86400,))


class RedisState:
    """Shared by several instances. A lease that expires by itself elects the active one.

    Two instances may overlap for a moment if the active one stalls past its lease. That is
    harmless: document ids are deterministic, so the second write is refused as a duplicate.
    """
    RENEW = ("if redis.call('get',KEYS[1])==ARGV[1] then return redis.call('pexpire',KEYS[1],ARGV[2]) "
             "else return 0 end")
    RELEASE = "if redis.call('get',KEYS[1])==ARGV[1] then return redis.call('del',KEYS[1]) else return 0 end"

    def __init__(self, cfg, client=None):
        if client is None:
            try:
                import redis
            except ImportError:
                raise SystemExit("STATE is a Redis URL: install redis-py (python3-redis)") from None
            options = {"decode_responses": True, "socket_timeout": 10, "socket_connect_timeout": 10}
            if cfg["STATE_PASSWORD"]:
                options["password"] = cfg["STATE_PASSWORD"]
            if cfg["STATE_CA"]:
                options["ssl_ca_certs"] = cfg["STATE_CA"]
            client = redis.Redis.from_url(cfg["STATE"], **options)
            self.errors = redis.RedisError
        else:
            self.errors = OSError
        self.client, self.prefix = client, cfg["STATE_PREFIX"]
        self.lease_ms = cfg["LEASE_SECONDS"] * 1000
        self.keep = (cfg["RETRO_DAYS"] + 30) * 86400
        self.me = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"

    def call(self, method, *args, **kw):
        try:
            return getattr(self.client, method)(*args, **kw)
        except self.errors as e:
            raise RemoteError(f"redis: {type(e).__name__}: {e}") from e

    def key(self, *parts):
        return ":".join((self.prefix, *parts))

    def hold(self):
        lock = self.key("leader")
        if self.call("eval", self.RENEW, 1, lock, self.me, self.lease_ms):
            return
        if not self.call("set", lock, self.me, nx=True, px=self.lease_ms):
            raise NotLeader(self.call("get", lock) or "?")

    def release(self):
        self.call("eval", self.RELEASE, 1, self.key("leader"), self.me)

    def get(self, key, default=None):
        value = self.call("get", self.key("meta", key))
        return default if value is None else float(value)

    def set(self, key, value):
        self.call("set", self.key("meta", key), repr(float(value)))

    def cached(self, kind, values, now):
        found, values = {}, list(values)
        for i in range(0, len(values), 1000):
            chunk = values[i:i + 1000]
            rows = self.call("mget", [self.key("c", kind, v) for v in chunk])
            found.update((v, json.loads(h) if h else []) for v, h in zip(chunk, rows) if h is not None)
        return found

    def pipeline(self, rows):
        """SET every (key, value, seconds to live)."""
        for i in range(0, len(rows), 1000):
            pipe = self.client.pipeline(transaction=False)
            for key, value, ttl in rows[i:i + 1000]:
                pipe.set(key, value, ex=ttl)
            try:
                pipe.execute()
            except self.errors as e:
                raise RemoteError(f"redis: {type(e).__name__}: {e}") from e

    def store(self, kind, answers, expires):
        ttl = max(1, round(expires - time.time()))
        self.pipeline([(self.key("c", kind, v), json.dumps(h) if h else "", ttl) for v, h in answers.items()])

    def last_reported(self, value):
        return {a: float(t) for a, t in self.call("hgetall", self.key("r", value)).items()}

    def report(self, rows):
        by_value = {}
        for value, agent, occurred in rows:
            by_value.setdefault(value, {})[agent] = repr(occurred)
        for value, agents in by_value.items():
            self.call("hset", self.key("r", value), mapping=agents)
            self.call("expire", self.key("r", value), self.keep)

    def queue_sightings(self, rows):
        for i in range(0, len(rows), 1000):
            chunk = rows[i:i + 1000]
            sent = self.call("mget", [self.key("s", row[0]) for row in chunk])
            new = {row[0]: json.dumps(row[1:]) for row, done in zip(chunk, sent) if done is None}
            if new:
                self.call("hset", self.key("sightings"), mapping=new)

    def pending_sightings(self):
        return [(u, *json.loads(v)) for u, v in self.call("hgetall", self.key("sightings")).items()]

    def sightings_done(self, uuids):
        # marked before they leave the queue: a crash in between only sends them again
        self.pipeline([(self.key("s", u), "1", self.keep) for u in uuids])
        self.call("hdel", self.key("sightings"), *uuids)

    def purge(self, now, reported_days):
        """Redis expires the keys by itself."""


# ------------------------------------------------------------------------ MISP

class Misp:
    def __init__(self, cfg, http_client=None, hold=lambda: None):
        self.cfg = cfg
        self.hold = hold  # renews the lease: a long catch-up is many requests
        self.requests = 0
        self.http = http_client or Http(
            cfg["MISP_URL"], {"Authorization": cfg["MISP_API_KEY"],
                              "User-Agent": f"wazuh-misp/{__version__}"},
            cfg["MISP_CA"], cfg["MISP_TIMEOUT"], bool(cfg["MISP_TLS_VERIFY"]))

    def check(self):
        if not self.cfg["MISP_TLS_VERIFY"]:
            log.warning("MISP_TLS_VERIFY=0: anyone on the network path can read the MISP key and forge its answers. "
                        "For testing purposes only")
        version = str(self.http.request("GET", "/servers/getVersion")[0].get("version", ""))
        # 2.x ignores value_cidr instead of refusing it, and would return every IP it has
        if not version.split(".")[0].isdigit() or int(version.split(".")[0]) < 3:
            raise SystemExit(f"MISP 3.0 or later is required, found {version or 'unknown'}")
        return version

    def check_sightings(self):
        """The key must be allowed to add sightings, which a read-only key never is."""
        answer = self.http.request("GET", "/users/view/me")[0]
        if not (answer.get("Role") or {}).get("perm_sighting"):
            raise SystemExit("SIGHTINGS=1, but the MISP key cannot add sightings: see INSTALL.md, Sightings")

    def add_sightings(self, event, sightings):
        """False when the event is gone. MISP skips the uuids it has, so a repeated request is harmless."""
        self.hold()
        body = {"Sighting": [{"uuid": u, "attribute_uuid": a, "date_sighting": seen, "type": "0",
                              "source": self.cfg["SIGHTINGS_SOURCE"]} for u, a, seen in sightings]}
        try:
            self.http.request("POST", f"/sightings/bulkSaveSightings/{event}", body)
        except RemoteError as e:
            if e.status in (404, 405):  # 405 is MISP's answer for an event it cannot find
                return False
            raise
        return True

    def search(self, kind, values):
        body = {
            "returnFormat": "json", "type": MISP_TYPES[kind], "to_ids": 1,
            "value_cidr" if kind == IP else "value": values,
            "enforceWarninglist": self.cfg["WARNINGLISTS"], "includeEventTags": 1,
            "includeContext": 1, "limit": self.cfg["MISP_RESULT_LIMIT"], "page": 1,
        }
        if self.cfg["DECAY"] != "off":
            body["includeDecayScore"] = 1
        if self.cfg["DECAY"] == "exclude":
            body["excludeDecayed"] = 1
        if self.cfg["PUBLISHED_ONLY"]:
            body["published"] = 1
        tags = [t.strip() for t in self.cfg["EXCLUDE_TAGS"].split(",") if t.strip()]
        if tags:
            body["tags"] = {"NOT": tags}
        self.hold()
        self.requests += 1
        answer, headers = self.http.request("POST", "/attributes/restSearch", body)
        try:
            attributes = answer["response"]["Attribute"]
        except (KeyError, TypeError) as e:
            raise RemoteError("MISP: unexpected restSearch answer") from e
        read = len(attributes) + int(headers.get("X-Skipped-Elements-Count") or 0)
        limit = min(self.cfg["MISP_RESULT_LIMIT"],
                    int(headers.get("X-Result-Page-Limit") or self.cfg["MISP_RESULT_LIMIT"]))
        if read >= limit:
            # A cut answer would pass as "not in MISP" for some of the values
            if len(values) > 1:
                half = len(values) // 2
                return self.search(kind, values[:half]) + self.search(kind, values[half:])
            log.warning("MISP holds over %d attributes for %s: using the first ones", limit, values[0])
        return attributes

    def campaign_cves(self, events):
        """{event: CVEs it lists}. They describe the campaign, so they need no to_ids."""
        out = {e: [] for e in events}
        for i in range(0, len(events), self.cfg["MISP_BATCH"]):
            self.hold()
            self.requests += 1
            body = {"returnFormat": "json", "type": ["vulnerability"], "eventid": events[i:i + self.cfg["MISP_BATCH"]],
                    "limit": self.cfg["MISP_RESULT_LIMIT"], "page": 1}
            if self.cfg["PUBLISHED_ONLY"]:
                body["published"] = 1
            answer, _ = self.http.request("POST", "/attributes/restSearch", body)
            try:
                attributes = answer["response"]["Attribute"]
            except (KeyError, TypeError) as e:
                raise RemoteError("MISP: unexpected restSearch answer") from e
            for a in attributes:
                cve = str(a.get("value", "")).strip().upper()
                if CVE_RE.fullmatch(cve) and str(a.get("event_id")) in out:
                    out[str(a["event_id"])].append(cve)
        return out

    def lookup(self, kind, values):
        """{value: attributes} for all the values; those MISP does not know get []."""
        asks = {v: candidates(kind, v, self.cfg["PARENT_DOMAINS"]) for v in values}
        terms = sorted({c for cs in asks.values() for c in cs})
        index = {}
        for i in range(0, len(terms), self.cfg["MISP_BATCH"]):
            batch = terms[i:i + self.cfg["MISP_BATCH"]]
            attributes = self.search(kind, batch)
            if kind == IP:
                addresses = [ipaddress.ip_address(t) for t in batch]
                for a in attributes:
                    nets = attribute_networks(a, self.cfg["MIN_CIDR_V4"], self.cfg["MIN_CIDR_V6"])
                    for ip in addresses:
                        if any(ip in n for n in nets):
                            index.setdefault(str(ip), []).append(a)
            else:
                for a in attributes:
                    text = str(a.get("value", "")).lower()
                    for part in {text} if kind == URL else set(text.split("|")):
                        index.setdefault(part, []).append(a)
        out = {}
        for value, cs in asks.items():
            hits = {}
            for c in cs:
                for a in index.get(c, ()):
                    # a hostname only covers itself, a domain its subdomains too
                    if c == value or kind == URL or a.get("type") in ("domain", "domain|ip"):
                        hits[a["uuid"]] = slim(a)
            out[value] = sorted(hits.values(), key=lambda h: -h["timestamp"])[:self.cfg["MAX_ENRICHMENTS"]]
        return out


def slim(a):
    """What is kept of an attribute."""
    event = a.get("Event") or {}
    return {
        "uuid": a["uuid"], "value": a.get("value"), "type": a.get("type"),
        "timestamp": int(a.get("timestamp") or 0),
        "first_seen": a.get("first_seen"), "last_seen": a.get("last_seen"),
        "event_id": str(a.get("event_id") or event.get("id") or ""),
        "info": event.get("info"),
        "org": (event.get("Orgc") or {}).get("name"),
        # a type can have several decaying models: the most confident one counts
        "score": max((round(float(d["score"])) for d in a.get("decay_score") or []), default=None),
        "tags": sorted({t["name"] for t in a.get("Tag") or [] if t.get("name")}),
    }


# --------------------------------------------------------------------- indexer

class Indexer:
    def __init__(self, cfg, http_client=None):
        self.cfg = cfg
        token = b64encode(f"{cfg['INDEXER_USER']}:{cfg['INDEXER_PASSWORD']}".encode()).decode()
        self.http = http_client or Http(cfg["INDEXER_URL"], {"Authorization": f"Basic {token}"},
                                        cfg["INDEXER_CA"])

    def search(self, body):
        answer, _ = self.http.request(
            "POST", f"/{self.cfg['EVENTS_INDEX']}/_search?ignore_unavailable=true", body)
        return self.complete(answer)

    @staticmethod
    def complete(answer):
        if "error" in answer:
            raise RemoteError(f"indexer: {json.dumps(answer['error'])[:300]}", answer.get("status"))
        if answer.get("timed_out") or (answer.get("_shards") or {}).get("failed"):
            raise RemoteError("indexer: partial answer, the window will be read again")
        return answer

    def searches(self, bodies):
        """The answers to many searches, which the indexer runs side by side."""
        head, out = json.dumps({"index": self.cfg["EVENTS_INDEX"], "ignore_unavailable": True}), []
        batch, size = [], 0
        for n, body in enumerate(bodies, 1):
            batch += [head, json.dumps(body)]
            size += len(batch[-1])
            # the indexer takes 100 MB in a request
            if len(batch) == 100 or size > 20_000_000 or n == len(bodies):
                answer, _ = self.http.request("POST", "/_msearch", ("\n".join(batch) + "\n").encode())
                out += [self.complete(a) for a in answer["responses"]]
                batch, size = [], 0
        return out

    def mapped_fields(self):
        """Fields some event already has: mappings are filled on demand, so most are missing."""
        names = [f for fs in FIELDS.values() for f in fs]
        answer, _ = self.http.request(
            "GET", f"/{self.cfg['EVENTS_INDEX']}/_field_caps?ignore_unavailable=true&fields=" + ",".join(names))
        return {k: [f for f in fs if f in answer["fields"]] for k, fs in FIELDS.items()}

    @staticmethod
    def window(start, end):
        return {
            "filter": [{"range": {"@timestamp": {"gte": iso(start), "lt": iso(end)}}}],
            "must_not": [{"term": {"wazuh.integration.name": INTEGRATION}}],
        }

    MAX_BYTES = 40_000_000  # of distinct values held at once
    MAX_SPELLINGS = 10_000  # of one value: the indexer takes 65,536 terms in a query

    def distinct(self, fields, start, end):
        """{kind: {value: {raw values as indexed}}} seen in the window.

        Whoever can write a log can fill it with values: Crowded when they are too many.
        """
        held, full = 0, False
        out = {k: {} for k in fields}
        pending = {f: None for fs in fields.values() for f in fs}
        kind_of = {f: k for k, fs in fields.items() for f in fs}
        while pending:
            size = max(1, min(2000, 10000 // len(pending)))  # search.max_buckets
            aggs = {}
            for f, after in pending.items():
                composite = {"size": size, "sources": [{"v": {"terms": {"field": f}}}]}
                if after:
                    composite["after"] = after
                aggs[f] = {"composite": composite}
            answer = self.search({"size": 0, "track_total_hits": False,
                                  "query": {"bool": self.window(start, end)}, "aggs": aggs})
            for f, agg in (answer.get("aggregations") or {}).items():
                kind = kind_of[f]
                for bucket in agg["buckets"]:
                    raw = bucket["key"]["v"]
                    value = normalize(kind, raw)
                    if not value:
                        continue
                    raws = out[kind].setdefault(value, set())
                    if held > self.MAX_BYTES or len(raws) >= self.MAX_SPELLINGS:
                        if end - start > 1:
                            raise Crowded
                        full = True  # within one second: keep what fits
                        continue
                    if raw not in raws:
                        raws.add(raw)
                        held += len(raw) + 250
            pending = {f: agg["after_key"] for f, agg in (answer.get("aggregations") or {}).items()
                       if len(agg["buckets"]) >= size and agg.get("after_key") and held <= self.MAX_BYTES}
        if full:
            log.warning("too many values in the second from %s: some were not looked up", iso(start))
        return out

    def contexts(self):
        """The indicator types of ours with a rule in place. Without its rule an event would raise nothing."""
        try:
            answer, _ = self.http.request("POST", "/wazuh-threatintel-rules/_search", {
                "size": 100, "query": {"bool": {"filter": [
                    {"term": {"space.name": "custom"}},
                    {"term": {"document.logsource.product": RULES_INTEGRATION}}]}}})
        except RemoteError as e:
            if e.status in (403, 404):  # account made by an older install.sh, or no such index
                return set()
            raise
        found = (h["_source"]["document"]["detection"]["selection"] for h in answer["hits"]["hits"])
        return {selection[TYPE_FIELD] for selection in found if TYPE_FIELD in selection}

    def latest_per_agent(self, fields, values, start, end, contexts=()):
        """{value: [(agent, context, hit)]}: its newest event for each agent and context, for {value: raw values}.

        The hits have no content: most are reported already, and a value can be on every host.
        """
        names, bodies = sorted(values), []
        for value in names:
            raws = values[value]
            queries = {c: q for c, q in context_queries(raws).items() if c in contexts}
            split = {"filters": queries, "other_bucket_key": "-"} if queries else {"filters": {"-": {"match_all": {}}}}
            query = self.window(start, end)
            query["filter"].append({"bool": {"should": [{"terms": {f: sorted(raws)}} for f in fields],
                                             "minimum_should_match": 1}})
            bodies.append({
                "size": 0, "track_total_hits": False, "query": {"bool": query},
                "aggs": {"agent": {"terms": {"field": "wazuh.agent.id", "size": 10000, "missing": "-"},
                                   "aggs": {"context": {"filters": split, "aggs": {"last": {"top_hits": {
                                       "size": 1, "_source": False, "sort": [{"@timestamp": "desc"}],
                                       # as text: the number in "sort" is in the unit of the mapping
                                       "docvalue_fields": [{"field": "@timestamp", "format": "strict_date_time"}]}}}}}}}})
        return {value: [(b["key"], None if context == "-" else context, hit)
                        for b in (answer.get("aggregations") or {"agent": {"buckets": []}})["agent"]["buckets"]
                        for context, found in b["context"]["buckets"].items()
                        for hit in found["last"]["hits"]["hits"]]
                for value, answer in zip(names, self.searches(bodies))}

    def fetch(self, hits):
        """{id: the whole document} for these hits."""
        ids, out = sorted({h["_id"] for h in hits}), {}
        for i in range(0, len(ids), 500):
            answer = self.search({"size": 500, "query": {"ids": {"values": ids[i:i + 500]}}})
            out.update((h["_id"], h) for h in answer["hits"]["hits"])
        return out

    def history(self, fields, values, start, end):
        """{value: first and last time, number of events and hosts} since start, for {value: raw values}."""
        out, names = {}, sorted(values)
        for i in range(0, len(names), 100):
            chunk = names[i:i + 100]
            queries = {v: {"bool": {"minimum_should_match": 1, "should": [
                {"terms": {f: sorted(values[v])[:100]}} for f in fields]}} for v in chunk}
            query = self.window(start, end)
            query["filter"].append({"bool": {"minimum_should_match": 1, "should": list(queries.values())}})
            answer = self.search({"size": 0, "track_total_hits": False, "query": {"bool": query}, "aggs": {
                "value": {"filters": {"filters": queries}, "aggs": {
                    "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}},
                    "hosts": {"terms": {"field": "wazuh.agent.name", "size": 50}}}}}})
            for v, b in (answer.get("aggregations") or {"value": {"buckets": {}}})["value"]["buckets"].items():
                if b["doc_count"]:
                    out[v] = {"first_seen": iso(b["first"]["value"] / 1000), "last_seen": iso(b["last"]["value"] / 1000),
                              "sightings": b["doc_count"], "hosts": [h["key"] for h in b["hosts"]["buckets"]]}
        return out

    def reported_since(self, references, start):
        """The matches already written for these MISP events."""
        answer = self.search({"size": 1000, "_source": ["wazuh.threat.enrichments", "wazuh.agent.name"],
                              "sort": [{"@timestamp": "desc"}], "query": {"bool": {"filter": [
                                  {"term": {"wazuh.integration.name": INTEGRATION}},
                                  {"terms": {"wazuh.threat.enrichments.indicator.reference": sorted(references)}},
                                  {"range": {"@timestamp": {"gte": iso(start)}}}]}}})
        return [h["_source"] for h in answer["hits"]["hits"]]

    def file_hashes(self, field):
        """Pages of the distinct hashes in Wazuh's file inventory; none if this account cannot read it."""
        after = None
        while True:
            composite = {"size": 5000, "sources": [{"v": {"terms": {"field": field}}}]}
            if after:
                composite["after"] = after
            try:
                answer, _ = self.http.request("POST", f"/{FILES_INDEX}/_search", {
                    "size": 0, "track_total_hits": False, "aggs": {"v": {"composite": composite}}})
            except RemoteError as e:
                if e.status in (403, 404):
                    return
                raise
            found = (answer.get("aggregations") or {"v": {"buckets": []}})["v"]
            yield [b["key"]["v"] for b in found["buckets"]]
            after = found.get("after_key")
            if len(found["buckets"]) < 5000 or not after:
                return

    def files(self, field, raw):
        """{agent: a few of its files with this hash}"""
        return self.states(FILES_INDEX, {"filter": [{"term": {field: raw}}]},
                           ["file", "wazuh.agent", "wazuh.cluster", "state.modified_at"], 5)

    def states(self, index, query, field, top_hits):
        """{agent: some documents} from an inventory of Wazuh; nothing if this account cannot read it."""
        try:
            answer, _ = self.http.request("POST", f"/{index}/_search", {
                "size": 0, "track_total_hits": False, "query": {"bool": query},
                "aggs": {"agent": {"terms": {"field": "wazuh.agent.id", "size": 10000},
                                   "aggs": {"last": {"top_hits": {"size": top_hits, "_source": field}}}}}})
        except RemoteError as e:
            if e.status in (403, 404):
                return {}
            raise
        return {b["key"]: b["last"]["hits"]["hits"]
                for b in (answer.get("aggregations") or {"agent": {"buckets": []}})["agent"]["buckets"]}

    def vulnerabilities(self, agents, cves):
        """{agent: [vulnerability]}: which of these CVEs Wazuh found on these agents."""
        return {a: [d["_source"]["vulnerability"] for d in docs] for a, docs in self.states(
            "wazuh-states-vulnerabilities*", {"filter": [
                {"terms": {"wazuh.agent.id": sorted(agents)}}, {"terms": {"vulnerability.id": sorted(cves)}}]},
            ["vulnerability.id", "vulnerability.severity"], 100).items()}

    def failed_checks(self, agents, techniques):
        """{agent: [check]}: the SCA checks they fail, among those about these ATT&CK techniques."""
        return {a: [d["_source"]["check"] for d in docs] for a, docs in self.states(
            "wazuh-states-sca*", {"filter": [
                {"terms": {"wazuh.agent.id": sorted(agents)}}, {"term": {"check.result": "Failed"}},
                {"bool": {"minimum_should_match": 1, "should": [
                    {"terms": {f"check.mitre.{k}.id": sorted(techniques)}} for k in ("technique", "subtechnique")]}}]},
            ["check.id", "check.name", "check.mitre"], 100).items()}

    def create(self, docs):
        """Index the documents. Ids are deterministic, so a repeated write is harmless.

        Returns {id: reason} of those that the indexer will never take, for what they hold.
        """
        refused = {}
        for i in range(0, len(docs), 500):
            lines = []
            for doc_id, doc in docs[i:i + 500]:
                lines += [json.dumps({"create": {"_id": doc_id}}), json.dumps(doc)]
            answer, _ = self.http.request("POST", f"/{self.cfg['OUTPUT_INDEX']}/_bulk",
                                          ("\n".join(lines) + "\n").encode())
            bad = [it["create"] for it in answer["items"] if it["create"]["status"] not in (200, 201, 409)]
            refused.update((it["_id"], json.dumps(it["error"])[:400]) for it in bad if it["status"] == 400)
            bad = [it for it in bad if it["status"] != 400]
            if bad:
                raise RemoteError(f"indexer: {len(bad)} events refused: {json.dumps(bad[0])[:400]}")
        return refused


# -------------------------------------------------------------------- contexts

TYPE_FIELD = "wazuh.threat.enrichments.indicator.type"


def context_queries(raws):
    """{context: query that recognizes it}, for events holding one of these addresses."""
    def remote_in(*fields):
        return {"bool": {"should": [{"terms": {f: sorted(raws)}} for f in fields], "minimum_should_match": 1}}

    came_from, went_to = remote_in("source.ip", "client.ip"), remote_in("destination.ip", "server.ip")
    # Inventories list a client of our web server as a destination too: without a direction, the ports tell
    opened_here = {"bool": {"minimum_should_match": 1, "should": [
        {"terms": {"network.direction": ["egress", "outbound"]}},
        {"bool": {"must_not": [{"exists": {"field": "network.direction"}}],
                  "filter": [{"range": {"source.port": {"gte": EPHEMERAL}}},
                             {"range": {"destination.port": {"lt": EPHEMERAL}}}]}}]}}
    refused = {"bool": {"minimum_should_match": 1, "should": [
        {"term": {"event.outcome": "failure"}}, {"term": {"event.type": "denied"}}]}}
    return {
        "connection_login": {"bool": {"filter": [came_from, {"term": {"event.category": "authentication"}},
                                                 {"term": {"event.outcome": "success"}}]}},
        "connection_outbound": {"bool": {"filter": [went_to, opened_here]}},
        "connection_failed": {"bool": {"filter": [came_from, refused]}},
    }


def apply_rules(http_client):
    """Create or update our rules, and the detector that runs them.

    They go through the draft and test spaces to the custom one. Promotion takes along whatever
    waits there, so it stops if that is someone else's work. Needs an indexer administrator.
    """
    content, detectors = "/_plugins/_content_manager", "/_plugins/_security_analytics/detectors"

    def call(method, path, body=None):
        return http_client.request(method, path, body)[0]

    def draft(kind, field, key):
        """{key(document): id} of what is ours in the draft space."""
        call("POST", f"/wazuh-threatintel-{kind}/_refresh")
        hits = call("POST", f"/wazuh-threatintel-{kind}/_search", {"size": 100, "query": {"bool": {"filter": [
            {"term": {"space.name": "draft"}}, {"term": {field: RULES_INTEGRATION}}]}}})["hits"]["hits"]
        return {key(h["_source"]["document"]): h["_source"]["document"]["id"] for h in hits}

    def meta(title, description):
        return {"title": title, "description": description, "author": "wazuh-misp", "documentation": "", "supports": [],
                "references": ["https://github.com/bluenetita/wazuh-misp-scalable"]}

    integrations = draft("integrations", "document.metadata.title", lambda d: d["metadata"]["title"])
    rules = draft("rules", "document.logsource.product", lambda d: next(iter(d["detection"]["selection"].values())))
    ours = {*integrations.values(), *rules.values()}
    for space in ("draft", "test"):
        changes = call("GET", f"{content}/promote?space={space}")["changes"]
        if any(c["id"] not in ours for kind, found in changes.items() if kind != "policy" for c in found):
            raise RemoteError(f"the {space} space has other changes waiting: promote or discard them, then run this again")

    integration = integrations.get(RULES_INTEGRATION) or call("POST", f"{content}/integrations", {"resource": {
        "metadata": meta(RULES_INTEGRATION, "Levels for the addresses found in MISP, and the health of wazuh-misp."), "category": "security",
        "enabled": True}})["message"]
    wanted = [(TYPE_FIELD, context, *rule) for context, rule in (CONTEXT_RULES | EXTRA_RULES).items()]
    wanted += [("event.action", STALLED, *HEALTH_RULE), ("event.action", CAMPAIGN, *CAMPAIGN_RULE)]
    for field, value, level, title, description in wanted:
        rule = {"metadata": meta(title, description), "enabled": True, "status": "experimental", "level": level,
                "logsource": {"product": RULES_INTEGRATION, "service": RULES_INTEGRATION},
                "detection": {"condition": "selection", "selection": {field: value}}}
        if value in rules:
            call("PUT", f"{content}/rules/{rules[value]}", {"resource": {**rule, "id": rules[value]}})
        else:
            rules[value] = call("POST", f"{content}/rules", {"integration": integration, "resource": rule})["message"]
    for space in ("draft", "test"):
        changes = call("GET", f"{content}/promote?space={space}")["changes"]
        if any(changes.values()):
            call("POST", f"{content}/promote", {"space": space, "changes": changes})

    detector = {"type": "detector", "name": RULES_INTEGRATION, "detector_type": RULES_INTEGRATION, "enabled": True,
                "source": "custom", "schedule": {"period": {"interval": 1, "unit": "MINUTES"}}, "triggers": [],
                "threat_intel_enabled": False, "inputs": [{"detector_input": {
                    "description": "Events written by wazuh-misp", "indices": [DEFAULTS["OUTPUT_INDEX"]],
                    "custom_rules": [{"id": i} for i in rules.values()], "pre_packaged_rules": []}}]}
    found = [h["_id"] for h in call("POST", f"{detectors}/_search", {"size": 1000})["hits"]["hits"]
             if h["_source"]["name"] == RULES_INTEGRATION]
    call("PUT" if found else "POST", "/".join([detectors, *found]), detector)


# ------------------------------------------------------------------------ mode

def native_enrichments(current, mode):
    """The policy's enrichment list for a mode. Anything that is not an IoC lookup (geo) stays."""
    if mode == "replace":
        return [e for e in current if e not in NATIVE_IOC]
    return current + [e for e in NATIVE_IOC if e not in current]


def apply_mode(http_client, mode):
    """Turn Wazuh's own IoC lookups off (replace) or back on (enrich).

    Uses the policy API, whose changes outlive the CTI content updates. Needs an indexer
    administrator, which the service itself never is. Returns (before, after).
    """
    answer, _ = http_client.request("POST", "/wazuh-threatintel-policies/_search",
                                    {"query": {"term": {"space.name": "standard"}}})
    hits = answer["hits"]["hits"]
    if len(hits) != 1:
        raise RemoteError(f"expected one standard policy, found {len(hits)}")
    policy = hits[0]["_source"]["document"]
    before = policy.get("enrichments") or []
    after = native_enrichments(before, mode)
    if after != before:
        keep = ("enabled", "index_unclassified_events", "index_discarded_events")
        http_client.request("PUT", "/_plugins/_content_manager/policy/standard",
                            {"resource": {**{k: policy[k] for k in keep}, "enrichments": after}})
    return before, after


# -------------------------------------------------------------------- pipeline

def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_time(text):
    text = re.sub(r"(\.\d{1,6})\d*", r"\1", str(text)).replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()


def iso_or_none(ts):
    """A time of MISP, which takes any from a feed."""
    try:
        return iso(ts if isinstance(ts, (int, float)) else parse_time(ts))
    except (ValueError, OverflowError, OSError):
        return None


def attack_context(tags):
    """Techniques, groups and software named by galaxy tags, in Wazuh's wazuh.threat form."""
    found = {"technique": {}, "group": {}, "software": {}}
    for tag in tags:
        m = GALAXY_RE.fullmatch(tag)
        if not m:
            continue
        galaxy, name, ref = m[1].lower(), m[2], (m[3] or "").upper()
        if ref.startswith("T"):
            parent, _, sub = ref.partition(".")
            entry = found["technique"].setdefault(parent, {"id": parent})
            if sub:
                subs = entry.setdefault("subtechnique", [])
                if ref not in [x["id"] for x in subs]:
                    subs.append({"id": ref, "name": name})
            else:
                entry["name"] = name
        elif galaxy in GROUP_GALAXIES or galaxy in SOFTWARE_GALAXIES:
            entry = found["group" if galaxy in GROUP_GALAXIES else "software"].setdefault(name.lower(), {"name": name})
            if ref:
                entry["id"] = ref
    return {k: list(v.values()) for k, v in found.items() if v}


def techniques_of(attributes):
    """ATT&CK ids in the tags, each as precise as MISP has it."""
    found = (GALAXY_RE.fullmatch(t) for a in attributes for t in a["tags"])
    return {m[3].upper() for m in found if m and m[3] and m[3].upper().startswith("T")}


def relevant_checks(checks, techniques, limit=5):
    """The checks most about these techniques: CIS lists a dozen for some, which then say little."""
    def share(check):
        ids = {i for k in ("technique", "subtechnique") for i in dig(check, f"mitre.{k}.id")}
        return len(ids & techniques) / len(ids) if ids else 0
    ranked = sorted((c for c in checks if share(c)), key=lambda c: (-share(c), c["name"]))
    return ranked[:limit]


def add_exposure(doc, vulnerabilities, checks):
    """What the campaign would find on this host, in Wazuh's own fields unless the event uses them."""
    if vulnerabilities and "vulnerability" not in doc:
        severity = {v["id"]: v.get("severity") for v in vulnerabilities}
        ids = sorted(severity)
        doc["vulnerability"] = {"id": ids, "severity": sorted({severity[i] for i in ids if severity[i]})}
    if checks and "check" not in doc:
        doc["check"] = {"id": [c["id"] for c in checks], "name": [c["name"] for c in checks], "result": "Failed"}


def indicator(kind, value, a, misp_url):
    out = {
        # "connection" is the type Wazuh's detector knows for network addresses
        "type": {IP: "connection", DOMAIN: "url_domain", URL: "url_full", **EXTRA_TYPES}.get(kind) or HASH_TYPES[len(value)],
        "name": a["value"], "id": a["uuid"], "provider": INTEGRATION,
        "reference": f"{misp_url.rstrip('/')}/events/view/{a['event_id']}",
        "tags": a["tags"] + [f"misp-event:{a['event_id']}", f"misp-type:{a['type']}"],
    }
    if a["score"] is not None:
        out["confidence"] = str(a["score"])
    software = attack_context(a["tags"]).get("software")
    if software:
        out["software"] = {"name": [x["name"] for x in software]}
    if a["info"]:
        out["description"] = a["info"]
    if a["org"]:
        out["feed"] = {"name": a["org"]}
    for field, when in (("modified_at", a["timestamp"]), ("first_seen", a["first_seen"]), ("last_seen", a["last_seen"])):
        if when and iso_or_none(when):
            out[field] = iso_or_none(when)
    for tag in a["tags"]:
        if tag.lower().startswith("tlp:"):
            out["marking"] = {"tlp": tag[4:].upper()}
    return out


def build_event(kind, found, hit, fields, misp_url, now, context=None):
    """The original event, with what MISP knows where Wazuh puts its own enrichments.

    found: [(value, attributes)], more than one for the hashes of one file.
    """
    source, value = hit["_source"], found[0][0]
    doc = json.loads(json.dumps(source))
    doc["@timestamp"] = iso(now)
    doc.setdefault("event", {})["kind"] = "enrichment"
    origin = doc["event"].get("id") or (dig(source, "wazuh.event.id") or [hit["_id"]])[0]
    doc["event"]["id"] = origin
    wazuh = doc.setdefault("wazuh", {})
    doc_id = hashlib.sha256(f"{hit['_id']}|{kind}|{value}".encode()).hexdigest()[:40]
    wazuh["event"] = {"id": str(uuid.uuid5(uuid.NAMESPACE_OID, doc_id))}
    wazuh["integration"] = {**wazuh.get("integration", {}), "name": INTEGRATION, "category": "security"}
    enrichments = []
    for v, attributes in found:
        field, raw = next(((f, x) for f in fields for x in dig(source, f) if normalize(kind, x) == v), (fields[0], v))
        matched = {"field": field, "atomic": str(raw), "id": hit["_id"], "index": hit["_index"],
                   "occurred": source["@timestamp"], "type": "indicator_match_rule"}
        enrichments += [{"indicator": indicator(kind, v, a, misp_url), "matched": matched} for a in attributes]
    threat = dict(wazuh.get("threat") or {})
    for key, entries in attack_context([t for _, attributes in found for a in attributes for t in a["tags"]]).items():
        known = threat.get(key) or []
        threat[key] = (known if isinstance(known, list) else [known]) + entries
    if "technique" in threat:
        threat.setdefault("framework", "MITRE ATT&CK")
    threat["enrichments"] = enrichments
    if context:
        for enrichment in threat["enrichments"]:
            enrichment["indicator"]["type"] = context
    wazuh["threat"] = threat
    return doc_id, doc


def bare(hit):
    """A hit with only when and where: what is left when the rest of the event cannot be copied."""
    source = hit["_source"]
    agent = (dig(source, "wazuh.agent") or [{}])[0]
    return {**hit, "_source": {"@timestamp": source["@timestamp"], "wazuh": {"agent": agent}}}


def add_history(doc, value, seen):
    """What this network saw of the value, beside what MISP says of it."""
    doc["wazuh"]["threat"]["indicator"] = {
        "name": value, "provider": "wazuh", **{k: v for k, v in seen.items() if k != "hosts"}}
    related = doc.setdefault("related", {})
    hosts = related.get("hosts") or []
    related["hosts"] = sorted({*(hosts if isinstance(hosts, list) else [hosts]), *seen["hosts"]})


def file_event(files, reason):
    """One host's copies of a file in the inventory, in the form of an event."""
    files = sorted(files, key=lambda f: f["_id"])
    source, paths = files[0]["_source"], sorted({f["_source"]["file"]["path"] for f in files})
    return {"_id": files[0]["_id"], "_index": files[0]["_index"], "_source": {
        "@timestamp": (source.get("state") or {}).get("modified_at") or iso(0),
        "file": {**{k: source["file"][k] for k in FILE_FIELDS if k in source["file"]},
                 "path": paths if len(paths) > 1 else paths[0]},
        "event": {"action": "file-present", "category": ["file"], "dataset": "wazuh.fim", "reason": reason},
        "wazuh": {k: source["wazuh"][k] for k in ("agent", "cluster") if k in source["wazuh"]}}}


def campaigns(docs, earlier, now):
    """An event for each MISP event with different IoCs in different places of these matches."""
    clues = {}
    for doc in [*docs, *earlier]:
        for e in doc["wazuh"]["threat"]["enrichments"]:
            i = e["indicator"]
            if i["type"] in STRONG:
                clues.setdefault(i["reference"], []).append(
                    (str(e["matched"]["atomic"]).lower(), e["matched"]["id"], doc, i.get("description")))
    fresh = {e["indicator"]["reference"] for doc in docs for e in doc["wazuh"]["threat"]["enrichments"]}
    out = []
    for reference, found in clues.items():
        # a name and its address in one log line are one clue, and so is the same value seen twice
        if reference not in fresh or len({c[0] for c in found}) < 2 or len({c[1] for c in found}) < 2:
            continue
        iocs = sorted({c[0] for c in found})
        hosts = sorted({n for c in found for n in dig(c[2], "wazuh.agent.name")})
        reason = f"{len(iocs)} IoCs of the same MISP event on {len(hosts)} hosts: {found[0][3] or reference}"
        doc_id = hashlib.sha256(f"{CAMPAIGN}|{reference}|{iso(now)[:10]}".encode()).hexdigest()[:40]
        out.append((doc_id, {
            "@timestamp": iso(now), "message": f"wazuh-misp: {reason}",
            "event": {"id": doc_id, "kind": "event", "action": CAMPAIGN, "reason": reason, "reference": reference},
            "related": {"hosts": hosts},
            "wazuh": {"event": {"id": str(uuid.uuid5(uuid.NAMESPACE_OID, doc_id))},
                      "agent": found[0][2]["wazuh"].get("agent", {}),
                      "integration": {"name": INTEGRATION, "category": "security"},
                      "threat": {"indicator": {"name": iocs[:50], "provider": INTEGRATION, "reference": reference}}}}))
    return out


def sighting(attribute, occurred, source):
    """(uuid, event, attribute, seen): one a day for an attribute, as the uuid is made from the day."""
    day = iso(occurred)[:10]
    return (str(uuid.uuid5(uuid.NAMESPACE_OID, f"wazuh-misp|{source}|{attribute['uuid']}|{day}")),
            attribute["event_id"], attribute["uuid"], int(occurred))


class Service:
    PART = 2000  # values, or matches, handled at once
    SIGHTING_EVENTS = 50  # MISP events written in one round, so that polls stay short

    def __init__(self, cfg, state, indexer, misp, clock=time.time):
        self.cfg, self.state, self.indexer, self.misp, self.clock = cfg, state, indexer, misp, clock
        misp.hold = state.hold
        self.sightings_at = self.sightings_failures = self.polled = self.purged = 0
        self.ignored = tuple(d.strip().lower().strip(".") for d in cfg["IGNORE_DOMAINS"].split(",") if d.strip())

    def ignore(self, kind, value):
        if kind == URL:
            value = urlsplit(value).hostname
        return kind in (DOMAIN, URL) and any(value == d or value.endswith("." + d) for d in self.ignored)

    def process(self, start, end, between=lambda: None):
        """Look up and report one time window. Any RemoteError leaves it to be read again.

        A window with too many values is read in halves, with a call to between in the middle.
        """
        t0, asked0 = time.monotonic(), self.misp.requests
        self.state.hold()
        now = self.clock()
        stats = {"values": 0, "asked": 0, "matched": 0, "events": 0}
        fields = {k: fs for k, fs in self.indexer.mapped_fields().items() if fs}
        matches, seen_in_misp, contexts = [], [], None
        if EXTRA_TYPES.keys() & fields.keys():
            contexts = self.indexer.contexts()
            fields = {k: fs for k, fs in fields.items() if EXTRA_TYPES.get(k, "") in contexts or k not in EXTRA_TYPES}
        try:
            distinct = self.indexer.distinct(fields, start, end)
        except Crowded:
            distinct = None
        if distinct is None:  # out of the except, which would keep what was read until now in memory
            middle = (start + end) / 2
            first = self.process(start, middle, between)
            between()
            second = self.process(middle, end, between)
            return {k: first[k] + second[k] for k in first}

        def flush():
            stats["events"] += self.report(matches, fields, now, contexts or ())
            self.state.queue_sightings(seen_in_misp)
            matches.clear()
            seen_in_misp.clear()

        for kind, seen in distinct.items():
            names = [v for v in seen if not self.ignore(kind, v)]
            stats["values"] += len(names)
            # in parts, as a flood of known values must not fill the memory either
            for i in range(0, len(names), self.PART):
                part = names[i:i + self.PART]
                answers = self.state.cached(kind, part, now)
                missing = [v for v in part if v not in answers]
                if missing:
                    fresh = self.misp.lookup(kind, missing)
                    self.state.store(kind, fresh, now + self.cfg["CACHE_TTL_SECONDS"])
                    answers.update(fresh)
                stats["asked"] += len(missing)
                known = {v: attributes for v, attributes in answers.items() if attributes}
                if not known:
                    continue
                stats["matched"] += len(known)
                if kind == IP and contexts is None:
                    contexts = self.indexer.contexts()
                latest = self.indexer.latest_per_agent(
                    fields[kind], {v: seen[v] for v in known}, start, end, contexts if kind == IP else ())
                for value, attributes in known.items():
                    reported_at = self.state.last_reported(value)
                    for agent, context, hit in latest[value]:
                        occurred = parse_time(hit["fields"]["@timestamp"][0])
                        if self.cfg["SIGHTINGS"]:
                            seen_in_misp += [sighting(a, occurred, self.cfg["SIGHTINGS_SOURCE"]) for a in attributes]
                        # each context on its own: a scan must not silence the login that follows it
                        who = f"{agent} {context}" if context else agent
                        last = reported_at.get(who)
                        if last is not None and occurred < last + max(1, self.cfg["SUPPRESS_SECONDS"]):
                            continue
                        matches.append((kind, value, attributes, hit, context, agent, seen[value], (value, who, occurred)))
                    if len(matches) >= self.PART:
                        flush()
        flush()
        stats["misp_requests"] = self.misp.requests - asked0
        stats["ms"] = round((time.monotonic() - t0) * 1000)
        return stats

    def report(self, matches, fields, now, contexts):
        """Write the matches found, some at a time: whole events can be large."""
        written = 0
        for i in range(0, len(matches), 500):
            part = matches[i:i + 500]
            whole = self.indexer.fetch([m[3] for m in part])
            found = [(*m[:3], whole[m[3]["_id"]], *m[4:7]) for m in part if m[3]["_id"] in whole]
            written += self.write(found, [m[7] for m in part], fields, now, contexts)
        return written

    def write(self, matches, reported, fields, now, contexts=(), history=None):
        """Write the matches, with all there is to say about them. Returns how many events."""
        merged = {}
        for kind, value, attributes, hit, context, agent, raws in matches:
            # the hashes of a file are one thing to report, not three
            key = (kind, hit["_id"], context) if kind == HASH else (kind, hit["_id"], context, value)
            merged.setdefault(key, (kind, hit, context, agent, []))[4].append((value, attributes, raws))
        exposed = self.exposure([([a for _, attributes, _ in found for a in attributes], agent)
                                 for _, _, _, agent, found in merged.values()], now)
        if history is None:
            history, since = {}, now - max(1, self.cfg["RETRO_DAYS"]) * 86400
            for kind in {m[0] for m in matches}:
                history.update(self.indexer.history(
                    fields[kind], {m[1]: m[6] for m in matches if m[0] == kind}, since, now + 1))
        docs, spare = [], {}
        for (kind, hit, context, _, found), (vulnerabilities, checks) in zip(merged.values(), exposed):
            if kind == IP and vulnerabilities and "connection_exposed" in contexts:
                context = "connection_exposed"
            def build(hit, kind=kind, found=found, context=context):
                return build_event(kind, [f[:2] for f in found], hit, fields[kind], self.cfg["MISP_URL"], now, context)
            try:
                doc_id, doc = build(hit)
                add_exposure(doc, vulnerabilities, checks)
                if found[0][0] in history:
                    add_history(doc, found[0][0], history[found[0][0]])
            except (TypeError, ValueError, KeyError, AttributeError) as e:
                log.warning("event %s has an unexpected form (%s): reported without its details", hit["_id"], type(e).__name__)
                doc_id, doc = build(bare(hit))
            docs.append((doc_id, doc))
            spare[doc_id] = lambda hit=hit, build=build: build(bare(hit))
        references = {e["indicator"]["reference"] for _, d in docs for e in d["wazuh"]["threat"]["enrichments"]}
        earlier = self.indexer.reported_since(references, now - 86400)
        refused = self.indexer.create(docs + campaigns([d for _, d in docs], earlier, now))
        if refused:
            log.warning("%d events refused, written without their details: %s", len(refused), next(iter(refused.values())))
            refused = self.indexer.create([spare[i]() for i in refused if i in spare])
            if refused:  # not for what an event holds, then
                raise RemoteError(f"indexer: {len(refused)} events refused: {next(iter(refused.values()))}")
        self.state.report(reported)
        return len(docs)

    def inventory(self, stop=lambda: False, between=lambda: None):
        """Look up the files that are on the hosts now: one that was there before its IoC raises no event."""
        now, asked, matches, reported, history = self.clock(), 0, [], [], {}
        for field in FILE_HASHES:
            for page in self.indexer.file_hashes(field):
                if stop():
                    return 0
                raws = {normalize(HASH, v): v for v in page if normalize(HASH, v)}
                asked += len(raws)
                for value, attributes in self.misp.lookup(HASH, list(raws)).items():
                    if not attributes:
                        continue
                    hosts = self.indexer.files(field, raws[value])
                    new = sorted(hosts.keys() - self.state.last_reported(value).keys())
                    if not new:
                        continue
                    # one event for a file, however many hosts have it
                    names = sorted({n for files in hosts.values() for n in dig(files[0]["_source"], "wazuh.agent.name")})
                    history[value] = {"sightings": len(hosts), "hosts": names[:50]}
                    hit = file_event(hosts[new[0]], f"hosts that have this file: {len(hosts)}")
                    matches.append((HASH, value, attributes, hit, None, new[0], {value}))
                    reported += [(value, agent, now) for agent in new]
                between()
        events = self.write(matches, reported, {HASH: FILE_HASHES}, now, history=history) if matches else 0
        log.info("inventory %s", json.dumps({"hashes": asked, "matched": len(matches), "events": events}))
        return events

    def exposure(self, matches, now):
        """[(vulnerabilities, checks)] of each match: what its campaigns use that its host is open to."""
        events = sorted({a["event_id"] for attributes, _ in matches for a in attributes})
        cves = self.state.cached("campaign", events, now)
        missing = [e for e in events if e not in cves]
        if missing:
            fresh = self.misp.campaign_cves(missing)
            self.state.store("campaign", fresh, now + self.cfg["CACHE_TTL_SECONDS"])
            cves.update(fresh)
        wanted = [({c for a in attributes for c in cves[a["event_id"]]}, techniques_of(attributes), agent)
                  for attributes, agent in matches]
        with_cves = {agent for c, _, agent in wanted if c}
        with_techniques = {agent for _, t, agent in wanted if t}
        found = self.indexer.vulnerabilities(with_cves, set().union(*(c for c, _, _ in wanted))) if with_cves else {}
        failed = (self.indexer.failed_checks(with_techniques, set().union(*(t for _, t, _ in wanted)))
                  if with_techniques else {})
        return [([v for v in found.get(agent, ()) if v["id"] in c], relevant_checks(failed.get(agent, ()), t))
                for c, t, agent in wanted]

    def send_sightings(self):
        """Tell MISP which of its IoCs were seen. A failure never delays the lookups."""
        if not self.cfg["SIGHTINGS"] or self.clock() < self.sightings_at:
            return
        by_event = {}
        for u, event, attribute, seen in self.state.pending_sightings():
            by_event.setdefault(event, []).append((u, attribute, seen))
        sent = gone = 0
        try:
            for event, rows in list(by_event.items())[:self.SIGHTING_EVENTS]:
                for i in range(0, len(rows), 500):
                    chunk = rows[i:i + 500]
                    if self.misp.add_sightings(event, chunk):
                        sent += len(chunk)
                    else:
                        gone += len(chunk)
                    self.state.sightings_done([row[0] for row in chunk])
            self.sightings_failures = 0
        except RemoteError as e:
            self.sightings_failures += 1
            delay = min(3600, 60 * 2 ** min(self.sightings_failures - 1, 6))
            self.sightings_at = self.clock() + delay
            log.error("sightings: %s; trying again in %ds, they stay queued", e, delay)
        if sent or gone:
            log.info("sightings %s", json.dumps({"sent": sent, "event_gone": gone}))

    def poll(self):
        """Process the events since the last poll; True when there is more to catch up."""
        self.state.hold()
        now = self.clock()
        oldest = now - self.cfg["MAX_CATCHUP_HOURS"] * 3600
        cursor = self.state.get("cursor", now - self.cfg["OVERLAP_SECONDS"])
        if cursor < oldest:
            log.warning("events between %s and %s are skipped (MAX_CATCHUP_HOURS)", iso(cursor), iso(oldest))
            cursor = oldest
        # events become searchable late: the overlap reads the recent past again
        start = cursor - self.cfg["OVERLAP_SECONDS"]
        end = min(now, start + self.cfg["MAX_WINDOW_SECONDS"])
        stats = self.process(start, end)
        self.state.set("cursor", end)
        self.polled = time.monotonic()
        if self.polled - self.purged >= 3600 or not self.purged:
            self.state.purge(now, max(self.cfg["RETRO_DAYS"], 1) + 30)
            self.purged = self.polled
        log.log(logging.INFO if stats["asked"] or stats["events"] else logging.DEBUG,
                "poll %s", json.dumps(stats))
        return end < now

    def keep_up(self):
        """Poll when it is time, in the middle of a long job."""
        if time.monotonic() - self.polled >= self.cfg["POLL_SECONDS"]:
            self.poll()

    def retro(self, days, stop=lambda: False, between=lambda: None, resume=False):
        """Check past events again, newest first: finds IoCs that reached MISP after the event.

        With resume it goes on from where it was interrupted, by an error or a restart. The caller sets
        retro_at to 0 when the whole daily job is done.
        """
        now = self.clock()
        oldest, total = now - days * 86400, {}
        end = (resume and self.state.get("retro_at")) or now
        while end > oldest:
            if stop():
                return total
            start = max(oldest, end - self.cfg["MAX_WINDOW_SECONDS"])
            for k, v in self.process(start, end, between).items():
                total[k] = total.get(k, 0) + v
            end = start
            if resume:
                self.state.set("retro_at", end)
            between()
        log.info("retro %s", json.dumps({"days": days, **total}))
        return total

    def run(self, stop):
        failures, leading = 0, None
        while not stop.is_set():
            try:
                behind = self.poll()
                if not leading and isinstance(self.state, RedisState):
                    log.info("active instance")
                leading = True
                self.send_sightings()
                due = self.state.get("retro", 0) + self.cfg["RETRO_INTERVAL_HOURS"] * 3600
                if self.cfg["RETRO_DAYS"] and not behind and self.clock() >= due:
                    self.retro(self.cfg["RETRO_DAYS"], stop.is_set, self.keep_up, resume=True)
                    self.inventory(stop.is_set, self.keep_up)
                    if not stop.is_set():
                        self.state.set("retro", self.clock())
                        self.state.set("retro_at", 0)
                if failures:
                    log.info("recovered after %d failed attempts", failures)
                failures, delay = 0, 0 if behind else self.cfg["POLL_SECONDS"]
            except NotLeader as e:
                if leading is not False:
                    log.info("standing by, %s is active", e)
                leading, delay = False, self.cfg["POLL_SECONDS"]
            except RemoteError as e:
                failures += 1
                delay = min(300, self.cfg["POLL_SECONDS"] * 2 ** min(failures - 1, 6))
                log.error("%s; trying again in %ds, nothing is lost", e, delay)
            stop.wait(delay)
        try:
            self.state.release()  # the other instance takes over at once
        except RemoteError as e:
            log.warning("%s", e)


# ---------------------------------------------------------------- health, report

def check_health(cfg, state, indexer, now):
    """None if events are being checked, else the problem, also written as an event for Wazuh.

    Runs apart from the service, which cannot tell that it is stopped. The id of the event comes
    from the cursor, so an outage is reported once, by however many instances there are.
    """
    cursor = state.get("cursor")
    if not cfg["HEALTH_MINUTES"] or cursor is not None and now - cursor <= cfg["HEALTH_MINUTES"] * 60:
        return None
    problem = f"no events checked since {iso(cursor)}" if cursor is not None else "no events checked yet"
    doc_id = hashlib.sha256(f"{STALLED}|{cursor}".encode()).hexdigest()[:40]
    indexer.create([(doc_id, {
        "@timestamp": iso(now), "message": f"wazuh-misp: {problem}",
        "event": {"id": doc_id, "kind": "event", "action": STALLED, "reason": problem, "outcome": "failure"},
        "host": {"hostname": socket.gethostname()},
        "wazuh": {"event": {"id": str(uuid.uuid5(uuid.NAMESPACE_OID, doc_id))},
                  "integration": {"name": INTEGRATION, "category": "security"}}})])
    return problem


def feed_report(indexer, days, now):
    """What each MISP organisation contributed: [{org, matches, iocs, hosts, serious, refused}], and top events."""
    at = "wazuh.threat.enrichments.indicator."
    numbers = {
        "iocs": {"cardinality": {"field": at + "id"}}, "hosts": {"cardinality": {"field": "wazuh.agent.id"}},
        "serious": {"filter": {"terms": {TYPE_FIELD: ["connection_login", "connection_outbound", "connection_exposed"]}}},
        "refused": {"filter": {"term": {TYPE_FIELD: "connection_failed"}}}}
    answer = indexer.search({"size": 0, "track_total_hits": False, "query": {"bool": {"filter": [
        {"term": {"wazuh.integration.name": INTEGRATION}}, {"exists": {"field": TYPE_FIELD}},
        {"range": {"@timestamp": {"gte": iso(now - days * 86400)}}}]}},
        "aggs": {"org": {"terms": {"field": at + "feed.name", "size": 50, "missing": "-"}, "aggs": numbers},
                 "event": {"terms": {"field": at + "reference", "size": 10}, "aggs": numbers}}})
    return {name: [{"name": b["key"], "matches": b["doc_count"], "iocs": b["iocs"]["value"],
                    "hosts": b["hosts"]["value"], "serious": b["serious"]["doc_count"],
                    "refused": b["refused"]["doc_count"]} for b in agg["buckets"]]
            for name, agg in (answer.get("aggregations") or {"org": {"buckets": []}, "event": {"buckets": []}}).items()}


def table(title, rows):
    """Names come from MISP, and so from whoever wrote the feed: no control characters on the terminal."""
    columns = ("matches", "iocs", "hosts", "serious", "refused")
    lines = [" ".join(f"{c:>8}" for c in columns) + f"  {title}"]
    for row in rows:
        name = "".join(c if c.isprintable() else "?" for c in row["name"])
        lines.append(" ".join(f"{row[c]:>8}" for c in columns) + f"  {name}")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--check", action="store_true", help="test both connections and exit")
    p.add_argument("--once", action="store_true", help="run one poll and exit")
    p.add_argument("--retro", type=int, metavar="DAYS", help="check the last DAYS days and exit")
    p.add_argument("--apply-mode", action="store_true",
                   help="set Wazuh's own IoC lookups as MODE says (INDEXER_USER must be an administrator)")
    p.add_argument("--apply-rules", action="store_true",
                   help="create the rules for levels and health (INDEXER_USER must be an administrator)")
    p.add_argument("--health", action="store_true", help="tell Wazuh if events are not being checked, and exit")
    p.add_argument("--report", type=int, metavar="DAYS", help="what each MISP organisation matched, and exit")
    args = p.parse_args(argv)
    cfg = load_config()
    logging.basicConfig(level=cfg["LOG_LEVEL"].upper(), stream=sys.stderr,
                        format="%(levelname)s %(message)s")
    indexer, misp = Indexer(cfg), Misp(cfg)
    try:
        if args.apply_mode:
            before, after = apply_mode(indexer.http, cfg["MODE"])
            print(f"mode {cfg['MODE']}: native enrichments {before} -> {after}")
            return 0
        if args.apply_rules:
            apply_rules(indexer.http)
            print("rules ready")
            return 0
        if args.health:
            problem = check_health(cfg, open_state(cfg), indexer, time.time())
            if problem:
                log.error("%s", problem)
            return bool(problem)
        if args.report:
            found = feed_report(indexer, args.report, time.time())
            print(table("ORGANISATION", found["org"]) + "\n\n" + table("MISP EVENT", found["event"]))
            return 0
        if args.check:
            fields = indexer.mapped_fields()
            open_state(cfg).get("cursor")
            if cfg["SIGHTINGS"]:
                misp.check_sightings()
            print(f"MISP {misp.check()} ok; indexer ok, {sum(map(len, fields.values()))} observable fields in use")
            return 0
        if args.once or args.retro:
            misp.check()
            service = Service(cfg, open_state(cfg), indexer, misp)
            try:
                if args.retro:
                    service.retro(args.retro)
                    service.inventory()
                else:
                    while service.poll():
                        pass
                service.send_sightings()
            finally:
                service.state.release()
            return 0
    except NotLeader as e:
        log.error("%s is active: stop it first, or run this there", e)
        return 1
    except RemoteError as e:
        log.error("%s", e)
        return 1
    stop = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: stop.set())
    while not stop.is_set():
        try:
            log.info("wazuh-misp %s, MISP %s", __version__, misp.check())
            break
        except RemoteError as e:
            log.error("%s; trying again in 30s", e)
            stop.wait(30)
    if not stop.is_set():
        Service(cfg, open_state(cfg), indexer, misp).run(stop)
    return 0


if __name__ == "__main__":
    sys.exit(main())
