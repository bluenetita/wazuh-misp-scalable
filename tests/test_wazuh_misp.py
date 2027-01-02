import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import wazuh_misp as wm  # noqa: E402

NOW = 1_800_000_000.0


def config(**kw):
    return {**wm.DEFAULTS, "MISP_URL": "https://misp.test", "MISP_API_KEY": "k", "INDEXER_PASSWORD": "p", **kw}


def attribute(value, type_="ip-dst", uuid="u1", **kw):
    return {"uuid": uuid, "value": value, "type": type_, "timestamp": "1700000000", "event_id": "7",
            "Event": {"info": "Campaign", "Orgc": {"name": "ACME"}}, "Tag": [{"name": "tlp:amber"}], **kw}


class FakeMispHttp:
    def __init__(self, attributes=(), version="3.0.2"):
        self.attributes, self.version, self.bodies, self.fail = list(attributes), version, [], False
        self.sightings, self.refuse, self.role = {}, None, {"perm_sighting": True}

    def request(self, method, path, body=None):
        if self.fail:
            raise wm.RemoteError("down")
        if path == "/servers/getVersion":
            return {"version": self.version}, {}
        if path == "/users/view/me":
            return {"Role": self.role}, {}
        if path.startswith("/sightings/bulkSaveSightings/"):
            if self.refuse:
                raise wm.RemoteError("no", self.refuse)
            for x in body["Sighting"]:
                self.sightings.setdefault(x["uuid"], {**x, "event": path.rsplit("/", 1)[1]})
            return {"saved": True}, {}
        self.bodies.append(body)
        found = []
        for a in self.attributes:
            if a["type"] not in body["type"]:
                continue
            if "eventid" in body:
                found += [a] if a["event_id"] in body["eventid"] else []
                continue
            if "value_cidr" in body:
                nets = wm.attribute_networks(a, 0, 0)
                ok = any(wm.ipaddress.ip_address(v) in n for v in body["value_cidr"] for n in nets)
            else:
                text = a["value"].lower()
                ok = any(p in body["value"] for p in [text, *text.split("|")])
            if ok:
                found.append(a)
        return {"response": {"Attribute": found[:body["limit"]]}}, {}


def holds(query, source):
    """Evaluate the few query clauses that the contexts use."""
    (name, body), = query.items()
    if name == "bool":
        return (all(holds(q, source) for q in body.get("filter", []))
                and not any(holds(q, source) for q in body.get("must_not", []))
                and (not body.get("should") or any(holds(q, source) for q in body["should"])))
    if name == "exists":
        return bool(wm.dig(source, body["field"]))
    (field, want), = body.items()
    found = wm.dig(source, field)
    if name == "range":
        return any(want.get("gte", v) <= v < want.get("lt", v + 1) for v in found)
    return any(v in (want if name == "terms" else [want]) for v in found)


class FakeIndexer:
    def __init__(self, events):
        self.events, self.created, self.rules = events, {}, {*wm.CONTEXT_RULES, *wm.EXTRA_RULES}
        self.vulnerable, self.failed = {}, {}  # {agent: [CVE]}, {agent: {check: [techniques]}}
        self.refuses = lambda doc: False
        self.inventory = []  # [(agent, path, sha256)]

    def history(self, fields, values, start, end):
        out = {}
        for v, raws in values.items():
            found = [e["_source"] for e in self._window(start, end)
                     if any(r in raws for f in fields for r in wm.dig(e["_source"], f))]
            times = sorted(e["@timestamp"] for e in found)
            out[v] = {"first_seen": times[0], "last_seen": times[-1], "sightings": len(found),
                      "hosts": sorted({"host" + e["wazuh"]["agent"]["id"] for e in found})}
        return out

    def reported_since(self, references, start):
        return [d for d in self.created.values() if "enrichments" in d["wazuh"].get("threat", {})]

    def file_hashes(self, field):
        yield sorted({h for _, _, h in self.inventory}) if field.endswith("sha256") else []

    def files(self, field, raw):
        out = {}
        for a, p, h in self.inventory:
            if h == raw:
                out.setdefault(a, []).append({"_id": a + p, "_index": "files", "_source": {
                    "file": {"path": p, "permissions": ["rw"], "hash": {"sha256": h}}, "wazuh": {
                        "agent": {"id": a, "name": "host" + a}}, "state": {"modified_at": wm.iso(NOW - 400 * 86400)}}})
        return out

    def vulnerabilities(self, agents, cves):
        return {a: [{"id": c, "severity": "High"} for c in self.vulnerable.get(a, ()) if c in cves] for a in agents}

    def failed_checks(self, agents, techniques):
        return {a: [{"id": n, "name": n, "mitre": {"technique": {"id": ids}}} for n, ids in
                    self.failed.get(a, {}).items() if techniques & set(ids)] for a in agents}

    def contexts(self):
        return self.rules

    def mapped_fields(self):
        return {k: [f for f in fs if any(wm.dig(e["_source"], f) for e in self.events)]
                for k, fs in wm.FIELDS.items()}

    def _window(self, start, end):
        return [e for e in self.events if start <= wm.parse_time(e["_source"]["@timestamp"]) < end]

    def distinct(self, fields, start, end):
        out = {k: {} for k in fields}
        for e in self._window(start, end):
            for k, fs in fields.items():
                for raw in (r for f in fs for r in wm.dig(e["_source"], f)):
                    if wm.normalize(k, raw):
                        out[k].setdefault(wm.normalize(k, raw), set()).add(raw)
        return out

    def latest_per_agent(self, fields, values, start, end, contexts=()):
        return {v: self._latest(fields, raws, start, end, contexts) for v, raws in values.items()}

    def _latest(self, fields, raws, start, end, contexts):
        best = {}
        queries = {c: q for c, q in wm.context_queries(raws).items() if c in contexts}
        for e in self._window(start, end):
            if any(r in raws for f in fields for r in wm.dig(e["_source"], f)):
                agent = e["_source"]["wazuh"]["agent"]["id"]
                for context in [c for c, q in queries.items() if holds(q, e["_source"])] or [None]:
                    old = best.get((agent, context))
                    if not old or e["_source"]["@timestamp"] > old["_source"]["@timestamp"]:
                        best[agent, context] = e
        return [(agent, context, {"_id": e["_id"], "fields": {"@timestamp": [e["_source"]["@timestamp"]]}})
                for (agent, context), e in best.items()]

    def fetch(self, hits):
        self.fetched = {h["_id"] for h in hits}
        return {e["_id"]: e for e in self.events if e["_id"] in self.fetched}

    def create(self, docs):
        refused = {i: "no" for i, d in docs if self.refuses(d)}
        for i, d in docs:
            if i not in refused:
                self.created.setdefault(i, d)
        return refused


def event(ts, agent="001", id_="e1", **source):
    return {"_id": id_, "_index": "idx", "_source": {
        "@timestamp": wm.iso(ts), "wazuh": {"agent": {"id": agent}, "event": {"id": "orig-" + id_}}, **source}}


class FakePipe:
    def __init__(self, client):
        self.client, self.todo = client, []

    def set(self, *a, **kw):
        self.todo.append((a, kw))

    def execute(self):
        for a, kw in self.todo:
            self.client.set(*a, **kw)


class FakeRedis:
    """The few commands used. Time to live is recorded, not applied, but for the lease."""

    def __init__(self):
        self.data, self.ttl, self.down = {}, {}, False

    def get(self, k):
        if self.down:
            raise OSError("down")
        return self.data.get(k)

    def mget(self, keys):
        return [self.get(k) for k in keys]

    def set(self, k, v, nx=False, px=None, ex=None):
        if self.get(k) is not None and nx:
            return None
        self.data[k], self.ttl[k] = v, ex
        return True

    def hgetall(self, k):
        return dict(self.get(k) or {})

    def hset(self, k, mapping):
        self.data.setdefault(k, {}).update(mapping)

    def hdel(self, k, *fields):
        for f in fields:
            self.data.get(k, {}).pop(f, None)

    def expire(self, k, s):
        self.ttl[k] = s

    def pipeline(self, transaction=False):
        return FakePipe(self)

    def eval(self, script, _n, key, me, *_):
        if self.get(key) != me:
            return 0
        if "del" in script:
            del self.data[key]
        return 1


def service(events, attributes, clock=lambda: NOW, **cfg):
    http = FakeMispHttp(attributes)
    cfg = config(**cfg)
    return wm.Service(cfg, wm.SqliteState(":memory:"), FakeIndexer(events), wm.Misp(cfg, http), clock), http


class Normalize(unittest.TestCase):
    def test_ip(self):
        self.assertEqual(wm.normalize("ip", "::ffff:8.8.8.8"), "8.8.8.8")
        self.assertEqual(wm.normalize("ip", "2A00:1450:0:0::1"), "2a00:1450::1")
        for bad in ("10.0.0.1", "127.0.0.1", "224.0.0.1", "0.0.0.0", "100.64.0.1", "nope"):
            self.assertIsNone(wm.normalize("ip", bad), bad)

    def test_misp_filter_syntax_is_refused(self):
        for bad in ("!evil.com", "%evil.com", "evil.com%", "a.com&&b.com", "a.com|b", "evil .com", "x" * 250 + ".com"):
            self.assertIsNone(wm.normalize("domain", bad), bad)

    def test_domain_and_hash(self):
        self.assertEqual(wm.normalize("domain", "WWW.Evil.COM."), "www.evil.com")
        self.assertIsNone(wm.normalize("domain", "localhost"))
        self.assertIsNone(wm.normalize("domain", "srv01.office.local"))
        self.assertIsNone(wm.normalize("domain", "8.8.8.8"))
        self.assertEqual(wm.normalize("hash", "A" * 64), "a" * 64)
        self.assertIsNone(wm.normalize("hash", "a" * 50))

    def test_url(self):
        n = lambda v: wm.normalize("url", v)  # noqa: E731
        self.assertEqual(n("HTTP://Evil.com:80/A?b=C#frag"), "http://evil.com/a?b=c")
        self.assertEqual(n("https://evil.com"), "https://evil.com/")
        self.assertEqual(n("http://u:p@5.5.5.5:8080/x|y"), "http://5.5.5.5:8080/x|y")
        for bad in ("/index.php", "!http://evil.com/", "http://evil.com/%", "http://10.0.0.1/x", "http://srv.lan/",
                    "http://evil.com/a b", "http://evil.com:99999/", "javascript:alert(1)", "http://e.com/" + "a" * 2048):
            self.assertIsNone(n(bad), bad)

    def test_dig(self):
        doc = {"a": [{"b": 1}, {"b": [2, 3]}], "c.d": {"e": 4}}
        self.assertEqual(wm.dig(doc, "a.b"), [1, 2, 3])
        self.assertEqual(wm.dig(doc, "c.d.e"), [4])
        self.assertEqual(wm.dig(doc, "a.x"), [])


class Lookup(unittest.TestCase):
    def lookup(self, kind, values, attributes, **cfg):
        http = FakeMispHttp(attributes)
        return wm.Misp(config(**cfg), http).lookup(kind, values), http

    def test_ip_forms(self):
        attrs = [attribute("5.5.5.5", uuid="a"), attribute("6.6.0.0/16", uuid="b"),
                 attribute("7.7.7.7|443", "ip-dst|port", uuid="c"), attribute("0.0.0.0/0", uuid="d")]
        out, _ = self.lookup("ip", ["5.5.5.5", "6.6.1.1", "7.7.7.7", "9.9.9.9"], attrs)
        self.assertEqual({k: [h["uuid"] for h in v] for k, v in out.items()},
                         {"5.5.5.5": ["a"], "6.6.1.1": ["b"], "7.7.7.7": ["c"], "9.9.9.9": []})

    def test_parent_domain_only_for_domain_type(self):
        attrs = [attribute("evil.com", "domain", "a"), attribute("host.org", "hostname", "b")]
        out, _ = self.lookup("domain", ["x.y.evil.com", "sub.host.org", "host.org"], attrs)
        self.assertEqual([len(out[k]) for k in ("x.y.evil.com", "sub.host.org", "host.org")], [1, 0, 1])
        out, _ = self.lookup("domain", ["x.evil.com"], attrs, PARENT_DOMAINS=0)
        self.assertEqual(out["x.evil.com"], [])

    def test_composite_hash(self):
        out, _ = self.lookup("hash", ["a" * 32], [attribute("Bad.exe|" + "A" * 32, "filename|md5")])
        self.assertEqual(len(out["a" * 32]), 1)

    def test_url_forms(self):
        attrs = [attribute("http://Evil.com", "url", "a"), attribute("evil.com/x|y", "url", "b")]
        out, _ = self.lookup("url", ["http://evil.com/", "https://evil.com/x|y", "http://evil.com/x"], attrs)
        self.assertEqual([[h["uuid"] for h in v] for v in out.values()], [["a"], ["b"], []])

    def test_batches(self):
        _, http = self.lookup("ip", [f"5.5.{i}.1" for i in range(250)], [], MISP_BATCH=100)
        self.assertEqual([len(b["value_cidr"]) for b in http.bodies], [100, 100, 50])

    def test_cut_answer_is_split(self):
        attrs = [attribute("5.5.5.5", uuid=f"n{i}") for i in range(9)] + [attribute("9.9.9.9", uuid="z")]
        out, _ = self.lookup("ip", ["5.5.5.5", "9.9.9.9"], attrs, MISP_RESULT_LIMIT=5)
        self.assertEqual([h["uuid"] for h in out["9.9.9.9"]], ["z"])

    def test_old_misp_is_refused(self):
        with self.assertRaises(SystemExit):
            wm.Misp(config(), FakeMispHttp(version="2.5.9")).check()


class Pipeline(unittest.TestCase):
    def test_match(self):
        e = event(NOW - 5, source={"ip": "5.5.5.5", "port": 4444}, event={"original": "x"})
        s, _ = service([e], [attribute("5.5.5.5")])
        self.assertEqual(s.process(NOW - 60, NOW)["events"], 1)
        doc = next(iter(s.indexer.created.values()))
        enr = doc["wazuh"]["threat"]["enrichments"][0]
        self.assertEqual(enr["indicator"]["type"], "connection")
        self.assertEqual(enr["indicator"]["reference"], "https://misp.test/events/view/7")
        self.assertEqual(enr["indicator"]["marking"], {"tlp": "AMBER"})
        self.assertEqual(enr["matched"]["field"], "source.ip")
        self.assertEqual(doc["event"]["id"], "orig-e1")
        self.assertEqual(doc["wazuh"]["integration"]["name"], "misp")
        self.assertEqual(doc["source"]["port"], 4444)
        self.assertNotIn("integration", e["_source"]["wazuh"])  # the original is not touched

    def test_attack_and_score(self):
        tags = ['misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"',
                'misp-galaxy:mitre-attack-pattern="Phishing - T1566"',
                'misp-galaxy:mitre-attack-pattern="Command and Scripting Interpreter - T1059"',
                'misp-galaxy:mitre-intrusion-set="APT28 - G0007"', 'misp-galaxy:malpedia="Emotet"',
                'misp-galaxy:sector="Finance"', 'tlp:green']
        a = attribute("5.5.5.5", Tag=[{"name": t} for t in tags],
                      decay_score=[{"score": 41.6, "decayed": False}, {"score": 70.2, "decayed": False}])
        s, http = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [a])
        s.process(NOW - 60, NOW)
        self.assertEqual(http.bodies[0]["excludeDecayed"], 1)
        threat = next(iter(s.indexer.created.values()))["wazuh"]["threat"]
        self.assertEqual(threat["technique"], [
            {"id": "T1059", "name": "Command and Scripting Interpreter"},
            {"id": "T1566", "name": "Phishing",
             "subtechnique": [{"id": "T1566.001", "name": "Spearphishing Attachment"}]}])
        self.assertEqual(threat["group"], [{"name": "APT28", "id": "G0007"}])
        self.assertEqual(threat["software"], [{"name": "Emotet"}])
        self.assertEqual(threat["framework"], "MITRE ATT&CK")
        self.assertEqual(threat["enrichments"][0]["indicator"]["confidence"], "70")
        self.assertEqual(threat["enrichments"][0]["indicator"]["software"], {"name": ["Emotet"]})

    def test_decay_off(self):
        s, http = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [], DECAY="off")
        s.process(NOW - 60, NOW)
        self.assertNotIn("includeDecayScore", http.bodies[0])

    def test_overlap_and_retro_do_not_repeat(self):
        s, _ = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [attribute("5.5.5.5")])
        self.assertEqual(s.process(NOW - 60, NOW)["events"], 1)
        self.assertEqual(s.process(NOW - 60, NOW)["events"], 0)
        self.assertEqual(s.retro(3)["events"], 0)

    def test_suppression_is_per_agent(self):
        ev = [event(NOW - 9000, "1", "a", source={"ip": "5.5.5.5"}), event(NOW - 8000, "1", "b", source={"ip": "5.5.5.5"}),
              event(NOW - 8000, "2", "c", source={"ip": "5.5.5.5"}), event(NOW - 10, "1", "d", source={"ip": "5.5.5.5"})]
        s, _ = service(ev, [attribute("5.5.5.5")])
        self.assertEqual(s.process(NOW - 9100, NOW - 8500)["events"], 1)
        self.assertEqual(s.process(NOW - 8500, NOW - 7000)["events"], 1)  # only agent 2
        self.assertEqual(s.process(NOW - 60, NOW)["events"], 1)

    def test_cache(self):
        t = [NOW]
        s, http = service([event(NOW - 5, source={"ip": "9.9.9.9"})], [], clock=lambda: t[0])
        s.process(NOW - 60, NOW)
        s.process(NOW - 60, NOW)
        self.assertEqual(len(http.bodies), 1)
        t[0] += 3601
        s.process(NOW - 60, NOW)
        self.assertEqual(len(http.bodies), 2)

    def test_new_events_do_not_wait_for_the_retro(self):
        s, _ = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [attribute("5.5.5.5")])
        polls = []
        s.retro(1, between=lambda: polls.append(1))
        self.assertEqual(len(polls), 24)

    def test_retro_goes_on_from_where_it_was(self):
        s, _ = service([], [])
        seen = []

        def process(start, end, between):
            if len(seen) == 3:
                seen.append(None)
                raise wm.RemoteError("down")
            seen.append(end)
            return {}
        s.process = process
        with self.assertRaises(wm.RemoteError):
            s.retro(1, resume=True)
        s.retro(1, resume=True)
        self.assertEqual(sorted(filter(None, seen), reverse=True), [NOW - 3600 * h for h in range(24)])
        s.retro(1, resume=True)
        self.assertEqual(len(seen), 25, "what is done is not done again if the inventory fails")

    def test_reported_events_are_not_fetched(self):
        s, _ = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [attribute("5.5.5.5")])
        s.process(NOW - 60, NOW)
        s.indexer.fetched = None
        s.process(NOW - 60, NOW)
        self.assertIsNone(s.indexer.fetched)

    def test_keep_up_polls_only_when_it_is_time(self):
        s, _ = service([], [])
        s.polled = wm.time.monotonic() - 11
        polls, s.process = [], lambda *_: polls.append(1) or {"asked": 0, "events": 0}
        s.keep_up()
        s.keep_up()
        self.assertEqual(len(polls), 1)

    def test_retro_finds_late_ioc(self):
        t = [NOW]
        s, http = service([event(NOW - 5 * 86400, source={"ip": "5.5.5.5"})], [], clock=lambda: t[0])
        self.assertEqual(s.retro(7)["events"], 0)
        http.attributes.append(attribute("5.5.5.5"))
        t[0] += 7200
        self.assertEqual(s.retro(7)["events"], 1)

    def test_outage_keeps_the_cursor(self):
        t = [NOW]
        s, http = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [attribute("5.5.5.5")], clock=lambda: t[0])
        http.fail = True
        with self.assertRaises(wm.RemoteError):
            s.poll()
        self.assertIsNone(s.state.get("cursor"))
        http.fail = False
        s.state.set("cursor", NOW - 60)
        t[0] += 7200  # two hours down: several windows to catch up
        while s.poll():
            pass
        self.assertEqual(len(s.indexer.created), 1)
        self.assertEqual(s.state.get("cursor"), t[0])

    def test_ignored_domains(self):
        s, http = service([event(NOW - 5, url={"domain": "a.corp.com", "full": "http://a.corp.com/"})], [], IGNORE_DOMAINS="corp.com")
        s.process(NOW - 60, NOW)
        self.assertEqual(http.bodies, [])


class Contexts(unittest.TestCase):
    LOCAL, BAD = "10.0.0.5", "5.5.5.5"

    def types(self, *sources, rules=None):
        events = [event(NOW - 50 + i, id_=f"e{i}", **s) for i, s in enumerate(sources)]
        s, _ = service(events, [attribute(self.BAD)])
        if rules is not None:
            s.indexer.rules = rules
        s.process(NOW - 60, NOW)
        return sorted(d["wazuh"]["threat"]["enrichments"][0]["indicator"]["type"] for d in s.indexer.created.values())

    def connection(self, local_port, remote_port, **kw):
        return {"source": {"ip": self.LOCAL, "port": local_port}, "destination": {"ip": self.BAD, "port": remote_port}, **kw}

    def login(self, outcome):
        return {"source": {"ip": self.BAD}, "event": {"category": ["authentication"], "outcome": outcome}}

    def test_login(self):
        self.assertEqual(self.types(self.login("success")), ["connection_login"])
        self.assertEqual(self.types(self.login("failure")), ["connection_failed"])

    def test_outbound(self):
        self.assertEqual(self.types(self.connection(45000, 443)), ["connection_outbound"])
        self.assertEqual(self.types(self.connection(443, 9000, network={"direction": "egress"})), ["connection_outbound"])

    def test_a_client_of_our_server_is_not_outbound(self):
        self.assertEqual(self.types(self.connection(443, 51000)), ["connection"])
        self.assertEqual(self.types(self.connection(45000, 443, network={"direction": "ingress"})), ["connection"])

    def test_refused_request(self):
        blocked = {"source": {"ip": self.BAD}, "event": {"category": ["web"], "type": ["access", "denied"]}}
        self.assertEqual(self.types(blocked), ["connection_failed"])

    def test_answered_request_stays_as_it_was(self):
        self.assertEqual(self.types({"source": {"ip": self.BAD}, "event": {"category": ["web"], "outcome": "success"}}), ["connection"])

    def test_noise_does_not_hide_the_serious_event(self):
        self.assertEqual(self.types(self.login("failure"), self.login("success"), self.connection(45000, 443), self.login("failure")),
                         ["connection_failed", "connection_login", "connection_outbound"])

    def test_without_rules_nothing_changes(self):
        self.assertEqual(self.types(self.login("success"), rules=set()), ["connection"])

    def test_each_context_has_a_rule(self):
        self.assertEqual({*wm.context_queries({self.BAD}), "connection_exposed"}, set(wm.CONTEXT_RULES))

    def test_hashes_have_no_context(self):
        h = "a" * 64
        s, _ = service([event(NOW - 5, file={"hash": {"sha256": h}}, event={"outcome": "failure"})], [attribute(h, "sha256")])
        s.process(NOW - 60, NOW)
        doc, = s.indexer.created.values()
        self.assertEqual(doc["wazuh"]["threat"]["enrichments"][0]["indicator"]["type"], "hash_sha256")


class FakeContentManager:
    """The Content Manager as far as the rules need it: draft, promotion and detectors."""

    def __init__(self, pending=()):
        self.docs, self.detectors, self.pending, self.calls = {"integrations": {}, "rules": {}}, {}, list(pending), []

    def request(self, method, path, body=None):
        self.calls.append((method, path))
        if path.endswith("/_refresh"):
            return {}, {}
        if path.startswith("/wazuh-threatintel-"):
            kind = path.split("/")[1].split("-")[-1]
            return {"hits": {"hits": [{"_source": {"document": d}} for d in self.docs[kind].values()]}}, {}
        if "/promote" in path:
            if method == "GET":
                return {"changes": {"rules": [{"operation": "add", "id": i} for i in self.pending]}}, {}
            self.pending = []
            return {}, {}
        if path.endswith("/detectors/_search"):
            return {"hits": {"hits": [{"_id": i, "_source": d} for i, d in self.detectors.items()]}}, {}
        if "/detectors" in path:
            self.detectors[path.rsplit("/", 1)[1] if method == "PUT" else "d1"] = body
            return {}, {}
        kind = path.split("/")[3]
        id_ = path.split("/")[4] if method == "PUT" else f"{kind}-{len(self.docs[kind])}"
        self.docs[kind][id_] = {**body["resource"], "id": id_}
        self.pending.append(id_)
        return {"message": id_}, {}


class Rules(unittest.TestCase):
    def test_install_twice(self):
        cm = FakeContentManager()
        wm.apply_rules(cm)
        wm.apply_rules(cm)
        self.assertEqual((len(cm.docs["integrations"]), len(cm.docs["rules"]), len(cm.detectors)), (1, 9, 1))
        detector, = cm.detectors.values()
        self.assertEqual(len(detector["inputs"][0]["detector_input"]["custom_rules"]), 9)

    def test_work_waiting_in_the_draft_is_not_published(self):
        cm = FakeContentManager(pending=["someone-else"])
        with self.assertRaises(wm.RemoteError):
            wm.apply_rules(cm)
        self.assertFalse([c for c in cm.calls if c[0] in ("POST", "PUT") and "_plugins" in c[1]])

    def test_account_of_an_older_version(self):
        class Refuses:
            def request(self, *_):
                raise wm.RemoteError("no", 403)
        self.assertEqual(wm.Indexer(config(), Refuses()).contexts(), set())


class Exposure(unittest.TestCase):
    TAG = [{"name": 'misp-galaxy:mitre-attack-pattern="Malicious File - T1204.002"'}]

    def run_one(self, vulnerable=(), failed=None, rules=None, **source):
        ioc = attribute("5.5.5.5", Tag=self.TAG)
        s, self.http = service([event(NOW - 5, **(source or {"source": {"ip": "5.5.5.5"}}))], [
            ioc, attribute("cve-2026-1111", "vulnerability", "u2"),
            attribute("CVE-2026-2222", "vulnerability", "u3", event_id="8")])
        s.indexer.vulnerable, s.indexer.failed = {"001": vulnerable}, {"001": failed or {}}
        if rules is not None:
            s.indexer.rules = rules
        s.process(NOW - 60, NOW)
        doc, = s.indexer.created.values()
        return doc, doc["wazuh"]["threat"]["enrichments"][0]["indicator"]["type"]

    def test_host_with_a_vulnerability_of_the_campaign(self):
        doc, type_ = self.run_one(["CVE-2026-1111"])
        self.assertEqual((type_, doc["vulnerability"]), ("connection_exposed", {"id": ["CVE-2026-1111"],
                                                                              "severity": ["High"]}))

    def test_vulnerability_of_another_campaign(self):
        doc, type_ = self.run_one(["CVE-2026-2222"])
        self.assertEqual(type_, "connection")
        self.assertNotIn("vulnerability", doc)

    def test_it_outweighs_a_refused_attempt(self):
        _, type_ = self.run_one(["CVE-2026-1111"], source={"ip": "5.5.5.5"}, event={"outcome": "failure"})
        self.assertEqual(type_, "connection_exposed")

    def test_without_its_rule_the_finding_stays(self):
        doc, type_ = self.run_one(["CVE-2026-1111"], rules=set())
        self.assertEqual(type_, "connection")
        self.assertIn("vulnerability", doc)

    def test_failed_checks_do_not_raise_the_level(self):
        doc, type_ = self.run_one(failed={"noexec": ["T1204.002"], "other": ["T1110"],
                                          "broad": ["T1204.002", "T1", "T2"]})
        self.assertEqual((type_, doc["check"]["name"]), ("connection", ["noexec", "broad"]))

    def test_fields_of_the_event_are_kept(self):
        own = {"id": "CVE-1"}
        doc, _ = self.run_one(["CVE-2026-1111"], source={"ip": "5.5.5.5"}, vulnerability=own)
        self.assertEqual(doc["vulnerability"], own)

    def test_campaign_is_asked_once(self):
        s, http = service([], [attribute("CVE-2026-1111", "vulnerability")])
        for _ in range(2):
            s.exposure([([wm.slim(attribute("5.5.5.5"))], "001")], NOW)
        self.assertEqual(len(http.bodies), 1)

    def test_account_that_cannot_read_the_inventories(self):
        class Refuses:
            def request(self, *_):
                raise wm.RemoteError("no", 403)
        self.assertEqual(wm.Indexer(config(), Refuses()).vulnerabilities({"001"}, {"CVE-2026-1111"}), {})


class Inventory(unittest.TestCase):
    H = "a" * 64

    def setUp(self):
        self.s, self.http = service([], [attribute(self.H, "sha256")])
        self.s.indexer.inventory = [("1", "/a", self.H), ("1", "/b", self.H), ("2", "/c", self.H), ("2", "/d", "b" * 64)]

    def test_file_older_than_its_ioc(self):
        self.assertEqual(self.s.inventory(), 1)  # two hosts, one file
        doc, = self.s.indexer.created.values()
        self.assertEqual(doc["file"]["path"], ["/a", "/b"])
        self.assertNotIn("permissions", doc["file"])  # Wazuh refuses it in events
        self.assertEqual(doc["related"]["hosts"], ["host1", "host2"])
        self.assertEqual(doc["wazuh"]["threat"]["indicator"]["sightings"], 2)
        self.assertEqual(doc["wazuh"]["threat"]["enrichments"][0]["indicator"]["type"], "hash_sha256")

    def test_reported_once(self):
        self.s.inventory()
        self.assertEqual(self.s.inventory(), 0)
        self.s.indexer.inventory.append(("3", "/a", self.H))
        self.assertEqual(self.s.inventory(), 1)

    def test_what_an_event_reported_is_not_repeated(self):
        self.s.state.report([(self.H, "1", NOW - 60)])
        self.assertEqual(self.s.inventory(), 1)

    def test_empty_files_are_never_asked(self):
        empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertIsNone(wm.normalize("hash", empty))


class Searches(unittest.TestCase):
    def ask(self, *answers):
        class Answers:
            def request(self, method, path, body):
                return {"responses": list(answers)}, {}
        return wm.Indexer(config(), Answers()).searches([{}] * len(answers))

    def test_one_failed_search_fails_the_window(self):
        self.assertEqual(len(self.ask({"hits": {}}, {"hits": {}})), 2)
        for bad in ({"error": {"type": "x"}, "status": 429}, {"timed_out": True}, {"_shards": {"failed": 1}}):
            with self.assertRaises(wm.RemoteError):
                self.ask({"hits": {}}, bad)


class Hostile(unittest.TestCase):
    """What logs and feeds can hold must not stop the service, nor hide a match."""

    def run_one(self, source=None, refuses=None, **kw):
        s, _ = service([event(NOW - 5, source={"ip": "5.5.5.5"}, **(source or {}))], [attribute("5.5.5.5", **kw)])
        if refuses:
            s.indexer.refuses = refuses
        s.poll()
        return list(s.indexer.created.values())

    def test_impossible_dates_of_a_feed(self):
        for kw in ({"timestamp": 1798897268000}, {"timestamp": 10 ** 30}, {"first_seen": "soon"},
                   {"first_seen": "0001-01-01T00:00:00+02:00"}, {"last_seen": "9999-12-31T23:59:59-10:00"}):
            doc, = self.run_one(**kw)
            self.assertEqual(doc["source"]["ip"], "5.5.5.5", kw)

    def test_event_of_an_unexpected_form(self):
        doc, = self.run_one({"related": {"hosts": [1, "a", {}]}})
        self.assertEqual(doc["wazuh"]["threat"]["enrichments"][0]["matched"]["id"], "e1")
        self.assertNotIn("related", doc)

    def test_refused_event_is_written_without_its_details(self):
        doc, = self.run_one({"odd": 1}, lambda d: "odd" in d)
        self.assertEqual(doc["wazuh"]["agent"]["id"], "001")

    def test_when_all_is_refused_the_window_is_read_again(self):
        with self.assertRaises(wm.RemoteError):
            self.run_one(refuses=lambda d: True)

    def test_create_tells_contents_from_failures(self):
        def create(status):
            class Answers:
                def request(self, *_):
                    return {"items": [{"create": {"_id": "a", "status": status, "error": {}}}]}, {}
            return wm.Indexer(config(), Answers()).create([("a", {})])
        self.assertEqual(list(create(400)), ["a"])
        self.assertEqual(create(409), {})
        for status in (403, 429, 503):
            with self.assertRaises(wm.RemoteError):
                create(status)

    def flood(self, names, end, **limits):
        class Pages:
            at = 0

            def request(self, method, path, body):
                size = body["aggs"]["url.domain"]["composite"]["size"]
                page, self.at = names[self.at:self.at + size], self.at + size
                return {"aggregations": {"url.domain": {"buckets": [{"key": {"v": v}} for v in page],
                                                        "after_key": {"v": "x"}}}}, {}
        i = wm.Indexer(config(), Pages())
        vars(i).update(limits)
        return i.distinct({wm.DOMAIN: ["url.domain"]}, 0, end)[wm.DOMAIN]

    def test_flood_of_values(self):
        names = [f"h{n}.evil.com" for n in range(5000)]
        self.assertEqual(len(self.flood(names, 60)), 5000)
        with self.assertRaises(wm.Crowded):
            self.flood(names, 60, MAX_BYTES=300_000)
        with self.assertLogs("wazuh-misp", "WARNING"):
            self.assertLess(len(self.flood(names, 1, MAX_BYTES=300_000)), 5000)

    def test_flood_of_spellings(self):
        names = ["evil.com" + "." * n for n in range(1, 50)]
        with self.assertRaises(wm.Crowded):
            self.flood(names, 60, MAX_SPELLINGS=20)

    def test_crowded_window_is_read_in_halves(self):
        events = [event(NOW - n, agent=f"{n:03}", id_=f"e{n}", source={"ip": "5.5.5.5"}) for n in range(1, 60)]
        s, _ = service(events, [attribute("5.5.5.5")])
        whole, windows = s.indexer.distinct, []

        def distinct(fields, start, end):
            self.assertIsNone(sys.exc_info()[0], "the exception keeps the values of the whole window in memory")
            if end - start > 50:
                raise wm.Crowded
            windows.append((start, end))
            return whole(fields, start, end)
        s.indexer.distinct, s.PART = distinct, 7
        s.poll()
        self.assertEqual(len(s.indexer.created), 59)
        self.assertTrue(all(a[1] == b[0] for a, b in zip(windows, windows[1:])))
        calls = []
        s.process(NOW - 200, NOW, lambda: calls.append(1))
        self.assertEqual(len(calls), 3, "new events are checked between the parts")

    def test_no_wildcard_reaches_misp(self):
        for raw in ("http://evil.com/%/", "http://evil.com/a%"):
            value = wm.normalize(wm.URL, raw)
            self.assertFalse(value and [c for c in wm.candidates(wm.URL, value) if c.endswith("%")])
        self.assertIsNone(wm.normalize(wm.IP, "2001:4860:4860::8888%x"))

    def test_old_answers_are_dropped_without_the_daily_check(self):
        s, _ = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [], RETRO_DAYS=0)
        s.state.store(wm.IP, {"6.6.6.6": []}, NOW - 1)
        s.poll()
        self.assertEqual([r[0] for r in s.state.db.execute("SELECT value FROM cache")], ["5.5.5.5"])


class Tls(unittest.TestCase):
    def test_only_misp_can_go_unverified_and_it_is_said(self):
        for verify, mode in ((1, wm.ssl.CERT_REQUIRED), (0, wm.ssl.CERT_NONE)):
            cfg = config(MISP_TLS_VERIFY=verify, INDEXER_URL="https://i", MISP_URL="https://m")
            self.assertEqual(wm.Misp(cfg).http.conn._context.verify_mode, mode)
            self.assertEqual(wm.Indexer(cfg).http.conn._context.verify_mode, wm.ssl.CERT_REQUIRED)
        with self.assertLogs("wazuh-misp", "WARNING"):
            wm.Misp(cfg, FakeMispHttp()).check()


class Extra(unittest.TestCase):
    CERT, JA3 = "c" * 40, "d" * 32

    def found(self, rules=None):
        s, http = service([event(NOW - 5, email={"from": {"address": "Bad.Guy@Evil.com"}},
                                 tls={"server": {"hash": {"sha1": self.CERT.upper()}}, "client": {"ja3": self.JA3}})], [
            attribute("bad.guy@evil.com", "email-src"), attribute(self.CERT, "x509-fingerprint-sha1", "u2"),
            attribute(self.JA3, "ja3-fingerprint-md5", "u3"), attribute(self.JA3, "md5", "u4")])
        if rules is not None:
            s.indexer.rules = rules
        s.process(NOW - 60, NOW)
        return sorted(e["indicator"]["type"] for d in s.indexer.created.values()
                      for e in d["wazuh"]["threat"].get("enrichments", [])), http

    def test_sender_certificate_and_ja3(self):
        self.assertEqual(self.found()[0], ["email_sender", "tls_certificate", "tls_ja3"])

    def test_not_asked_without_a_rule(self):
        found, http = self.found(set())
        self.assertEqual((found, http.bodies), ([], []))

    def test_addresses(self):
        for good in ("a@evil.com", "First.Last+tag@sub.evil.com"):
            self.assertEqual(wm.normalize("email", good), good.lower())
        for bad in ("%@evil.com", "!a@evil.com", "a%b@evil.com", "a@b@evil.com", "a@host.local", "evil.com", "a|b@evil.com"):
            self.assertIsNone(wm.normalize("email", bad), bad)


class History(unittest.TestCase):
    def test_since_when_and_who_else(self):
        bad = {"source": {"ip": "5.5.5.5"}}
        s, _ = service([event(NOW - 5, "1", "a", **bad), event(NOW - 12 * 86400, "2", "b", **bad)], [attribute("5.5.5.5")])
        s.process(NOW - 60, NOW)
        doc, = s.indexer.created.values()
        seen = doc["wazuh"]["threat"]["indicator"]
        self.assertEqual((seen["first_seen"], seen["sightings"]), (wm.iso(NOW - 12 * 86400), 2))
        self.assertEqual(doc["related"]["hosts"], ["host1", "host2"])

    def test_hashes_of_one_file_are_one_event(self):
        a, b = "a" * 64, "b" * 32
        s, _ = service([event(NOW - 5, file={"hash": {"sha256": a, "md5": b}})],
                       [attribute(a, "sha256"), attribute(b, "md5", "u2")])
        s.process(NOW - 60, NOW)
        doc, = s.indexer.created.values()
        found = {(e["indicator"]["type"], e["matched"]["field"]) for e in doc["wazuh"]["threat"]["enrichments"]}
        self.assertEqual(found, {("hash_sha256", "file.hash.sha256"), ("hash_md5", "file.hash.md5")})


class Campaign(unittest.TestCase):
    OUT = {"source": {"port": 40000}, "destination": {"ip": "5.5.5.5", "port": 443}}

    def run_all(self, events, attributes=None):
        s, _ = service(events, attributes or [attribute("5.5.5.5"), attribute("evil.com", "domain", "u2"),
                                              attribute("6.6.6.6", uuid="u3")])
        s.process(NOW - 60, NOW)
        return [d for d in s.indexer.created.values() if d["event"].get("action") == wm.CAMPAIGN]

    def test_two_iocs_on_two_hosts(self):
        doc, = self.run_all([event(NOW - 5, "1", "a", **self.OUT), event(NOW - 9, "2", "b", url={"domain": "evil.com"})])
        self.assertIn("2 IoCs", doc["event"]["reason"])
        self.assertNotIn("enrichments", doc["wazuh"]["threat"])

    def test_one_log_line_is_one_clue(self):
        self.assertEqual(self.run_all([event(NOW - 5, url={"domain": "evil.com"}, **self.OUT)]), [])

    def test_scanners_of_a_blocklist(self):
        self.assertEqual(self.run_all([event(NOW - 5, "1", "a", source={"ip": "5.5.5.5"}),
                                       event(NOW - 6, "1", "b", source={"ip": "6.6.6.6"}, event={"outcome": "failure"})]), [])

    def test_different_misp_events(self):
        self.assertEqual(self.run_all(
            [event(NOW - 5, "1", "a", **self.OUT), event(NOW - 9, "2", "b", url={"domain": "evil.com"})],
            [attribute("5.5.5.5"), attribute("evil.com", "domain", "u2", event_id="8")]), [])


class Health(unittest.TestCase):
    def setUp(self):
        self.state, self.indexer = wm.SqliteState(":memory:"), FakeIndexer([])

    def check(self, now=NOW, **kw):
        return wm.check_health(config(**kw), self.state, self.indexer, now)

    def test_quiet_while_events_are_checked(self):
        self.state.set("cursor", NOW - 29 * 60)
        self.assertIsNone(self.check())
        self.assertEqual(self.indexer.created, {})

    def test_an_outage_is_reported_once(self):
        self.state.set("cursor", NOW - 31 * 60)
        self.assertTrue(self.check())
        self.assertTrue(self.check(NOW + 600))
        doc, = self.indexer.created.values()
        self.assertEqual(doc["event"]["action"], wm.STALLED)
        self.state.set("cursor", NOW + 86400)  # it recovered, then stopped again
        self.check(NOW + 2 * 86400)
        self.assertEqual(len(self.indexer.created), 2)

    def test_a_service_that_never_worked(self):
        self.assertTrue(self.check())

    def test_off(self):
        self.assertIsNone(self.check(HEALTH_MINUTES=0))

    def test_the_health_rule_is_not_a_context(self):
        class Rules:
            def request(self, *_):
                return {"hits": {"hits": [{"_source": {"document": {"detection": {"selection": s}}}} for s in (
                    {"event.action": wm.STALLED}, {wm.TYPE_FIELD: "connection_login"})]}}, {}
        self.assertEqual(wm.Indexer(config(), Rules()).contexts(), {"connection_login"})


class Report(unittest.TestCase):
    def test_numbers_and_hostile_names(self):
        bucket = {"key": "ACME\x1b[2J", "doc_count": 5, "iocs": {"value": 2}, "hosts": {"value": 3},
                  "serious": {"doc_count": 1}, "refused": {"doc_count": 4}}

        class Answers:
            def search(self, body):
                return {"aggregations": {"org": {"buckets": [bucket]}, "event": {"buckets": []}}}
        found = wm.feed_report(Answers(), 7, NOW)
        text = wm.table("ORGANISATION", found["org"])
        self.assertEqual(text.splitlines()[1].split()[:5], ["5", "2", "3", "1", "4"])
        self.assertNotIn("\x1b", text)


class Sightings(unittest.TestCase):
    def test_off_by_default(self):
        s, http = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [attribute("5.5.5.5")])
        s.process(NOW - 60, NOW)
        s.send_sightings()
        self.assertEqual((http.sightings, s.state.pending_sightings()), ({}, []))

    def test_one_a_day_whatever_the_agents(self):
        ev = [event(NOW - 5, "1", "a", source={"ip": "5.5.5.5"}), event(NOW - 9, "2", "b", source={"ip": "5.5.5.5"}),
              event(NOW - 2 * 86400, "1", "c", source={"ip": "5.5.5.5"})]
        s, http = service(ev, [attribute("5.5.5.5")], SIGHTINGS=1)
        for _ in range(2):  # the second round has nothing to add
            s.process(NOW - 60, NOW)
            s.retro(3)
            s.send_sightings()
        self.assertEqual(len(http.sightings), 2)
        one = next(iter(http.sightings.values()))
        self.assertEqual((one["event"], one["attribute_uuid"], one["type"], one["source"]), ("7", "u1", "0", "wazuh"))
        self.assertNotIn("agent", str(http.sightings))
        self.assertEqual(s.state.pending_sightings(), [])

    def test_suppressed_events_still_count(self):
        ev = [event(NOW - 86400, "1", "a", source={"ip": "5.5.5.5"}), event(NOW - 5, "1", "b", source={"ip": "5.5.5.5"})]
        s, http = service(ev, [attribute("5.5.5.5")], SIGHTINGS=1, SUPPRESS_SECONDS=7 * 86400)
        s.process(NOW - 86460, NOW - 86000)
        self.assertEqual(s.process(NOW - 60, NOW)["events"], 0)
        s.send_sightings()
        self.assertEqual(len(http.sightings), 2)

    def test_failure_keeps_them_and_waits(self):
        t = [NOW]
        s, http = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [attribute("5.5.5.5")], lambda: t[0], SIGHTINGS=1)
        s.process(NOW - 60, NOW)
        http.refuse = 403
        s.send_sightings()
        self.assertEqual(len(s.state.pending_sightings()), 1)
        http.refuse = None
        s.send_sightings()  # too early
        self.assertEqual(http.sightings, {})
        t[0] += 61
        s.send_sightings()
        self.assertEqual(len(http.sightings), 1)

    def test_deleted_event_is_dropped(self):
        s, http = service([event(NOW - 5, source={"ip": "5.5.5.5"})], [attribute("5.5.5.5")], SIGHTINGS=1)
        s.process(NOW - 60, NOW)
        http.refuse = 405
        s.send_sightings()
        self.assertEqual(s.state.pending_sightings(), [])

    def test_key_without_permission(self):
        http = FakeMispHttp()
        wm.Misp(config(), http).check_sightings()
        http.role = {"perm_sighting": False}
        with self.assertRaises(SystemExit):
            wm.Misp(config(), http).check_sightings()


class States(unittest.TestCase):
    def each(self):
        yield wm.SqliteState(":memory:")
        yield wm.RedisState(config(), FakeRedis())

    def test_same_behaviour(self):
        for s in self.each():
            with self.subTest(type(s).__name__):
                s.hold()
                self.assertIsNone(s.get("cursor"))
                s.set("cursor", NOW + 0.25)
                self.assertEqual(s.get("cursor"), NOW + 0.25)
                s.store("ip", {"5.5.5.5": [{"uuid": "a"}], "9.9.9.9": []}, wm.time.time() + 99)
                self.assertEqual(s.cached("ip", ["5.5.5.5", "9.9.9.9", "1.1.1.1"], wm.time.time()),
                                 {"5.5.5.5": [{"uuid": "a"}], "9.9.9.9": []})
                self.assertEqual(s.last_reported("v"), {})
                s.report([("v", "1", NOW), ("v", "2", NOW - 1.5)])
                s.report([("v", "1", NOW + 9)])
                self.assertEqual(s.last_reported("v"), {"1": NOW + 9, "2": NOW - 1.5})
                rows = [("u1", "7", "a1", 5), ("u2", "8", "a2", 6)]
                s.queue_sightings(rows)
                self.assertEqual(sorted(tuple(x) for x in s.pending_sightings()), rows)
                s.sightings_done(["u1"])
                s.queue_sightings(rows)  # u1 was sent: it does not come back
                self.assertEqual([tuple(x) for x in s.pending_sightings()], rows[1:])
                s.purge(NOW, 60)
                s.release()

    def test_one_leader_and_takeover(self):
        redis = FakeRedis()
        a, b = wm.RedisState(config(), redis), wm.RedisState(config(), redis)
        a.hold()
        a.hold()
        with self.assertRaises(wm.NotLeader):
            b.hold()
        b.release()  # not its own: no effect
        with self.assertRaises(wm.NotLeader):
            b.hold()
        a.release()
        b.hold()
        with self.assertRaises(wm.NotLeader):
            a.hold()

    def test_standby_does_nothing_then_resumes(self):
        redis = FakeRedis()
        events = [event(NOW - 5, source={"ip": "5.5.5.5"})]
        (a, _), (b, http_b) = service(events, [attribute("5.5.5.5")]), service(events, [attribute("5.5.5.5")])
        a.state = wm.RedisState(config(), redis)
        b.state = wm.RedisState(config(), redis)
        a.poll()
        with self.assertRaises(wm.NotLeader):
            b.poll()
        self.assertEqual(http_b.bodies, [])
        a.state.release()
        b.poll()
        self.assertEqual((len(a.indexer.created), len(b.indexer.created)), (1, 0))  # already reported by a

    def test_redis_down_is_retried(self):
        redis = FakeRedis()
        redis.down = True
        with self.assertRaises(wm.RemoteError):
            wm.RedisState(config(), redis).hold()


class Mode(unittest.TestCase):
    def test_lists(self):
        full = ["geo"] + wm.NATIVE_IOC
        self.assertEqual(wm.native_enrichments(full, "replace"), ["geo"])
        self.assertEqual(wm.native_enrichments(["geo"], "enrich"), full)
        self.assertEqual(wm.native_enrichments(full, "enrich"), full)

    def test_bad_mode(self):
        with self.assertRaises(SystemExit):
            wm.load_config({"MODE": "x", "MISP_URL": "https://m", "MISP_API_KEY": "k", "INDEXER_PASSWORD": "p"})


if __name__ == "__main__":
    unittest.main()
