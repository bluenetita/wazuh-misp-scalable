#!/usr/bin/env python3
"""Check a running installation, from an event to its finding. Run as root on the Wazuh host.

    sudo python3 tests/live.py ADDRESS

ADDRESS is a public IP that MISP matches now. Four made-up events with it are indexed, for an
agent that does not exist. Each must raise one finding, at the level of its context; without the
context rules, one finding stands for all. What the test wrote is deleted at the end, whatever the
result. With SIGHTINGS=1 it refuses to run: MISP would record a sighting that never happened.
"""
import argparse
import os
import sys
import time
import uuid

sys.path.insert(0, "/opt/wazuh-misp")
import wazuh_misp as wm  # noqa: E402

CONF = "/etc/wazuh-misp"
LOCAL = "10.255.255.5"


def read_env(path):
    with open(path, encoding="utf-8") as f:
        lines = [line.strip() for line in f]
    return dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))


def samples(address):
    """One event for each context, and one that belongs to none."""
    return [
        {"source": {"ip": address}, "event": {"category": ["authentication"], "outcome": "success"}},
        {"source": {"ip": address}, "event": {"category": ["authentication"], "outcome": "failure"}},
        {"source": {"ip": LOCAL, "port": 45000}, "destination": {"ip": address, "port": 443}},
        {"source": {"ip": LOCAL, "port": 443}, "destination": {"ip": address, "port": 51000}},
    ]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("address")
    p.add_argument("--admin-env", default="/etc/wazuh-indexer/export/credentials.env")
    p.add_argument("--timeout", type=int, default=240, help="seconds to wait for the findings")
    args = p.parse_args()
    if not wm.normalize(wm.IP, args.address):
        p.error("a public IP address is required")
    cfg = wm.load_config({**read_env(f"{CONF}/wazuh-misp.env"), "CREDENTIALS_DIRECTORY": f"{CONF}/credentials"})
    if cfg["SIGHTINGS"]:
        p.error("SIGHTINGS=1: turn it off for the test")
    if not wm.Misp(cfg).lookup(wm.IP, [args.address])[args.address]:
        p.error(f"MISP does not match {args.address}: see docs/TROUBLESHOOTING.md")
    # the service's own account: if it cannot see the rules, the service does not use them
    rules = wm.Indexer(cfg).contexts()
    want = sorted(["medium"] + [wm.CONTEXT_RULES[c][0] for c in wm.context_queries([]) if c in rules])
    password = read_env(args.admin_env)["WAZUH_INDEXER_ADMIN_PASSWORD"].strip("\"'")
    admin = wm.Indexer({**cfg, "INDEXER_USER": "admin", "INDEXER_PASSWORD": password,
                        "OUTPUT_INDEX": "wazuh-events-v5-system-activity"})

    # a new agent for each run: nothing is suppressed, and only this run is deleted
    agent = f"live-test-{uuid.uuid4().hex[:12]}"
    mine = {"query": {"term": {"wazuh.agent.id": agent}}}

    def levels():
        answer, _ = admin.http.request("POST", "/wazuh-findings-v5-*/_search", {"size": 50, **mine})
        return sorted(h["_source"]["wazuh"]["rule"]["level"] for h in answer["hits"]["hits"])

    start = time.time()
    try:
        admin.create([(uuid.uuid4().hex, {
            "@timestamp": wm.iso(start), **sample,
            "wazuh": {"agent": {"id": agent, "name": agent}, "integration": {"name": "live-test"}},
        }) for sample in samples(args.address)])
        while len(levels()) < len(want) and time.time() < start + args.timeout:
            time.sleep(5)
        seconds = round(time.time() - start)
        # the service reads the time of a match in a short form: a wrong one would silence the next matches
        reader = wm.Indexer(cfg)
        found = reader.latest_per_agent(["source.ip"], {args.address: {args.address}}, start - 1, start + 1)
        hit = next(hit for who, _, hit in found[args.address] if who == agent)
        time_ok = wm.parse_time(hit["fields"]["@timestamp"][0]) == wm.parse_time(wm.iso(start))
        time.sleep(65)  # a duplicate would come with the next run of a detector
        got = levels()
    finally:
        for index in ("wazuh-events-v5-*", "wazuh-findings-v5-*"):
            admin.http.request("POST", f"/{index}/_delete_by_query?refresh=true&conflicts=proceed", mine)
    if not time_ok:
        print("FAILED: the time of a match is not that of its event")
    print(f"{'ok' if got == want else 'FAILED'}: expected {want}, found {got} in {seconds}s")
    return got != want or not time_ok


if __name__ == "__main__":
    if os.geteuid():
        sys.exit("run as root")
    sys.exit(main())
