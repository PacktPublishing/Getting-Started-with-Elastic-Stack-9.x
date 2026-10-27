#!/usr/bin/env python3
"""
generate_custom_query_rule_data.py — Chapter 15 data for the custom query rule

Generates Linux authentication events that trigger the custom query rule:

    Chapter 15 - SSH Login as Root
    rule_id c15-query-ssh-root-login
    (rules/custom_query_ssh_root_login.json)

The rule is a simple KQL query: alert on every successful SSH login where
the account is "root".

Scenario
--------
Someone on the internet tries a few passwords for the root account on the
Linux web server, then gets in.

The baseline contains look-alike activity that must NOT alert:
    * The IT admin signs in as "deploy" every working day (user.name is not root).
    * The IT admin runs commands with sudo, which act as root but are not SSH
      logins (user.name is deploy; root is in user.effective.name).
    * Internet scanners try to log in as root a few times a day and fail
      (event.outcome is failure).

Modes
-----
    python generate_custom_query_rule_data.py            # 7-day baseline + historic attack
    python generate_custom_query_rule_data.py --attack   # attack in the last 2 minutes
    python generate_custom_query_rule_data.py --dry-run  # print samples, write nothing

Data produced
-------------
    logs-system.auth-ch15query   (Linux, System integration format)

Requirements
------------
    pip install -r requirements.txt
"""

import argparse
import json
import random
import sys
import urllib3
from datetime import datetime, timedelta, timezone

try:
    from elasticsearch import Elasticsearch
    from elasticsearch.helpers import bulk
except ImportError:
    sys.exit(
        "The Elasticsearch Python client is required.\n"
        "Run:  pip install -r requirements.txt"
    )

# =============================================================================
# CONFIGURATION — edit this block before running
# =============================================================================
CONFIG = {
    # Elasticsearch endpoint (include scheme and port)
    "es_url": "https://127.0.0.1:9200",

    # Authentication.
    # Option 1 (recommended): paste the base64-encoded id:api_key value here.
    # Option 2: leave api_key blank and fill in username + password instead.
    "api_key":  "",
    "username": "elastic",
    "password": "",

    # Set to True if your cluster uses a valid, trusted TLS certificate.
    # Leave as False for self-signed certificates in lab environments.
    "verify_ssl": False,

    # Days of benign baseline activity to generate.
    "days": 7,

    # Documents sent per bulk request.
    "batch_size": 500,

    # Data stream namespace.  Each Chapter 15 script uses its own namespace
    # so the scripts never overwrite each other's data.
    "namespace": "ch15query",

    # Inject one copy of the attack into the baseline so Rule Preview has
    # something to find.
    "historic_attack": True,
    "historic_attack_days_ago": 2,

    # Delete this script's data stream before generating the baseline, so
    # re-running does not duplicate data.  Attack mode never deletes anything.
    "delete_existing": True,

    # Seed for the random number generator (reproducible baseline).
    "random_seed": 15,

    # Set to True to print sample documents and exit without indexing.
    "dry_run": False,
}
# =============================================================================

# ---------------------------------------------------------------------------
# Module-level constants
# ---------------------------------------------------------------------------

_AGENT_VERSION = "9.0.0"
_ECS_VERSION   = "9.0.0"

_DS_AUTH = "system.auth"

_HOST = {
    "name": "srv-web-01",
    "ip": "10.10.0.40", "mac": "00-50-56-a1-00-40",
    "id": "3f6c2a1e-15a1-4c1d-9b11-000000000106",
    "agent_id": "c15a0001-0001-4001-8001-000000000106",
    "os": {
        "type": "linux", "family": "debian", "platform": "ubuntu",
        "name": "Ubuntu", "version": "24.04.1 LTS (Noble Numbat)",
        "kernel": "6.8.0-45-generic",
    },
}

_DEPLOY_USER = "deploy"
_ADMIN_IP    = "10.10.40.41"    # wks-it-01, the IT admin's workstation

# Internet addresses use the IANA documentation ranges (RFC 5737), so the
# dataset never contains a real public IP address.
_SCANNER_IPS = ["198.51.100.17", "198.51.100.93", "192.0.2.144", "192.0.2.201"]

_SUDO_COMMANDS = [
    "/usr/bin/systemctl restart nginx",
    "/usr/bin/systemctl status nginx",
    "/usr/bin/apt list --upgradable",
    "/usr/bin/tail -n 100 /var/log/nginx/error.log",
]


# ---------------------------------------------------------------------------
# Attack definition
# ---------------------------------------------------------------------------
# Three wrong passwords for root, then a successful login.

_ATTACK = {
    "source_ip":     "203.0.113.45",
    "live_lead":     timedelta(minutes=2),   # live attack starts 2 minutes ago
}

_FAILED_OFFSETS  = [0, 6, 13]
_SUCCESS_OFFSET  = 21


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _is_business_hours(ts: datetime) -> bool:
    return ts.weekday() < 5 and 8 <= ts.hour < 18


# ---------------------------------------------------------------------------
# Linux auth.log events (logs-system.auth-*)
# ---------------------------------------------------------------------------
# These mirror what the System integration's ingest pipeline produces when it
# parses /var/log/auth.log, including event.category, event.action and outcome.

def _auth_doc(ts: datetime, program: str, message: str, category: list,
              etype: list, action: str = None, outcome: str = None) -> dict:
    host   = _HOST
    pid    = random.randint(1000, 99999)
    ts_sys = f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')}"
    event = {
        "original": f"{ts_sys} {host['name']} {program}[{pid}]: {message}",
        "kind":     "event",
        "category": category,
        "type":     etype,
        "dataset":  _DS_AUTH,
        "module":   "system",
        "timezone": "+00:00",
        "ingested": _fmt(ts + timedelta(milliseconds=random.randint(800, 4000))),
    }
    if action:
        event["action"] = action
    if outcome:
        event["outcome"] = outcome
    return {
        "@timestamp": _fmt(ts),
        "ecs":   {"version": _ECS_VERSION},
        "agent": {"id": host["agent_id"], "name": host["name"],
                  "type": "filebeat", "version": _AGENT_VERSION},
        "elastic": {"agent": {"id": host["agent_id"]}},
        "host": {
            "name":         host["name"],
            "hostname":     host["name"],
            "id":           host["id"],
            "ip":           [host["ip"]],
            "mac":          [host["mac"]],
            "architecture": "x86_64",
            "os":           dict(host["os"]),
        },
        "event":   event,
        "input":   {"type": "filestream"},
        "log":     {"file": {"path": "/var/log/auth.log"},
                    "syslog": {"appname": program}},
        "message": message,
        "process": {"name": program, "pid": pid},
        "related": {"hosts": [host["name"]]},
        "data_stream": {"type": "logs", "dataset": _DS_AUTH,
                        "namespace": CONFIG["namespace"]},
    }


def _ssh_login_doc(ts: datetime, user: str, src_ip: str,
                   method: str, success: bool) -> dict:
    port = random.randint(40000, 65000)
    if success:
        msg = f"Accepted {method} for {user} from {src_ip} port {port} ssh2"
        doc = _auth_doc(ts, "sshd", msg, ["authentication", "session"],
                        ["info"], "ssh_login", "success")
        ssh_event = "Accepted"
    else:
        msg = f"Failed {method} for {user} from {src_ip} port {port} ssh2"
        doc = _auth_doc(ts, "sshd", msg, ["authentication"],
                        ["info"], "ssh_login", "failure")
        ssh_event = "Failed"
    doc["system"] = {"auth": {"ssh": {"event": ssh_event, "method": method}}}
    doc["user"]   = {"name": user}
    doc["source"] = {"address": src_ip, "ip": src_ip, "port": port}
    doc["related"].update({"user": [user], "ip": [src_ip]})
    return doc


def _sudo_doc(ts: datetime, user: str, command: str) -> dict:
    pwd = f"/home/{user}"
    msg = f"{user} : TTY=pts/0 ; PWD={pwd} ; USER=root ; COMMAND={command}"
    doc = _auth_doc(ts, "sudo", msg, ["process"], ["start"])
    doc["user"]   = {"name": user, "effective": {"name": "root"}}
    doc["system"] = {"auth": {"sudo": {"tty": "pts/0", "pwd": pwd,
                                       "user": "root", "command": command}}}
    doc["related"]["user"] = [user, "root"]
    return doc


# ---------------------------------------------------------------------------
# Baseline (benign) activity
# ---------------------------------------------------------------------------

def _baseline_hour(hour_start: datetime) -> list:
    docs = []

    def at() -> datetime:
        return hour_start + timedelta(seconds=random.randint(0, 3599),
                                      microseconds=random.randint(0, 999999))

    # Internet scanners guessing the root password: always fail
    if random.random() < 0.25:
        ts = at()
        ip = random.choice(_SCANNER_IPS)
        for _ in range(random.randint(1, 3)):
            docs.append(_ssh_login_doc(ts, "root", ip, "password", success=False))
            ts += timedelta(seconds=random.randint(2, 8))

    # IT admin: SSH as deploy, then a few sudo commands
    if _is_business_hours(hour_start) and random.random() < 0.40:
        ts = hour_start + timedelta(seconds=random.randint(0, 3000))
        docs.append(_ssh_login_doc(ts, _DEPLOY_USER, _ADMIN_IP, "publickey", success=True))
        for cmd in random.sample(_SUDO_COMMANDS, k=random.randint(1, 3)):
            ts += timedelta(seconds=random.randint(10, 240))
            docs.append(_sudo_doc(ts, _DEPLOY_USER, cmd))
    return docs


# ---------------------------------------------------------------------------
# Attack
# ---------------------------------------------------------------------------

def _attack(start: datetime) -> list:
    """
      +0s, +6s, +13s  Failed password for root from 203.0.113.45
      +21s            Accepted password for root from 203.0.113.45  (custom query rule)
    """
    def t(seconds: int) -> datetime:
        return start + timedelta(seconds=seconds, microseconds=random.randint(0, 999999))

    ip   = _ATTACK["source_ip"]
    docs = [_ssh_login_doc(t(o), "root", ip, "password", success=False)
            for o in _FAILED_OFFSETS]
    docs.append(_ssh_login_doc(t(_SUCCESS_OFFSET), "root", ip, "password", success=True))
    return docs


def _timeline() -> list:
    ip = _ATTACK["source_ip"]
    rows = [(o, f"sshd: Failed password for root from {ip}", "") for o in _FAILED_OFFSETS]
    rows.append((_SUCCESS_OFFSET, f"sshd: Accepted password for root from {ip}",
                 "Chapter 15 - SSH Login as Root"))
    return rows


# ---------------------------------------------------------------------------
# Index template setup
# ---------------------------------------------------------------------------
# Built from the built-in logs@ and ecs@ component templates plus a small
# custom component that pins the field types the rule relies on.  Priority
# 500 overrides the System integration templates (priority 200) for this
# namespace only.

_BUILTIN_COMPONENTS = ["logs@mappings", "logs@settings", "ecs@mappings"]

_COMPONENT_TEMPLATE = {
    "settings": {"index.number_of_shards": 1, "index.auto_expand_replicas": "0-1"},
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "event": {"properties": {
                "ingested": {"type": "date"},
                "category": {"type": "keyword"},
                "type":     {"type": "keyword"},
                "action":   {"type": "keyword"},
                "outcome":  {"type": "keyword"},
            }},
            "host": {"properties": {
                "name": {"type": "keyword"},
                "ip":   {"type": "ip"},
                "os":   {"properties": {"type": {"type": "keyword"}}},
            }},
            "user": {"properties": {
                "name":      {"type": "keyword"},
                "effective": {"properties": {"name": {"type": "keyword"}}},
            }},
            "source": {"properties": {
                "ip":      {"type": "ip"},
                "address": {"type": "keyword"},
                "port":    {"type": "long"},
            }},
        }
    },
}


def setup_templates(es: Elasticsearch) -> None:
    ns        = CONFIG["namespace"]
    component = f"{ns}@custom"
    name      = f"logs-system.auth-{ns}"
    pattern   = f"logs-system.auth-{ns}"

    print("Setting up index templates...")
    es.cluster.put_component_template(name=component, template=_COMPONENT_TEMPLATE)
    es.indices.put_index_template(
        name=name,
        index_patterns=[pattern],
        data_stream={},
        priority=500,
        composed_of=_BUILTIN_COMPONENTS + [component],
        ignore_missing_component_templates=_BUILTIN_COMPONENTS,
        meta={"description": "Chapter 15 lab — custom query rule", "managed": False},
    )
    print(f"  Component template : {component}")
    print(f"  Index template     : {name}  ({pattern})")
    print()


def delete_existing_data(es: Elasticsearch) -> None:
    print("Removing previous data (delete_existing = True)...")
    name = f"logs-{_DS_AUTH}-{CONFIG['namespace']}"
    resp = es.options(ignore_status=404).indices.delete_data_stream(name=name)
    print(f"  {name:<45} {'deleted' if resp.meta.status == 200 else 'not present'}")
    print()


# ---------------------------------------------------------------------------
# Bulk indexing
# ---------------------------------------------------------------------------

def _action(doc: dict) -> dict:
    ds = doc["data_stream"]
    return {"_index": f"logs-{ds['dataset']}-{ds['namespace']}",
            "_op_type": "create", "_source": doc}


def _historic_start(window_end: datetime) -> datetime:
    day = window_end - timedelta(days=CONFIG["historic_attack_days_ago"])
    return day.replace(hour=2, minute=37, second=0, microsecond=0)


def _baseline_docs(window_start: datetime, window_end: datetime):
    start_str, end_str = _fmt(window_start), _fmt(window_end)
    ts = window_start.replace(minute=0, second=0, microsecond=0)
    while ts <= window_end:
        for doc in _baseline_hour(ts):
            if start_str <= doc["@timestamp"] <= end_str:
                yield doc
        ts += timedelta(hours=1)
    if CONFIG["historic_attack"]:
        yield from _attack(_historic_start(window_end))


def index_docs(es: Elasticsearch, docs) -> None:
    indexed, errors, batch = 0, 0, []

    def flush():
        nonlocal indexed, errors
        try:
            ok, failed = bulk(es, batch, raise_on_error=False)
            indexed += ok
            if failed and errors == 0:
                print(f"\n  [FIRST ERROR] {json.dumps(failed[0])[:400]}")
            errors += len(failed)
        except Exception as exc:
            print(f"\n  [ERROR] {exc}")
            errors += len(batch)
        print(f"\r  Indexed: {indexed:,}   Errors: {errors}", end="", flush=True)

    for doc in docs:
        batch.append(_action(doc))
        if len(batch) >= CONFIG["batch_size"]:
            flush()
            batch = []
    if batch:
        flush()
    print(f"\r  Indexed: {indexed:,}   Errors: {errors}          ")


# ---------------------------------------------------------------------------
# Elasticsearch client
# ---------------------------------------------------------------------------

def build_client() -> Elasticsearch:
    kwargs = {
        "hosts":           [CONFIG["es_url"]],
        "verify_certs":    CONFIG["verify_ssl"],
        "ssl_show_warn":   CONFIG["verify_ssl"],
        "request_timeout": 30,
    }
    if CONFIG.get("api_key"):
        kwargs["api_key"] = CONFIG["api_key"]
    elif CONFIG.get("password"):
        kwargs["basic_auth"] = (CONFIG["username"], CONFIG["password"])
    else:
        sys.exit("No credentials found in CONFIG.\nSet api_key, or set username and password.")
    return Elasticsearch(**kwargs)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def print_timeline(start: datetime) -> None:
    print(f"Attack on {_HOST['name']}:")
    for offset, desc, rule in _timeline():
        ts = start + timedelta(seconds=offset)
        print(f"  {ts.strftime('%Y-%m-%d %H:%M:%S')}  {desc}")
        if rule:
            print(f"  {'':19}  -> triggers {rule}")
    print()


def run_dry_run() -> None:
    now   = datetime.now(tz=timezone.utc).replace(microsecond=0)
    start = now - _ATTACK["live_lead"]
    docs  = _attack(start)
    print("Sample documents (dry run — nothing will be written to Elasticsearch)\n")
    print("--- Failed root login (does not alert) ---")
    print(json.dumps(docs[0], indent=2))
    print()
    print("--- Successful root login (alerts) ---")
    print(json.dumps(docs[-1], indent=2))
    print()
    print("--- sudo by deploy (does not alert) ---")
    print(json.dumps(_sudo_doc(now, _DEPLOY_USER, _SUDO_COMMANDS[0]), indent=2))
    print()
    print_timeline(start)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Chapter 15 — generate data for the custom query (KQL) rule.")
    parser.add_argument("--attack", action="store_true",
                        help="inject the attack now (last 2 minutes); no baseline is generated")
    parser.add_argument("--dry-run", action="store_true",
                        help="print sample documents and the attack timeline, then exit")
    return parser.parse_args()


def main():
    args = parse_args()
    if not CONFIG["verify_ssl"]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    print("=" * 65)
    print("  Chapter 15 — Custom Query Rule Data Generator")
    print("=" * 65)
    print()

    if args.dry_run or CONFIG["dry_run"]:
        random.seed(CONFIG.get("random_seed"))
        run_dry_run()
        return

    es = build_client()
    try:
        info = es.info()
        print(f"Connected : {info['name']}")
        print(f"Version   : Elasticsearch {info['version']['number']}")
        print()
    except Exception as exc:
        sys.exit(f"Connection failed: {exc}")

    setup_templates(es)
    ns = CONFIG["namespace"]

    if args.attack:
        random.seed()
        start = datetime.now(tz=timezone.utc) - _ATTACK["live_lead"]
        print_timeline(start)
        print("Indexing attack events...")
        index_docs(es, _attack(start))
        print()
        print("Done.  The rule runs every 5 minutes and looks back 9 minutes,")
        print("so the alert appears in Security -> Alerts within about 5 minutes.")
        return

    random.seed(CONFIG.get("random_seed"))
    window_end   = datetime.now(tz=timezone.utc).replace(second=0, microsecond=0)
    window_start = window_end - timedelta(days=CONFIG["days"])

    if CONFIG["delete_existing"]:
        delete_existing_data(es)

    print(f"Generating baseline: {window_start:%Y-%m-%d %H:%M} -> {window_end:%Y-%m-%d %H:%M} UTC")
    print()
    if CONFIG["historic_attack"]:
        print_timeline(_historic_start(window_end))
    index_docs(es, _baseline_docs(window_start, window_end))

    print()
    print("Data stream ready:")
    print(f"  logs-{_DS_AUTH}-{ns}")
    print()
    print("Next steps:")
    print("  1. Run:  python generate_custom_query_rule_data.py --attack")


if __name__ == "__main__":
    main()
