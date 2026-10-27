#!/usr/bin/env python3
"""
generate_custom_esql_rule_data.py — Chapter 15 data for the custom ES|QL rule

Generates events that trigger the custom ES|QL aggregation rule:

    Chapter 15 - Burst of Discovery Commands on a Host
    rule_id c15-esql-discovery-command-burst
    (rules/custom_esql_discovery_burst.json)

The rule counts how many *different* built-in Windows discovery tools
(whoami, ipconfig, systeminfo, net, nltest, tasklist, hostname, ...) each
user runs on each host, and alerts when the count reaches four or more
within one rule run.

Scenario
--------
Someone using s.kowalski's workstation opens a hidden PowerShell window and
runs six discovery tools in under a minute to learn about the user, the
computer, the network and the domain.

The baseline contains look-alike activity that must NOT alert:
    * The IT admin uses ipconfig, hostname and "net user <name> /domain"
      during normal work: at most three different tools across the whole
      week, and only one or two at a time.

Modes
-----
    python generate_custom_esql_rule_data.py            # 7-day baseline + historic attack
    python generate_custom_esql_rule_data.py --attack   # attack in the last 2 minutes
    python generate_custom_esql_rule_data.py --dry-run  # print samples, write nothing

Data produced
-------------
    logs-endpoint.events.process-ch15esql   (Windows, Elastic Defend format)

Requirements
------------
    pip install -r requirements.txt
"""

import argparse
import base64
import hashlib
import json
import random
import sys
import uuid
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
    "namespace": "ch15esql",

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

_DS_PROCESS = "endpoint.events.process"

_SID_PREFIX  = "S-1-5-21-1004336348-1177238915-682003330"
_SYSTEM_USER = {"name": "SYSTEM", "domain": "NT AUTHORITY", "id": "S-1-5-18"}

_WIN11 = {
    "type": "windows", "family": "windows", "platform": "windows",
    "name": "Windows 11 Pro", "version": "10.0",
    "full": "Windows 11 Pro 23H2 (10.0.22631.4317)",
    "kernel": "23H2 (10.0.22631.4317)",
}


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------

_HOSTS = [
    {
        "name": "wks-fin-01", "role": "workstation",
        "ip": "10.10.20.21", "mac": "00-50-56-a1-20-21",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000101",
        "agent_id": "c15a0001-0001-4001-8001-000000000101",
        "user": {"name": "a.patel", "domain": "CORP", "id": f"{_SID_PREFIX}-1104"},
    },
    {
        "name": "wks-fin-02", "role": "workstation",
        "ip": "10.10.20.22", "mac": "00-50-56-a1-20-22",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000102",
        "agent_id": "c15a0001-0001-4001-8001-000000000102",
        "user": {"name": "s.kowalski", "domain": "CORP", "id": f"{_SID_PREFIX}-1107"},
    },
    {
        "name": "wks-hr-01", "role": "workstation",
        "ip": "10.10.30.31", "mac": "00-50-56-a1-30-31",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000103",
        "agent_id": "c15a0001-0001-4001-8001-000000000103",
        "user": {"name": "l.nguyen", "domain": "CORP", "id": f"{_SID_PREFIX}-1112"},
    },
    {
        "name": "wks-it-01", "role": "admin",
        "ip": "10.10.40.41", "mac": "00-50-56-a1-40-41",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000104",
        "agent_id": "c15a0001-0001-4001-8001-000000000104",
        "user": {"name": "r.okafor", "domain": "CORP", "id": f"{_SID_PREFIX}-1120"},
    },
]

_HOST_BY_NAME = {h["name"]: h for h in _HOSTS}
_USER_NAMES   = [h["user"]["name"] for h in _HOSTS]


# ---------------------------------------------------------------------------
# Executables
# ---------------------------------------------------------------------------
# process.name keeps the on-disk casing (Office binaries are upper case), as
# Elastic Defend reports it.  ES|QL comparisons are case-sensitive, which is
# why the rule lower-cases process.name before comparing.

_EXE = {
    "explorer.exe":   r"C:\Windows\explorer.exe",
    "svchost.exe":    r"C:\Windows\System32\svchost.exe",
    "taskhostw.exe":  r"C:\Windows\System32\taskhostw.exe",
    "chrome.exe":     r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "OUTLOOK.EXE":    r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
    "WINWORD.EXE":    r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
    "EXCEL.EXE":      r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
    "ms-teams.exe":   r"C:\Program Files\WindowsApps\MSTeams_24277.3507.3205.5228_x64__8wekyb3d8bbwe\ms-teams.exe",
    "powershell.exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    "cmd.exe":        r"C:\Windows\System32\cmd.exe",
    "whoami.exe":     r"C:\Windows\System32\whoami.exe",
    "ipconfig.exe":   r"C:\Windows\System32\ipconfig.exe",
    "hostname.exe":   r"C:\Windows\System32\hostname.exe",
    "systeminfo.exe": r"C:\Windows\System32\systeminfo.exe",
    "net.exe":        r"C:\Windows\System32\net.exe",
    "nltest.exe":     r"C:\Windows\System32\nltest.exe",
    "tasklist.exe":   r"C:\Windows\System32\tasklist.exe",
}

_PE_NAMES = {
    "explorer.exe":   "EXPLORER.EXE",
    "WINWORD.EXE":    "WinWord.exe",
    "EXCEL.EXE":      "Excel.exe",
    "OUTLOOK.EXE":    "Outlook.exe",
    "powershell.exe": "PowerShell.EXE",
    "cmd.exe":        "Cmd.Exe",
    "systeminfo.exe": "sysinfo.exe",
    "nltest.exe":     "nltestrk.exe",
}

_USER_APPS = ["chrome.exe", "OUTLOOK.EXE", "WINWORD.EXE", "EXCEL.EXE", "ms-teams.exe"]


# ---------------------------------------------------------------------------
# Attack definition
# ---------------------------------------------------------------------------
# (offset_seconds, tool, args).  Six different tools: the rule fires at four.

_ATTACK = {
    "live_host":     "wks-fin-02",
    "historic_host": "wks-hr-01",
    "live_lead":     timedelta(minutes=2),   # live attack starts 2 minutes ago
}

_DISCOVERY_STEPS = [
    (10, "whoami.exe",     ["/all"]),                              # who am I?
    (17, "ipconfig.exe",   ["/all"]),                              # what network am I on?
    (30, "systeminfo.exe", []),                                    # what computer is this?
    (38, "net.exe",        ["group", "Domain Admins", "/domain"]),  # who are the admins?
    (46, "nltest.exe",     ["/domain_trusts"]),                    # what domains are there?
    (55, "tasklist.exe",   ["/v"]),                                # what is running?
]
_RULE_THRESHOLD = 4


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _entity_id() -> str:
    return base64.b64encode(uuid.UUID(int=random.getrandbits(128)).bytes).decode()


def _rand_pid() -> int:
    return random.randint(250, 4000) * 4


def _cmdline(executable: str, args_tail: list) -> str:
    parts = [f'"{executable}"'] + [f'"{a}"' if " " in a else a for a in args_tail]
    return " ".join(parts)


def _new_proc(name: str, args_tail: list, user: dict) -> dict:
    exe = _EXE[name]
    return {
        "entity_id":    _entity_id(),
        "pid":          _rand_pid(),
        "name":         name,
        "executable":   exe,
        "args":         [exe] + list(args_tail),
        "command_line": _cmdline(exe, args_tail),
        "user":         user,
    }


def _host_state(host: dict) -> dict:
    """Long-running parent processes (started before the window)."""
    return {
        "explorer": _new_proc("explorer.exe", [], host["user"]),
        "svchost":  _new_proc("svchost.exe", ["-k", "netsvcs", "-p", "-s", "Schedule"],
                              _SYSTEM_USER),
    }


def _is_business_hours(ts: datetime) -> bool:
    return ts.weekday() < 5 and 8 <= ts.hour < 18


# ---------------------------------------------------------------------------
# Document builder
# ---------------------------------------------------------------------------

def _process_doc(host: dict, ts: datetime, proc: dict, parent: dict) -> dict:
    """Process start event (logs-endpoint.events.process-*)."""
    return {
        "@timestamp": _fmt(ts),
        "ecs":   {"version": _ECS_VERSION},
        "agent": {"id": host["agent_id"], "type": "endpoint", "version": _AGENT_VERSION},
        "elastic": {"agent": {"id": host["agent_id"]}},
        "host": {
            "name":         host["name"],
            "hostname":     host["name"],
            "id":           host["id"],
            "ip":           [host["ip"]],
            "mac":          [host["mac"]],
            "architecture": "x86_64",
            "os":           dict(_WIN11),
        },
        "event": {
            "kind":     "event",
            "category": ["process"],
            "type":     ["start"],
            "action":   "start",
            "dataset":  _DS_PROCESS,
            "module":   "endpoint",
            "ingested": _fmt(ts + timedelta(milliseconds=random.randint(800, 4000))),
        },
        "message": "Endpoint process event",
        "user":    dict(proc["user"]),
        "process": {
            "entity_id":    proc["entity_id"],
            "pid":          proc["pid"],
            "name":         proc["name"],
            "executable":   proc["executable"],
            "command_line": proc["command_line"],
            "args":         proc["args"],
            "args_count":   len(proc["args"]),
            "pe":   {"original_file_name": _PE_NAMES.get(proc["name"], proc["name"])},
            "hash": {"sha256": hashlib.sha256(proc["executable"].lower().encode()).hexdigest()},
            "parent": {
                "entity_id":    parent["entity_id"],
                "pid":          parent["pid"],
                "name":         parent["name"],
                "executable":   parent["executable"],
                "command_line": parent["command_line"],
                "args":         parent["args"],
                "args_count":   len(parent["args"]),
            },
        },
        "data_stream": {"type": "logs", "dataset": _DS_PROCESS,
                        "namespace": CONFIG["namespace"]},
    }


def _spawn(docs: list, host: dict, ts: datetime, parent: dict,
           name: str, args_tail: list, user: dict = None) -> dict:
    proc = _new_proc(name, args_tail, user or parent["user"])
    docs.append(_process_doc(host, ts, proc, parent))
    return proc


# ---------------------------------------------------------------------------
# Baseline (benign) activity
# ---------------------------------------------------------------------------

def _admin_work(docs: list, host: dict, state: dict, ts: datetime) -> None:
    """
    Normal IT admin troubleshooting: one or two discovery tools at a time,
    drawn from only three (ipconfig, hostname, net user lookups).
    """
    shell = random.choice(["cmd.exe", "powershell.exe"])
    parent = _spawn(docs, host, ts, state["explorer"], shell, [])
    choices = [
        ("ipconfig.exe", ["/all"]),
        ("ipconfig.exe", ["/flushdns"]),
        ("hostname.exe", []),
        ("net.exe",      ["user", random.choice(_USER_NAMES), "/domain"]),
    ]
    picked = {}
    for name, args in random.sample(choices, k=random.randint(1, 2)):
        picked.setdefault(name, args)       # at most one run of each tool
    for name, args in picked.items():
        _spawn(docs, host, ts + timedelta(seconds=random.randint(5, 600)),
               parent, name, args)


def _baseline_hour(host: dict, state: dict, hour_start: datetime) -> list:
    docs = []

    def at() -> datetime:
        return hour_start + timedelta(seconds=random.randint(0, 3599),
                                      microseconds=random.randint(0, 999999))

    for _ in range(random.randint(1, 2)):
        _spawn(docs, host, at(), state["svchost"], "taskhostw.exe", [], _SYSTEM_USER)

    if _is_business_hours(hour_start):
        for _ in range(random.randint(2, 6)):
            _spawn(docs, host, at(), state["explorer"], random.choice(_USER_APPS), [])
        if host["role"] == "admin" and random.random() < 0.40:
            _admin_work(docs, host, state, at())
    return docs


# ---------------------------------------------------------------------------
# Attack
# ---------------------------------------------------------------------------

def _attack(host: dict, state: dict, start: datetime) -> list:
    """
      +0s    explorer.exe -> powershell.exe -W Hidden
      +10s   whoami.exe /all
      +17s   ipconfig.exe /all
      +30s   systeminfo.exe
      +38s   net.exe group "Domain Admins" /domain   (4th tool: custom ES|QL rule)
      +46s   nltest.exe /domain_trusts
      +55s   tasklist.exe /v
    """
    docs = []

    def t(seconds: int) -> datetime:
        return start + timedelta(seconds=seconds, microseconds=random.randint(0, 999999))

    ps = _spawn(docs, host, t(0), state["explorer"], "powershell.exe",
                ["-NoLogo", "-W", "Hidden"])
    for offset, name, args in _DISCOVERY_STEPS:
        _spawn(docs, host, t(offset), ps, name, args)
    return docs


def _timeline() -> list:
    rows = [(0, "explorer.exe starts powershell.exe -W Hidden", "")]
    for i, (offset, name, args) in enumerate(_DISCOVERY_STEPS, start=1):
        rule = ("Chapter 15 - Burst of Discovery Commands on a Host "
                f"({i} different tools)") if i == _RULE_THRESHOLD else ""
        rows.append((offset, f"powershell.exe runs {name} {' '.join(args)}".rstrip(), rule))
    return rows


# ---------------------------------------------------------------------------
# Index template setup
# ---------------------------------------------------------------------------
# Built from the built-in logs@ and ecs@ component templates plus a small
# custom component that pins the field types the rule relies on.  Priority
# 500 overrides the Elastic Defend package templates (priority 200) for this
# namespace only.

_BUILTIN_COMPONENTS = ["logs@mappings", "logs@settings", "ecs@mappings"]

_COMMAND_LINE_MAPPING = {"type": "wildcard", "fields": {"text": {"type": "match_only_text"}}}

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
            }},
            "host": {"properties": {
                "name": {"type": "keyword"},
                "ip":   {"type": "ip"},
                "os":   {"properties": {"type": {"type": "keyword"}}},
            }},
            "user":    {"properties": {"name": {"type": "keyword"}}},
            "process": {"properties": {
                "name":         {"type": "keyword"},
                "args":         {"type": "keyword"},
                "command_line": _COMMAND_LINE_MAPPING,
                "parent": {"properties": {
                    "name":         {"type": "keyword"},
                    "command_line": _COMMAND_LINE_MAPPING,
                }},
            }},
        }
    },
}


def setup_templates(es: Elasticsearch) -> None:
    ns        = CONFIG["namespace"]
    component = f"{ns}@custom"
    name      = f"logs-endpoint.events-{ns}"
    pattern   = f"logs-endpoint.events.*-{ns}"

    print("Setting up index templates...")
    es.cluster.put_component_template(name=component, template=_COMPONENT_TEMPLATE)
    es.indices.put_index_template(
        name=name,
        index_patterns=[pattern],
        data_stream={},
        priority=500,
        composed_of=_BUILTIN_COMPONENTS + [component],
        ignore_missing_component_templates=_BUILTIN_COMPONENTS,
        meta={"description": "Chapter 15 lab — custom ES|QL rule", "managed": False},
    )
    print(f"  Component template : {component}")
    print(f"  Index template     : {name}  ({pattern})")
    print()


def delete_existing_data(es: Elasticsearch) -> None:
    print("Removing previous data (delete_existing = True)...")
    name = f"logs-{_DS_PROCESS}-{CONFIG['namespace']}"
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
    return day.replace(hour=14, minute=12, second=0, microsecond=0)


def _baseline_docs(window_start: datetime, window_end: datetime):
    start_str, end_str = _fmt(window_start), _fmt(window_end)
    first = window_start.replace(minute=0, second=0, microsecond=0)
    for host in _HOSTS:
        state = _host_state(host)
        ts = first
        while ts <= window_end:
            for doc in _baseline_hour(host, state, ts):
                if start_str <= doc["@timestamp"] <= end_str:
                    yield doc
            ts += timedelta(hours=1)
        if CONFIG["historic_attack"] and host["name"] == _ATTACK["historic_host"]:
            yield from _attack(host, state, _historic_start(window_end))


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

def print_timeline(host_name: str, start: datetime) -> None:
    print(f"Attack on {host_name}:")
    for offset, desc, rule in _timeline():
        ts = start + timedelta(seconds=offset)
        print(f"  {ts.strftime('%Y-%m-%d %H:%M:%S')}  {desc}")
        if rule:
            print(f"  {'':19}  -> triggers {rule}")
    print()


def run_dry_run() -> None:
    now   = datetime.now(tz=timezone.utc).replace(microsecond=0)
    host  = _HOST_BY_NAME[_ATTACK["live_host"]]
    start = now - _ATTACK["live_lead"]
    docs  = _attack(host, _host_state(host), start)
    print("Sample documents (dry run — nothing will be written to Elasticsearch)\n")
    print("--- powershell.exe runs whoami.exe ---")
    print(json.dumps(docs[1], indent=2))
    print()
    print_timeline(host["name"], start)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Chapter 15 — generate data for the custom ES|QL aggregation rule.")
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
    print("  Chapter 15 — Custom ES|QL Rule Data Generator")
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
        random.seed()   # fresh ids on every run so each run creates new alerts
        start = datetime.now(tz=timezone.utc) - _ATTACK["live_lead"]
        host  = _HOST_BY_NAME[_ATTACK["live_host"]]
        print_timeline(host["name"], start)
        print("Indexing attack events...")
        index_docs(es, _attack(host, _host_state(host), start))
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
        print_timeline(_ATTACK["historic_host"], _historic_start(window_end))
    index_docs(es, _baseline_docs(window_start, window_end))

    print()
    print("Data stream ready:")
    print(f"  logs-{_DS_PROCESS}-{ns}")
    print()
    print("Next steps:")
    print("  1. Run:  python generate_custom_esql_rule_data.py --attack")


if __name__ == "__main__":
    main()
