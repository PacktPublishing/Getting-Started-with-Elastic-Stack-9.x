#!/usr/bin/env python3
"""
generate_workflow_response_action_data.py — Chapter 16 data for the workflow response action

Generates Elastic Defend DNS, network and process events that trigger the
custom query rule:

    Chapter 16 - DNS Lookup of Known Malicious Domain
    rule_id c16-query-known-malicious-domain
    (rules/dns_known_malicious_domain.json)

The rule's alert is the starting point for the workflow:

    Chapter 16 - VirusTotal Domain Enrichment
    (workflows/chapter16_virustotal_domain_enrichment.yaml)

The workflow looks up the domain in VirusTotal, opens a case with the alert
and the domain attached, and adds the VirusTotal report to the case.  It runs
automatically as a rule action, or manually from the alert with
Take action -> Run workflow.

Scenario
--------
The HR user l.nguyen on wks-hr-01 clicks a link in a phishing email.  Outlook
opens the link in Microsoft Edge, and Edge looks up malware.wicar.org: a
domain on the company's blocklist of known malicious domains.

The baseline contains normal DNS traffic that must NOT alert:
    * Browsers, Outlook, Teams and Windows services looking up the sites and
      services they use every day.
    * The IT admin looking up www.virustotal.com to check a domain by hand.
      Visiting VirusTotal is not the same as visiting the domain.

malware.wicar.org is a real, long-standing test site that security vendors
deliberately flag, so VirusTotal has a report for it.  The script never
contacts it: every event is synthetic, and the address it resolves to comes
from the IANA documentation ranges.

Modes
-----
    python generate_workflow_response_action_data.py            # 7-day baseline + historic attack
    python generate_workflow_response_action_data.py --attack   # attack in the last 2 minutes
    python generate_workflow_response_action_data.py --dry-run  # print samples, write nothing

Data produced
-------------
    logs-endpoint.events.process-ch16workflow   (Windows, Elastic Defend format)
    logs-endpoint.events.network-ch16workflow   (Windows, Elastic Defend format)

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

    # Data stream namespace.  Each Chapter 16 script uses its own namespace
    # so the scripts never overwrite each other's data.
    "namespace": "ch16workflow",

    # The known malicious domain the attack looks up.  The workflow sends it
    # to VirusTotal, so it must be a real domain that VirusTotal has a report
    # for.  If you change it, change the domain in the rule query too.
    "malicious_domain": "malware.wicar.org",

    # Inject one copy of the attack into the baseline so Rule Preview has
    # something to find.
    "historic_attack": True,
    "historic_attack_days_ago": 2,

    # Delete this script's data streams before generating the baseline, so
    # re-running does not duplicate data.  Attack mode never deletes anything.
    "delete_existing": True,

    # Seed for the random number generator (reproducible baseline).
    "random_seed": 16,

    # Set to True to print sample documents and exit without indexing.
    "dry_run": False,
}
# =============================================================================

# ---------------------------------------------------------------------------
# Module-level constants
# ---------------------------------------------------------------------------

_AGENT_VERSION = "9.4.2"
_ECS_VERSION   = "9.0.0"

_DS_PROCESS = "endpoint.events.process"
_DS_NETWORK = "endpoint.events.network"

_RULE_NAME = "Chapter 16 - DNS Lookup of Known Malicious Domain"

_SID_PREFIX  = "S-1-5-21-1004336348-1177238915-682003330"
_SYSTEM_USER = {"name": "SYSTEM", "domain": "NT AUTHORITY", "id": "S-1-5-18"}
_NETWORK_SERVICE = {"name": "NETWORK SERVICE", "domain": "NT AUTHORITY", "id": "S-1-5-20"}

_WIN11 = {
    "type": "windows", "family": "windows", "platform": "windows",
    "name": "Windows 11 Pro", "version": "10.0",
    "full": "Windows 11 Pro 23H2 (10.0.22631.4317)",
    "kernel": "23H2 (10.0.22631.4317)",
}


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------
# Same names, users and host.id values as Chapter 15 and the other Chapter 16
# labs.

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


# ---------------------------------------------------------------------------
# Executables
# ---------------------------------------------------------------------------

_EXE = {
    "explorer.exe": r"C:\Windows\explorer.exe",
    "svchost.exe":  r"C:\Windows\System32\svchost.exe",
    "chrome.exe":   r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "msedge.exe":   r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "OUTLOOK.EXE":  r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
    "ms-teams.exe": r"C:\Program Files\WindowsApps\MSTeams_24277.3507.3205.5228_x64__8wekyb3d8bbwe\ms-teams.exe",
}

_PE_NAMES = {
    "explorer.exe": "EXPLORER.EXE",
    "OUTLOOK.EXE":  "Outlook.exe",
}


# ---------------------------------------------------------------------------
# Destinations
# ---------------------------------------------------------------------------
# Internet addresses use the IANA documentation ranges (RFC 5737), so the
# dataset never contains a real public IP address.

# Domains each application looks up: (domain, address)
_APP_DOMAINS = {
    "chrome.exe": [
        ("www.google.com",            "192.0.2.10"),
        ("www.bbc.co.uk",             "198.51.100.30"),
        ("fonts.gstatic.com",         "192.0.2.11"),
    ],
    "msedge.exe": [
        ("login.microsoftonline.com", "192.0.2.22"),
        ("www.linkedin.com",          "198.51.100.31"),
        ("corp-my.sharepoint.com",    "192.0.2.23"),
    ],
    "OUTLOOK.EXE": [
        ("outlook.office365.com",     "192.0.2.20"),
    ],
    "ms-teams.exe": [
        ("teams.microsoft.com",       "192.0.2.21"),
    ],
}

# Windows services, around the clock
_SERVICE_DOMAINS = [
    ("settings-win.data.microsoft.com", "192.0.2.40"),
    ("wdcp.microsoft.com",              "192.0.2.41"),
    ("ctldl.windowsupdate.com",         "192.0.2.42"),
]

# The IT admin only: checks domains by hand on the VirusTotal website
_VIRUSTOTAL_SITE = ("www.virustotal.com", "198.51.100.70")

# Applications users launch from Explorer: (weight, name, lookups)
_USER_APPS = [
    (35, "chrome.exe",   (2, 6)),
    (25, "msedge.exe",   (2, 5)),
    (25, "OUTLOOK.EXE",  (1, 3)),
    (15, "ms-teams.exe", (1, 3)),
]
_USER_APP_WEIGHTS = [a[0] for a in _USER_APPS]


# ---------------------------------------------------------------------------
# Attack definition
# ---------------------------------------------------------------------------
# A phishing link opened from Outlook.  The resolved address is fictional:
# the workflow only sends the domain name to VirusTotal.

_ATTACK = {
    "live_host":     "wks-hr-01",
    "historic_host": "wks-fin-02",
    "resolved_ip":   "203.0.113.45",
    "url_path":      "/invoice/INV-20931",
    "live_lead":     timedelta(minutes=2),   # live attack starts 2 minutes ago
}

_EDGE_OFFSET       = 0
_LOOKUP_OFFSET     = 1
_CONNECTION_OFFSET = 2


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
    """Long-running processes (started before the window)."""
    return {
        "explorer": _new_proc("explorer.exe", [], host["user"]),
        "outlook":  _new_proc("OUTLOOK.EXE", [], host["user"]),
        "dnscache": _new_proc("svchost.exe", ["-k", "NetworkService", "-p", "-s", "Dnscache"],
                              _NETWORK_SERVICE),
    }


def _is_business_hours(ts: datetime) -> bool:
    return ts.weekday() < 5 and 8 <= ts.hour < 18


def _domain() -> str:
    return CONFIG["malicious_domain"].strip().lower()


# ---------------------------------------------------------------------------
# Document builders
# ---------------------------------------------------------------------------

def _base_fields(host: dict, ts: datetime, dataset: str, category: str,
                 types: list, action: str) -> dict:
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
            "category": [category],
            "type":     types,
            "action":   action,
            "dataset":  dataset,
            "module":   "endpoint",
            "ingested": _fmt(ts + timedelta(milliseconds=random.randint(800, 4000))),
        },
        "data_stream": {"type": "logs", "dataset": dataset,
                        "namespace": CONFIG["namespace"]},
    }


def _process_ref(proc: dict) -> dict:
    return {
        "entity_id":  proc["entity_id"],
        "pid":        proc["pid"],
        "name":       proc["name"],
        "executable": proc["executable"],
    }


def _process_doc(host: dict, ts: datetime, proc: dict, parent: dict) -> dict:
    """Process start event (logs-endpoint.events.process-*)."""
    doc = _base_fields(host, ts, _DS_PROCESS, "process", ["start"], "start")
    doc.update({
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
    })
    return doc


def _dns_doc(host: dict, ts: datetime, proc: dict, domain: str,
             resolved_ip: str, action: str) -> dict:
    """
    DNS event (logs-endpoint.events.network-*).  Elastic Defend writes a
    lookup_requested event when the process asks for a name, and a
    lookup_result event with the answer.
    """
    doc = _base_fields(host, ts, _DS_NETWORK, "network", ["protocol", "info"], action)
    dns = {"question": {"name": domain, "type": "A"}}
    if action == "lookup_result":
        dns["resolved_ip"] = [resolved_ip]
        dns["Ext"] = {"status": 0}
    doc.update({
        "message": "Endpoint DNS event",
        "user":    dict(proc["user"]),
        "process": _process_ref(proc),
        "dns":     dns,
        "network": {"protocol": "dns"},
    })
    return doc


def _network_doc(host: dict, ts: datetime, proc: dict, dst_ip: str, dst_port: int) -> dict:
    """Outbound connection event (logs-endpoint.events.network-*)."""
    doc = _base_fields(host, ts, _DS_NETWORK, "network", ["start"], "connection_attempted")
    doc.update({
        "message": "Endpoint network event",
        "user":    dict(proc["user"]),
        "process": _process_ref(proc),
        "source":      {"ip": host["ip"], "port": random.randint(49152, 65535)},
        "destination": {"ip": dst_ip, "port": dst_port},
        "network":     {"direction": "egress", "transport": "tcp", "type": "ipv4"},
    })
    return doc


def _spawn(docs: list, host: dict, ts: datetime, parent: dict,
           name: str, args_tail: list, user: dict = None) -> dict:
    proc = _new_proc(name, args_tail, user or parent["user"])
    docs.append(_process_doc(host, ts, proc, parent))
    return proc


def _visit(docs: list, host: dict, ts: datetime, proc: dict,
           domain: str, ip: str) -> None:
    """Look up a domain, then connect to the address it resolves to."""
    docs.append(_dns_doc(host, ts, proc, domain, ip, "lookup_requested"))
    docs.append(_dns_doc(host, ts + timedelta(milliseconds=random.randint(5, 60)),
                         proc, domain, ip, "lookup_result"))
    docs.append(_network_doc(host, ts + timedelta(milliseconds=random.randint(80, 400)),
                             proc, ip, 443))


# ---------------------------------------------------------------------------
# Baseline (benign) activity
# ---------------------------------------------------------------------------

def _launch_user_app(docs: list, host: dict, state: dict, ts: datetime) -> None:
    _, name, lookups = random.choices(_USER_APPS, weights=_USER_APP_WEIGHTS)[0]
    if name == "OUTLOOK.EXE":
        proc = state["outlook"]     # already running all day
    else:
        proc = _spawn(docs, host, ts, state["explorer"], name, [])
    for _ in range(random.randint(*lookups)):
        domain, ip = random.choice(_APP_DOMAINS[name])
        _visit(docs, host, ts + timedelta(seconds=random.randint(1, 900)), proc, domain, ip)


def _admin_checks_virustotal(docs: list, host: dict, state: dict, ts: datetime) -> None:
    # The IT admin checks a domain by hand on the VirusTotal website
    edge = _spawn(docs, host, ts, state["explorer"], "msedge.exe", [])
    _visit(docs, host, ts + timedelta(seconds=random.randint(1, 5)), edge, *_VIRUSTOTAL_SITE)


def _baseline_hour(host: dict, state: dict, hour_start: datetime) -> list:
    docs = []

    def at() -> datetime:
        return hour_start + timedelta(seconds=random.randint(0, 3599),
                                      microseconds=random.randint(0, 999999))

    # Windows services look up their endpoints whether anyone is signed in or not
    for _ in range(random.randint(0, 2)):
        _visit(docs, host, at(), state["dnscache"], *random.choice(_SERVICE_DOMAINS))

    if _is_business_hours(hour_start):
        for _ in range(random.randint(2, 5)):
            _launch_user_app(docs, host, state, at())
        if host["role"] == "admin" and random.random() < 0.25:
            _admin_checks_virustotal(docs, host, state, at())
    return docs


# ---------------------------------------------------------------------------
# Attack
# ---------------------------------------------------------------------------

def _attack(host: dict, state: dict, start: datetime) -> list:
    """
      +0s  OUTLOOK.EXE -> msedge.exe https://<domain>/invoice/INV-20931
      +1s  msedge.exe looks up <domain>                    (custom query rule)
      +2s  msedge.exe connects to 203.0.113.45:443
    """
    docs = []

    def t(seconds: int) -> datetime:
        return start + timedelta(seconds=seconds, microseconds=random.randint(0, 999999))

    url  = f"https://{_domain()}{_ATTACK['url_path']}"
    edge = _spawn(docs, host, t(_EDGE_OFFSET), state["outlook"], "msedge.exe",
                  ["--single-argument", url])
    lookup_at = t(_LOOKUP_OFFSET)
    docs.append(_dns_doc(host, lookup_at, edge, _domain(), _ATTACK["resolved_ip"],
                         "lookup_requested"))
    docs.append(_dns_doc(host, lookup_at + timedelta(milliseconds=random.randint(5, 60)),
                         edge, _domain(), _ATTACK["resolved_ip"], "lookup_result"))
    docs.append(_network_doc(host, t(_CONNECTION_OFFSET), edge, _ATTACK["resolved_ip"], 443))
    return docs


def _timeline() -> list:
    return [
        (_EDGE_OFFSET, f"OUTLOOK.EXE starts msedge.exe https://{_domain()}{_ATTACK['url_path']}", ""),
        (_LOOKUP_OFFSET, f"msedge.exe looks up {_domain()} -> {_ATTACK['resolved_ip']}", _RULE_NAME),
        (_CONNECTION_OFFSET, f"msedge.exe connects to {_ATTACK['resolved_ip']}:443", ""),
    ]


# ---------------------------------------------------------------------------
# Index template setup
# ---------------------------------------------------------------------------
# Built from the built-in logs@ and ecs@ component templates plus a small
# custom component that pins the field types the rule and workflow rely on.
# Priority 500 overrides the Elastic Defend package templates (priority 200)
# for this namespace only.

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
                "id":   {"type": "keyword"},
                "ip":   {"type": "ip"},
                "os":   {"properties": {"type": {"type": "keyword"}}},
            }},
            "user":    {"properties": {"name": {"type": "keyword"}}},
            "process": {"properties": {
                "entity_id":    {"type": "keyword"},
                "name":         {"type": "keyword"},
                "args":         {"type": "keyword"},
                "command_line": _COMMAND_LINE_MAPPING,
                "parent": {"properties": {
                    "entity_id":    {"type": "keyword"},
                    "name":         {"type": "keyword"},
                    "command_line": _COMMAND_LINE_MAPPING,
                }},
            }},
            "dns": {"properties": {
                "question": {"properties": {
                    "name": {"type": "keyword"},
                    "type": {"type": "keyword"},
                }},
                "resolved_ip": {"type": "ip"},
            }},
            "source":      {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"}}},
            "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"}}},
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
        meta={"description": "Chapter 16 lab — workflow response action", "managed": False},
    )
    print(f"  Component template : {component}")
    print(f"  Index template     : {name}  ({pattern})")
    print()


def _data_streams() -> list:
    return [f"logs-{ds}-{CONFIG['namespace']}" for ds in (_DS_PROCESS, _DS_NETWORK)]


def delete_existing_data(es: Elasticsearch) -> None:
    print("Removing previous data (delete_existing = True)...")
    for name in _data_streams():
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
    return day.replace(hour=10, minute=47, second=0, microsecond=0)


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
    host = _HOST_BY_NAME[host_name]
    print(f"Phishing link opened on {host_name} ({host['user']['name']}):")
    for offset, desc, rule in _timeline():
        ts = start + timedelta(seconds=offset)
        print(f"  {ts.strftime('%Y-%m-%d %H:%M:%S')}  {desc}")
        if rule:
            print(f"  {'':19}  -> triggers {rule}")
    print()


def run_dry_run() -> None:
    now   = datetime.now(tz=timezone.utc).replace(microsecond=0)
    start = now - _ATTACK["live_lead"]
    host  = _HOST_BY_NAME[_ATTACK["live_host"]]
    state = _host_state(host)
    print("Sample documents (dry run — nothing will be written to Elasticsearch)\n")
    print("--- Outlook DNS lookup (does not alert) ---")
    print(json.dumps(_dns_doc(host, now, state["outlook"], "outlook.office365.com",
                              "192.0.2.20", "lookup_result"), indent=2))
    print()
    attack = _attack(host, state, start)
    print("--- msedge.exe started from Outlook with the phishing link ---")
    print(json.dumps(attack[0], indent=2))
    print()
    print(f"--- DNS lookup of {_domain()} (alerts) ---")
    print(json.dumps(attack[2], indent=2))
    print()
    print_timeline(host["name"], start)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Chapter 16 — generate data for the workflow response action.")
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
    print("  Chapter 16 — Workflow Response Action Data Generator")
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

    if args.attack:
        random.seed()
        host  = _HOST_BY_NAME[_ATTACK["live_host"]]
        start = datetime.now(tz=timezone.utc) - _ATTACK["live_lead"]
        print_timeline(host["name"], start)
        print("Indexing attack events...")
        index_docs(es, _attack(host, _host_state(host), start))
        print()
        print("Done.  The rule runs every 5 minutes and looks back 9 minutes, so the")
        print("alert appears in Security -> Alerts within about 5 minutes.  If the")
        print("workflow is attached to the rule, a case follows a few seconds later.")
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
    print("Data streams ready:")
    for name in _data_streams():
        print(f"  {name}")
    print()
    if _domain() != "malware.wicar.org":
        print(f"[NOTE] malicious_domain is {_domain()}.  Change the domain in the rule")
        print("       query to match before you create the rule.")
        print()
    print("Next steps:")
    print("  1. Create the rule, preview it over the last week, and enable it")
    print("  2. Add your VirusTotal API key to the workflow, save it, and attach it to the rule")
    print("  3. Run:  python generate_workflow_response_action_data.py --attack")


if __name__ == "__main__":
    main()
