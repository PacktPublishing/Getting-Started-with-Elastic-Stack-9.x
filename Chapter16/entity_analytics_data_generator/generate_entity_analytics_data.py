#!/usr/bin/env python3
"""
generate_entity_analytics_data.py — Chapter 16 data for entity risk scoring

Generates a week of endpoint activity for a small fictional company, creates
six lab detection rules that turn the suspicious part of that activity into
alerts.  It then keeps writing live activity (--continuous), so new alerts
keep arriving while Kibana scores the risky hosts and users every hour.

The first scores are the base level: alerts alone decide each entity's risk
score.  You then assign asset criticality and create watchlists in Kibana,
and the following hourly calculations show how they change the scores.  The
script never changes asset criticality, watchlists or risk scores itself.

Scenario
--------
    * s.kowalski (wks-fin-02) opens a malicious invoice.  Encoded PowerShell
      dumps LSASS memory and compresses finance files: the real incident.
    * l.nguyen (wks-hr-01) is leaving the company and compresses HR exports
      into a personal OneDrive folder on four different days.
    * r.okafor (wks-it-01), the IT admin, runs one encoded PowerShell script.
    * j.mensah (wks-eng-01), a developer, runs ngrok and nmap.  Noisy, but
      it is a low-value test machine.
    * k.osei (srv-db-01), the database admin, opens root shells with sudo on
      the payroll database server late at night.
    * svc_vulnscan (srv-scan-01) runs the authorised nmap scan every 4 hours.
      It raises more alerts than anyone else.

    Alerts alone rank the noisy scanner and the developer near the top.
    Asset criticality and watchlists, set in Kibana, move the entities that
    matter most up the list.

Modes
-----
    python generate_entity_analytics_data.py                # a week of history, rules and alerts
    python generate_entity_analytics_data.py --continuous   # live activity until Ctrl+C
    python generate_entity_analytics_data.py --report       # show the current scores, change nothing
    python generate_entity_analytics_data.py --cleanup      # remove everything the script created
    python generate_entity_analytics_data.py --dry-run      # print samples and expected scores, write nothing

Data produced
-------------
    logs-endpoint.events.process-ch16entity   (Windows and Linux, Elastic Defend format)

Requirements
------------
    Elastic Stack 9.4 or later, with entity analytics (risk scoring and the
    entity store) turned on in the Kibana space you use.
    pip install -r requirements.txt
"""

import argparse
import base64
import hashlib
import json
import random
import sys
import time
import uuid
import urllib3
from collections import Counter, defaultdict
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

    # Kibana endpoint (include scheme and port).  The lab detection rules are
    # created through the Kibana API, so this script needs both.
    "kibana_url": "https://127.0.0.1:5601",

    # Kibana space to work in.  Entity analytics must be turned on in this space.
    "kibana_space": "default",

    # Authentication (used for both Elasticsearch and Kibana).
    # Option 1 (recommended): paste the base64-encoded id:api_key value here.
    # Option 2: leave api_key blank and fill in username + password instead.
    "api_key":  "",
    "username": "elastic",
    "password": "",

    # Set to True if your cluster uses a valid, trusted TLS certificate.
    # Leave as False for self-signed certificates in lab environments.
    "verify_ssl": False,

    # Days of activity to generate.
    "days": 7,

    # Documents sent per bulk request.
    "batch_size": 500,

    # Data stream namespace.  Each Chapter 16 script uses its own namespace
    # so the scripts never overwrite each other's data.
    "namespace": "ch16entity",

    # Delete this script's data stream before generating new data, so
    # re-running does not duplicate data.
    "delete_existing": True,

    # How long to wait for the lab rules to raise their first alerts.
    "alert_wait_minutes": 6,

    # --continuous writes a batch of live activity this often.
    "live_interval_seconds": 60,

    # Seed for the random number generator (reproducible data).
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

_SID_PREFIX = "S-1-5-21-1004336348-1177238915-682003330"

_WIN11 = {
    "type": "windows", "family": "windows", "platform": "windows",
    "name": "Windows 11 Pro", "version": "10.0",
    "full": "Windows 11 Pro 23H2 (10.0.22631.4317)",
    "kernel": "23H2 (10.0.22631.4317)",
}

_UBUNTU = {
    "type": "linux", "family": "debian", "platform": "ubuntu",
    "name": "Ubuntu", "version": "24.04.1 LTS (Noble Numbat)",
    "kernel": "6.8.0-45-generic",
}

# Constants used by Elastic's risk scoring (Kibana 9.4).  Only used to print
# the expected base scores in --dry-run; Elastic calculates the real ones.
_RIEMANN_ZETA_S     = 1.5
_RIEMANN_ZETA_VALUE = 2.5924


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------
# The first four workstations and srv-web-01 use the same names and host.id
# values as Chapter 15, so they are the same entities in the entity store.

_HOSTS = [
    {
        "name": "wks-fin-01", "role": "workstation",
        "ip": "10.10.20.21", "mac": "00-50-56-a1-20-21",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000101",
        "agent_id": "c15a0001-0001-4001-8001-000000000101",
        "os": _WIN11,
        "user": {"name": "a.patel", "domain": "CORP", "id": f"{_SID_PREFIX}-1104"},
    },
    {
        "name": "wks-fin-02", "role": "workstation",
        "ip": "10.10.20.22", "mac": "00-50-56-a1-20-22",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000102",
        "agent_id": "c15a0001-0001-4001-8001-000000000102",
        "os": _WIN11,
        "user": {"name": "s.kowalski", "domain": "CORP", "id": f"{_SID_PREFIX}-1107"},
    },
    {
        "name": "wks-hr-01", "role": "workstation",
        "ip": "10.10.30.31", "mac": "00-50-56-a1-30-31",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000103",
        "agent_id": "c15a0001-0001-4001-8001-000000000103",
        "os": _WIN11,
        "user": {"name": "l.nguyen", "domain": "CORP", "id": f"{_SID_PREFIX}-1112"},
    },
    {
        "name": "wks-it-01", "role": "admin",
        "ip": "10.10.40.41", "mac": "00-50-56-a1-40-41",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000104",
        "agent_id": "c15a0001-0001-4001-8001-000000000104",
        "os": _WIN11,
        "user": {"name": "r.okafor", "domain": "CORP", "id": f"{_SID_PREFIX}-1120"},
    },
    {
        "name": "wks-eng-01", "role": "developer",
        "ip": "10.10.50.51", "mac": "00-50-56-a1-50-51",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000107",
        "agent_id": "c15a0001-0001-4001-8001-000000000107",
        "os": _WIN11,
        "user": {"name": "j.mensah", "domain": "CORP", "id": f"{_SID_PREFIX}-1131"},
    },
    {
        "name": "srv-web-01", "role": "web",
        "ip": "10.10.0.40", "mac": "00-50-56-a1-00-40",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000106",
        "agent_id": "c15a0001-0001-4001-8001-000000000106",
        "os": _UBUNTU,
        "user": {"name": "deploy", "id": "1001"},
    },
    {
        "name": "srv-db-01", "role": "database",
        "ip": "10.10.0.50", "mac": "00-50-56-a1-00-50",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000108",
        "agent_id": "c15a0001-0001-4001-8001-000000000108",
        "os": _UBUNTU,
        "user": {"name": "k.osei", "id": "1002"},
    },
    {
        "name": "srv-scan-01", "role": "scanner",
        "ip": "10.10.0.60", "mac": "00-50-56-a1-00-60",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000109",
        "agent_id": "c15a0001-0001-4001-8001-000000000109",
        "os": _UBUNTU,
        "user": {"name": "svc_vulnscan", "id": "1003"},
    },
]

_HOST_BY_NAME = {h["name"]: h for h in _HOSTS}
_HOST_BY_USER = {h["user"]["name"]: h for h in _HOSTS}

# The entity store ignores common service account names such as "deploy" and
# "root" when it builds user entities, so srv-web-01 has a host entity only.
_NO_USER_ENTITY = {"deploy"}


# ---------------------------------------------------------------------------
# Entity identifiers (EUIDs)
# ---------------------------------------------------------------------------
# The entity store identifies each entity with an Entity Unique Identifier:
#     host   host:<host.id>
#     user   user:<user.name>@<host.id>@local    (users seen by an endpoint agent)

def _euid(kind: str, name: str) -> str:
    if kind == "host":
        return f"host:{_HOST_BY_NAME[name]['id']}"
    return f"user:{name}@{_HOST_BY_USER[name]['id']}@local"


def _lab_entities() -> list:
    """(kind, name, display name, euid) for every entity this lab creates."""
    entities = [("host", h["name"], h["name"], _euid("host", h["name"])) for h in _HOSTS]
    entities += [("user", h["user"]["name"], f"{h['user']['name']} ({h['name']})",
                  _euid("user", h["user"]["name"]))
                 for h in _HOSTS if h["user"]["name"] not in _NO_USER_ENTITY]
    return entities


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------
# Each rule's risk_score becomes the risk score of its alerts, which is the
# starting point for entity risk scoring.

_RULE_TAGS = ["Chapter 16", "Entity Analytics Lab"]

_RULES = {
    "encoded_powershell": {
        "rule_id": "c16-encoded-powershell",
        "name": "Chapter 16 - Encoded PowerShell Command",
        "description": "PowerShell was started with a Base64-encoded command, which hides what it runs.",
        "severity": "high", "risk_score": 73,
        "query": 'process.name : "powershell.exe" and '
                 'process.args : ("-enc" or "-Enc" or "-EncodedCommand" or "-e")',
    },
    "lsass_dump": {
        "rule_id": "c16-lsass-dump-comsvcs",
        "name": "Chapter 16 - LSASS Memory Dump via Comsvcs",
        "description": "rundll32.exe used comsvcs.dll MiniDump, which is used to steal credentials from LSASS memory.",
        "severity": "critical", "risk_score": 99,
        "query": 'process.name : "rundll32.exe" and process.args : "MiniDump"',
    },
    "archive": {
        "rule_id": "c16-command-line-archive",
        "name": "Chapter 16 - Files Added to Archive from Command Line",
        "description": "A command-line archiver added files to an archive, which can be used to stage data for theft.",
        "severity": "medium", "risk_score": 47,
        "query": 'process.name : ("7z.exe" or "rar.exe") and process.args : "a"',
    },
    "tunnel": {
        "rule_id": "c16-tunnelling-tool",
        "name": "Chapter 16 - Tunnelling Tool Executed",
        "description": "A tunnelling tool that exposes local services to the internet was started.",
        "severity": "medium", "risk_score": 47,
        "query": 'process.name : ("ngrok.exe" or "ngrok" or "cloudflared.exe" or "cloudflared")',
    },
    "scanner": {
        "rule_id": "c16-network-scanner",
        "name": "Chapter 16 - Network Scanning Tool Executed",
        "description": "A network scanning tool was started.",
        "severity": "medium", "risk_score": 47,
        "query": 'process.name : ("nmap" or "nmap.exe" or "masscan")',
    },
    "sudo_root": {
        "rule_id": "c16-sudo-root-shell",
        "name": "Chapter 16 - Interactive Root Shell via Sudo",
        "description": "sudo was used to open an interactive root shell on a Linux server.",
        "severity": "medium", "risk_score": 47,
        "query": 'host.os.type : "linux" and process.name : "sudo" and '
                 'process.args : ("-i" or "-s" or "su")',
    },
}

_RULE_IDS = [r["rule_id"] for r in _RULES.values()]


# ---------------------------------------------------------------------------
# Executables
# ---------------------------------------------------------------------------

_EXE = {
    # Windows
    "explorer.exe":   r"C:\Windows\explorer.exe",
    "chrome.exe":     r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "msedge.exe":     r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "OUTLOOK.EXE":    r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
    "WINWORD.EXE":    r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
    "EXCEL.EXE":      r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
    "ms-teams.exe":   r"C:\Program Files\WindowsApps\MSTeams_24277.3507.3205.5228_x64__8wekyb3d8bbwe\ms-teams.exe",
    "Code.exe":       r"C:\Program Files\Microsoft VS Code\Code.exe",
    "git.exe":        r"C:\Program Files\Git\cmd\git.exe",
    "python.exe":     r"C:\Program Files\Python312\python.exe",
    "mstsc.exe":      r"C:\Windows\System32\mstsc.exe",
    "powershell.exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    "rundll32.exe":   r"C:\Windows\System32\rundll32.exe",
    "7z.exe":         r"C:\Program Files\7-Zip\7z.exe",
    "nmap.exe":       r"C:\Program Files (x86)\Nmap\nmap.exe",
    "ngrok.exe":      r"C:\Users\j.mensah\Downloads\ngrok.exe",
    # Linux
    "cron":      "/usr/sbin/cron",
    "sshd":      "/usr/sbin/sshd",
    "bash":      "/usr/bin/bash",
    "sudo":      "/usr/bin/sudo",
    "git":       "/usr/bin/git",
    "psql":      "/usr/bin/psql",
    "pg_dump":   "/usr/bin/pg_dump",
    "python3":   "/usr/bin/python3",
    "nmap":      "/usr/bin/nmap",
}

_PE_NAMES = {
    "explorer.exe":   "EXPLORER.EXE",
    "WINWORD.EXE":    "WinWord.exe",
    "EXCEL.EXE":      "Excel.exe",
    "OUTLOOK.EXE":    "Outlook.exe",
    "powershell.exe": "PowerShell.EXE",
    "rundll32.exe":   "RUNDLL32.EXE",
}

# Applications users launch from Explorer: (weight, name)
_OFFICE_APPS = [(25, "chrome.exe"), (15, "msedge.exe"), (20, "OUTLOOK.EXE"),
                (15, "WINWORD.EXE"), (10, "EXCEL.EXE"), (10, "ms-teams.exe")]
_DEV_APPS    = [(25, "Code.exe"), (25, "git.exe"), (15, "python.exe"),
                (20, "chrome.exe"), (15, "ms-teams.exe")]

_BENIGN_DOCS = {
    "WINWORD.EXE": ["Board_Report_Q3.docx", "Expense_Policy_2026.docx", "Meeting_Notes.docx"],
    "EXCEL.EXE":   ["Budget_FY27.xlsx", "Headcount_Plan.xlsx", "Invoice_Tracker.xlsx"],
}

# Linux activity: the hourly cron job, and interactive commands during
# business hours as (probability per hour, name, args)
_LINUX_CRON = {
    "srv-web-01":  ("bash",    ["-c", "/opt/app/healthcheck.sh"]),
    "srv-db-01":   ("bash",    ["-c", "/opt/dba/check_replication.sh"]),
    "srv-scan-01": ("python3", ["/opt/scanner/collect_results.py"]),
}
_LINUX_INTERACTIVE = {
    "srv-web-01": [
        (0.25, "sudo", ["systemctl", "reload", "nginx"]),        # sudo, but no root shell
        (0.25, "git",  ["-C", "/var/www/app", "pull"]),
    ],
    "srv-db-01": [
        (0.40, "psql", ["-d", "payroll"]),
        (0.15, "sudo", ["systemctl", "status", "postgresql"]),   # sudo, but no root shell
    ],
    "srv-scan-01": [],
}


# ---------------------------------------------------------------------------
# Suspicious activity
# ---------------------------------------------------------------------------
# Times are (days before the run, hour, minute) in UTC.

_LAB_PLACEHOLDER = "Write-Output 'Chapter 16 lab simulation'"

_ENCODED_ATTACK = base64.b64encode(_LAB_PLACEHOLDER.encode("utf-16-le")).decode()
_ENCODED_ADMIN  = base64.b64encode(
    "Get-ADUser -Filter * | Export-Csv C:\\Temp\\users.csv".encode("utf-16-le")
).decode()

_KOWALSKI_ATTACK = (1, 10, 5)
_NGUYEN_ARCHIVES = [(5, 16, 40), (3, 17, 5), (2, 16, 55), (1, 17, 20)]
_OKAFOR_SCRIPT   = (4, 11, 20)
_MENSAH_NGROK    = [(6, 9, 40), (6, 14, 5), (5, 10, 15), (5, 16, 30), (4, 11, 0),
                    (3, 9, 55), (3, 15, 20), (2, 10, 45), (2, 13, 10), (1, 9, 35)]
_MENSAH_NMAP     = [(5, 11, 20), (4, 15, 45), (2, 11, 5), (1, 14, 50)]
_OSEI_ROOT_SHELL = [(6, 22, 40), (3, 23, 5), (1, 21, 50)]
_SCAN_EVERY_HOURS = 4


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _entity_id() -> str:
    return base64.b64encode(uuid.UUID(int=random.getrandbits(128)).bytes).decode()


def _is_windows(host: dict) -> bool:
    return host["os"]["type"] == "windows"


def _cmdline(host: dict, executable: str, args_tail: list) -> str:
    if not _is_windows(host):
        return " ".join([executable] + list(args_tail))
    parts = [f'"{executable}"'] + [f'"{a}"' if " " in a else a for a in args_tail]
    return " ".join(parts)


def _new_proc(host: dict, name: str, args_tail: list, user: dict) -> dict:
    exe = _EXE[name]
    return {
        "entity_id":    _entity_id(),
        "pid":          random.randint(250, 4000) * 4 if _is_windows(host) else random.randint(1200, 65000),
        "name":         name,
        "executable":   exe,
        "args":         [exe] + list(args_tail),
        "command_line": _cmdline(host, exe, args_tail),
        "user":         user,
    }


def _host_state(host: dict) -> dict:
    """Long-running parent processes (started before the window)."""
    if _is_windows(host):
        return {"explorer": _new_proc(host, "explorer.exe", [], host["user"])}
    return {
        "cron":  _new_proc(host, "cron", ["-f"], {"name": "root", "id": "0"}),
        "shell": _new_proc(host, "bash", ["-l"], host["user"]),
    }


def _is_business_hours(ts: datetime) -> bool:
    return ts.weekday() < 5 and 8 <= ts.hour < 18


def _short_watchlist(name: str) -> str:
    return name.replace("Chapter 16 - ", "")


# ---------------------------------------------------------------------------
# Document builders
# ---------------------------------------------------------------------------

def _process_doc(host: dict, ts: datetime, proc: dict, parent: dict) -> dict:
    """Process start event (logs-endpoint.events.process-*), Elastic Defend format."""
    doc = {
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
            "os":           dict(host["os"]),
        },
        "event": {
            "kind":     "event",
            "category": ["process"],
            "type":     ["start"],
            "action":   "start" if _is_windows(host) else "exec",
            "dataset":  _DS_PROCESS,
            "module":   "endpoint",
            "ingested": _fmt(ts + timedelta(milliseconds=random.randint(800, 4000))),
        },
        "data_stream": {"type": "logs", "dataset": _DS_PROCESS,
                        "namespace": CONFIG["namespace"]},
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
    }
    if _is_windows(host):
        doc["process"]["pe"] = {"original_file_name": _PE_NAMES.get(proc["name"], proc["name"])}
    return doc


def _spawn(docs: list, host: dict, ts: datetime, parent: dict,
           name: str, args_tail: list, user: dict = None) -> dict:
    proc = _new_proc(host, name, args_tail, user or host["user"])
    docs.append(_process_doc(host, ts, proc, parent))
    return proc


# ---------------------------------------------------------------------------
# Baseline (benign) activity
# ---------------------------------------------------------------------------

def _app_args(name: str, host: dict) -> list:
    user = host["user"]["name"]
    if name in _BENIGN_DOCS:
        return ["/n", rf"C:\Users\{user}\Documents\{random.choice(_BENIGN_DOCS[name])}"]
    if name == "git.exe":
        return random.choice([["pull"], ["status"], ["push", "origin", "main"]])
    if name == "python.exe":
        return ["manage.py", "runserver", "3000"]
    if name == "Code.exe":
        return [rf"C:\Users\{user}\source\payroll-portal"]
    return []


def _windows_hour(docs: list, host: dict, state: dict, at) -> None:
    apps = _DEV_APPS if host["role"] == "developer" else _OFFICE_APPS
    for _ in range(random.randint(2, 5)):
        name = random.choices([a[1] for a in apps], weights=[a[0] for a in apps])[0]
        _spawn(docs, host, at(), state["explorer"], name, _app_args(name, host))

    user = host["user"]["name"]
    if random.random() < 0.05:
        # Extracting an archive: same tool as the archive rule, but "x" not "a"
        _spawn(docs, host, at(), state["explorer"], "7z.exe",
               ["x", rf"C:\Users\{user}\Downloads\supplier_pack.zip", rf"-oC:\Users\{user}\Documents"])
    if host["role"] == "admin":
        if random.random() < 0.35:
            # Interactive PowerShell, not encoded
            _spawn(docs, host, at(), state["explorer"], "powershell.exe", ["-NoLogo"])
        if random.random() < 0.15:
            _spawn(docs, host, at(), state["explorer"], "mstsc.exe", ["/v:srv-db-01"])


def _linux_hour(docs: list, host: dict, state: dict, at, hour_start: datetime) -> None:
    name, args = _LINUX_CRON[host["name"]]
    _spawn(docs, host, at(), state["cron"], name, args)
    if host["role"] == "database" and hour_start.hour == 2:
        _spawn(docs, host, at(), state["cron"], "pg_dump",
               ["-d", "payroll", "-f", "/var/backups/payroll.sql"])
    if _is_business_hours(hour_start):
        for probability, name, args in _LINUX_INTERACTIVE[host["name"]]:
            if random.random() < probability:
                _spawn(docs, host, at(), state["shell"], name, args)


def _baseline_hour(host: dict, state: dict, hour_start: datetime) -> list:
    docs = []

    def at() -> datetime:
        return hour_start + timedelta(seconds=random.randint(0, 3599),
                                      microseconds=random.randint(0, 999999))

    if not _is_windows(host):
        _linux_hour(docs, host, state, at, hour_start)
    elif _is_business_hours(hour_start):
        _windows_hour(docs, host, state, at)
    return docs


def _baseline_docs(states: dict, window_start: datetime, window_end: datetime):
    start_str, end_str = _fmt(window_start), _fmt(window_end)
    first = window_start.replace(minute=0, second=0, microsecond=0)
    for host in _HOSTS:
        ts = first
        while ts <= window_end:
            for doc in _baseline_hour(host, states[host["name"]], ts):
                if start_str <= doc["@timestamp"] <= end_str:
                    yield doc
            ts += timedelta(hours=1)


def _current_activity_docs(states: dict) -> list:
    """
    One event per host timestamped a few seconds ago.  The entity store reads
    new events as they arrive, so these keep every lab entity current.
    """
    now = datetime.now(tz=timezone.utc)
    docs = []
    for host in _HOSTS:
        ts = now - timedelta(seconds=random.randint(2, 20))
        state = states[host["name"]]
        if _is_windows(host):
            _spawn(docs, host, ts, state["explorer"], "chrome.exe", [])
        else:
            name, args = _LINUX_CRON[host["name"]]
            _spawn(docs, host, ts, state["cron"], name, args)
    return docs


# ---------------------------------------------------------------------------
# Suspicious activity (raises the alerts)
# ---------------------------------------------------------------------------

def _suspicious_docs(states: dict, window_start: datetime, window_end: datetime) -> list:
    """Returns (rule key or None, doc) pairs.  None marks a related event that raises no alert."""
    out = []

    def at(when) -> datetime:
        days, hour, minute = when
        day = window_end - timedelta(days=days)
        return day.replace(hour=hour, minute=minute, second=random.randint(0, 59),
                           microsecond=random.randint(0, 999999))

    def spawn(rule, host_name, ts, parent, name, args):
        docs = []
        host = _HOST_BY_NAME[host_name]
        proc = _spawn(docs, host, ts, parent, name, args)
        out.append((rule, docs[0]))
        return proc

    # s.kowalski: malicious invoice -> encoded PowerShell -> LSASS dump -> archive
    host, st = "wks-fin-02", states["wks-fin-02"]
    start = at(_KOWALSKI_ATTACK)

    def t(seconds: int) -> datetime:
        return start + timedelta(seconds=seconds)

    word = spawn(None, host, t(0), st["explorer"], "WINWORD.EXE",
                 ["/n", r"C:\Users\s.kowalski\Downloads\Invoice_INV-20931.docm"])
    ps1 = spawn("encoded_powershell", host, t(18), word, "powershell.exe",
                ["-NoP", "-W", "Hidden", "-enc", _ENCODED_ATTACK])
    ps2 = spawn("encoded_powershell", host, t(240), ps1, "powershell.exe",
                ["-NoP", "-enc", _ENCODED_ATTACK])
    spawn("lsass_dump", host, t(540), ps2, "rundll32.exe",
          [r"C:\Windows\System32\comsvcs.dll,", "MiniDump", "652", r"C:\Users\Public\lsass.dmp", "full"])
    spawn("archive", host, t(900), ps2, "7z.exe",
          ["a", r"C:\Users\Public\fin_q3.7z", r"C:\Users\s.kowalski\Documents\Finance\*"])

    # l.nguyen: compresses HR exports into a personal folder
    for i, when in enumerate(_NGUYEN_ARCHIVES, start=1):
        spawn("archive", "wks-hr-01", at(when), states["wks-hr-01"]["explorer"], "7z.exe",
              ["a", rf"C:\Users\l.nguyen\OneDrive - Personal\hr_export_{i}.7z",
               r"C:\Users\l.nguyen\Documents\HR\Exports\*"])

    # r.okafor: one encoded admin script
    spawn("encoded_powershell", "wks-it-01", at(_OKAFOR_SCRIPT), states["wks-it-01"]["explorer"],
          "powershell.exe", ["-NoProfile", "-EncodedCommand", _ENCODED_ADMIN])

    # j.mensah: ngrok and nmap on the developer machine
    explorer = states["wks-eng-01"]["explorer"]
    for when in _MENSAH_NGROK:
        spawn("tunnel", "wks-eng-01", at(when), explorer, "ngrok.exe", ["http", "3000"])
    for when in _MENSAH_NMAP:
        spawn("scanner", "wks-eng-01", at(when), explorer, "nmap.exe",
              ["-sV", "-p", "1-1024", "10.10.50.0/24"])

    # k.osei: late-night root shells on the payroll database server
    # (the lab attributes sudo to the person who ran it, so the alert counts towards k.osei)
    for when in _OSEI_ROOT_SHELL:
        spawn("sudo_root", "srv-db-01", at(when), states["srv-db-01"]["shell"], "sudo", ["-i"])

    # svc_vulnscan: the authorised scan, every 4 hours from cron
    scan_host = _HOST_BY_NAME["srv-scan-01"]
    ts = window_start.replace(hour=0, minute=15, second=0, microsecond=0)
    while ts <= window_end:
        if ts >= window_start and ts.hour % _SCAN_EVERY_HOURS == 0:
            docs = []
            _spawn(docs, scan_host, ts + timedelta(seconds=random.randint(0, 30)),
                   states["srv-scan-01"]["cron"], "nmap",
                   ["-sS", "-T4", "-oX", f"/var/lib/scanner/scan-{ts:%Y%m%d%H%M}.xml", "10.10.0.0/16"])
            out.append(("scanner", docs[0]))
        ts += timedelta(hours=1)

    return [(rule, doc) for rule, doc in out if window_start <= _parse(doc["@timestamp"]) <= window_end]


# Live suspicious activity for --continuous, as average alerts per hour:
# (rate, rule, host, parent process, process, args).  "{stamp}" is replaced
# with the time, so each archive and scan file has its own name.
_LIVE_SUSPICIOUS = [
    (1.0,  "encoded_powershell", "wks-fin-02", "explorer", "powershell.exe",
     ["-NoP", "-W", "Hidden", "-enc", _ENCODED_ATTACK]),
    (1.0,  "archive", "wks-hr-01", "explorer", "7z.exe",
     ["a", r"C:\Users\l.nguyen\OneDrive - Personal\hr_export_{stamp}.7z",
      r"C:\Users\l.nguyen\Documents\HR\Exports\*"]),
    (0.5,  "encoded_powershell", "wks-it-01", "explorer", "powershell.exe",
     ["-NoProfile", "-EncodedCommand", _ENCODED_ADMIN]),
    (2.0,  "tunnel", "wks-eng-01", "explorer", "ngrok.exe", ["http", "3000"]),
    (0.5,  "sudo_root", "srv-db-01", "shell", "sudo", ["-i"]),
    (0.25, "scanner", "srv-scan-01", "cron", "nmap",
     ["-sS", "-T4", "-oX", "/var/lib/scanner/scan-{stamp}.xml", "10.10.0.0/16"]),
]


def _live_docs(states: dict, interval_seconds: int) -> list:
    """
    One interval of live activity, timestamped in the last few seconds: one
    normal event per host, plus suspicious events at the _LIVE_SUSPICIOUS rates.
    Returns (rule key or None, doc) pairs.
    """
    now = datetime.now(tz=timezone.utc)
    out = []

    def spawn(rule, host, parent, name, args):
        docs = []
        _spawn(docs, host, now - timedelta(seconds=random.randint(1, 5)), parent, name, args)
        out.append((rule, docs[0]))

    for host in _HOSTS:
        state = states[host["name"]]
        if _is_windows(host):
            apps = _DEV_APPS if host["role"] == "developer" else _OFFICE_APPS
            name = random.choices([a[1] for a in apps], weights=[a[0] for a in apps])[0]
            spawn(None, host, state["explorer"], name, _app_args(name, host))
        else:
            name, args = _LINUX_CRON[host["name"]]
            spawn(None, host, state["cron"], name, args)

    stamp = f"{now:%Y%m%d%H%M%S}"
    for rate, rule, host_name, parent, name, args in _LIVE_SUSPICIOUS:
        if random.random() < rate * interval_seconds / 3600:
            spawn(rule, _HOST_BY_NAME[host_name], states[host_name][parent], name,
                  [a.replace("{stamp}", stamp) for a in args])
    return out


def _parse(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Expected scores (for --dry-run)
# ---------------------------------------------------------------------------

def _alert_score(risk_scores: list) -> float:
    """Elastic's alert score: a weighted sum where each extra alert counts for less."""
    ordered = sorted(risk_scores, reverse=True)
    total = sum(score / (i ** _RIEMANN_ZETA_S) for i, score in enumerate(ordered, start=1))
    return min(100.0, total / _RIEMANN_ZETA_VALUE)


def _expected_scores(suspicious: list) -> dict:
    """EUID -> (alerts, expected base score) for the entities that get alerts."""
    inputs = defaultdict(list)
    for rule, doc in suspicious:
        if rule is None:
            continue
        risk = _RULES[rule]["risk_score"]
        inputs[_euid("host", doc["host"]["name"])].append(risk)
        if doc["user"]["name"] not in _NO_USER_ENTITY:
            inputs[_euid("user", doc["user"]["name"])].append(risk)
    return {euid: (len(risks), _alert_score(risks)) for euid, risks in inputs.items()}


# ---------------------------------------------------------------------------
# Index template setup
# ---------------------------------------------------------------------------
# Built from the built-in logs@ and ecs@ component templates plus a small
# custom component that pins the field types the rules rely on.  Priority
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
                "id":   {"type": "keyword"},
                "ip":   {"type": "ip"},
                "os":   {"properties": {"type": {"type": "keyword"}}},
            }},
            "user":    {"properties": {"name": {"type": "keyword"}, "id": {"type": "keyword"}}},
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
        meta={"description": "Chapter 16 lab — entity analytics", "managed": False},
    )
    print(f"  Component template : {component}")
    print(f"  Index template     : {name}  ({pattern})")
    print()


def _data_stream_name() -> str:
    return f"logs-{_DS_PROCESS}-{CONFIG['namespace']}"


def delete_existing_data(es: Elasticsearch) -> None:
    print("Removing previous data (delete_existing = True)...")
    name = _data_stream_name()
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


def index_docs(es: Elasticsearch, docs, quiet: bool = False) -> None:
    """Bulk indexes docs.  quiet=True prints only errors (used by --continuous)."""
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
        if not quiet:
            print(f"\r  Indexed: {indexed:,}   Errors: {errors}", end="", flush=True)

    for doc in docs:
        batch.append(_action(doc))
        if len(batch) >= CONFIG["batch_size"]:
            flush()
            batch = []
    if batch:
        flush()
    if not quiet:
        print(f"\r  Indexed: {indexed:,}   Errors: {errors}          ")


# ---------------------------------------------------------------------------
# Elasticsearch and Kibana clients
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


class Kibana:
    """Minimal Kibana API client (public APIs, version 2023-10-31)."""

    def __init__(self):
        base  = CONFIG["kibana_url"].rstrip("/")
        space = CONFIG["kibana_space"]
        self.base = base if space == "default" else f"{base}/s/{space}"
        self.http = urllib3.PoolManager(
            cert_reqs="CERT_REQUIRED" if CONFIG["verify_ssl"] else "CERT_NONE")
        self.headers = {"kbn-xsrf": "true", "Content-Type": "application/json"}
        if CONFIG.get("api_key"):
            self.headers["Authorization"] = f"ApiKey {CONFIG['api_key']}"
        else:
            self.headers.update(urllib3.make_headers(
                basic_auth=f"{CONFIG['username']}:{CONFIG['password']}"))

    def request(self, method: str, path: str, body=None, timeout: float = 60):
        headers = dict(self.headers, **{"elastic-api-version": "2023-10-31"})
        data = json.dumps(body).encode() if body is not None else None
        try:
            resp = self.http.request(method, self.base + path, body=data, headers=headers,
                                     timeout=timeout, retries=False)
        except urllib3.exceptions.HTTPError as exc:
            sys.exit(f"Kibana request failed: {method} {path}\n  {exc}")
        text = resp.data.decode(errors="replace")
        try:
            payload = json.loads(text) if text else None
        except ValueError:
            payload = text
        return resp.status, payload


def _error_text(payload) -> str:
    if isinstance(payload, dict):
        return str(payload.get("message") or payload.get("error") or payload)[:300]
    return str(payload)[:300]


# ---------------------------------------------------------------------------
# Entity analytics checks
# ---------------------------------------------------------------------------

def _space() -> str:
    return CONFIG["kibana_space"]


def check_entity_store(kb: Kibana) -> None:
    status, body = kb.request("GET", "/api/security/entity_store/status")
    if status == 401:
        sys.exit("Kibana rejected the credentials (401). Check api_key or username/password.")
    store = body.get("status") if isinstance(body, dict) else None
    print(f"Entity store : {store or 'unknown'} (Kibana space '{_space()}')")
    print()
    if status != 200 or store != "running":
        sys.exit(
            "Entity analytics is not turned on in this Kibana space.\n"
            "  1. In Kibana, go to Stack Management -> Entity Analytics.\n"
            "  2. Turn on the toggle (it turns on risk scoring and the entity store).\n"
            "  3. Wait until the entity store shows as running, then run this script again."
            + (f"\n\nKibana said: {_error_text(body)}" if status != 200 else "")
        )


def _wait(description: str, check, timeout_seconds: int, interval: int = 10) -> bool:
    deadline = time.time() + timeout_seconds
    while True:
        done, progress = check()
        print(f"\r  {description}: {progress}   ", end="", flush=True)
        if done:
            print()
            return True
        if time.time() >= deadline:
            print("  (timed out)")
            return False
        time.sleep(interval)


# ---------------------------------------------------------------------------
# Detection rules and alerts
# ---------------------------------------------------------------------------

def _alerts_index() -> str:
    return f".alerts-security.alerts-{_space()}"


def close_lab_alerts(kb: Kibana) -> None:
    """Closes alerts from a previous run, so they stop counting towards risk scores."""
    status, body = kb.request("POST", "/api/detection_engine/signals/status", {
        "status": "closed",
        "conflicts": "proceed",
        "query": {"bool": {"filter": [
            {"terms": {"kibana.alert.rule.rule_id": _RULE_IDS}},
            {"terms": {"kibana.alert.workflow_status": ["open", "acknowledged"]}},
        ]}},
    })
    if status == 200 and isinstance(body, dict) and body.get("updated"):
        print(f"  Closed {body['updated']} alert(s) from a previous run")


def delete_lab_rules(kb: Kibana) -> None:
    for rule_id in _RULE_IDS:
        kb.request("DELETE", f"/api/detection_engine/rules?rule_id={rule_id}")


def create_lab_rules(kb: Kibana) -> None:
    print("Creating the lab detection rules...")
    for rule in _RULES.values():
        body = {
            "rule_id":     rule["rule_id"],
            "name":        rule["name"],
            "description": rule["description"],
            "type":        "query",
            "language":    "kuery",
            "index":       [_data_stream_name()],
            "query":       f'event.category : "process" and event.type : "start" and {rule["query"]}',
            "severity":    rule["severity"],
            "risk_score":  rule["risk_score"],
            "interval":    "5m",
            # The first run looks back over the whole week, so the rules raise
            # alerts for all of the generated activity at once.  After that,
            # use_normal_lookback() sets the usual 9 minutes.
            "from":        f"now-{CONFIG['days'] + 1}d",
            "max_signals": 1000,
            "enabled":     True,
            "tags":        _RULE_TAGS,
        }
        status, resp = kb.request("POST", "/api/detection_engine/rules", body)
        if status != 200:
            sys.exit(f"Could not create rule {rule['rule_id']}: {status} {_error_text(resp)}")
        print(f"  {rule['severity']:<8} {rule['risk_score']:>3}  {rule['name']}")
    print()


def use_normal_lookback(kb: Kibana) -> None:
    """After the first run, the rules only look at new events, as a production rule would."""
    for rule_id in _RULE_IDS:
        kb.request("PATCH", "/api/detection_engine/rules", {"rule_id": rule_id, "from": "now-9m"})
    print("The lab rules stay enabled and now look back 9 minutes, so new events")
    print("become alerts within about 5 minutes.")
    print()


def count_lab_alerts(es: Elasticsearch) -> int:
    query = {"bool": {"filter": [
        {"terms": {"kibana.alert.rule.rule_id": _RULE_IDS}},
        {"term": {"kibana.alert.workflow_status": "open"}},
    ]}}
    resp = es.options(ignore_status=404).count(index=_alerts_index(), query=query)
    return resp["count"] if resp.meta.status == 200 else 0


def wait_for_alerts(es: Elasticsearch, expected: int, message: str) -> None:
    def check():
        count = count_lab_alerts(es)
        return count >= expected, f"{count} of {expected} alerts"

    print(message)
    if not _wait("Alerts", check, CONFIG["alert_wait_minutes"] * 60):
        print("  Not every alert has arrived yet. Check the lab rules in Security -> Rules.")
    print()


def warn_about_other_alerts(es: Elasticsearch) -> None:
    """Alerts from other rules on the same hosts (for example Chapter 15) also count."""
    query = {"bool": {
        "filter": [
            {"terms": {"host.id": [h["id"] for h in _HOSTS]}},
            {"terms": {"kibana.alert.workflow_status": ["open", "acknowledged"]}},
        ],
        "must_not": [{"terms": {"kibana.alert.rule.rule_id": _RULE_IDS}}],
    }}
    resp = es.options(ignore_status=404).count(index=_alerts_index(), query=query)
    if resp.meta.status == 200 and resp["count"]:
        print(f"Note: {resp['count']} open alert(s) from other rules (for example Chapter 15)")
        print("      are on these hosts. They also count towards the risk scores, so the")
        print("      scores will be higher than the ones in the README. Close them to match.")
        print()


# ---------------------------------------------------------------------------
# Risk scores (read only — Kibana calculates them every hour)
# ---------------------------------------------------------------------------

def read_scores(es: Elasticsearch) -> dict:
    """EUID -> newest risk score for the lab entities."""
    hosts = [e[3] for e in _lab_entities() if e[0] == "host"]
    users = [e[3] for e in _lab_entities() if e[0] == "user"]
    query = {"bool": {
        "filter": [{"range": {"@timestamp": {"gte": "now-30d"}}}],
        "should": [{"terms": {"host.name": hosts}}, {"terms": {"user.name": users}}],
        "minimum_should_match": 1,
    }}
    resp = es.options(ignore_status=404).search(
        index=f"risk-score.risk-score-{_space()}", query=query,
        sort=[{"@timestamp": "desc"}], size=2000)
    if resp.meta.status == 404:
        return {}

    scores = {}
    for hit in resp["hits"]["hits"]:
        src = hit["_source"]
        for kind in ("host", "user"):
            entity = src.get(kind) or {}
            if "risk" in entity and entity.get("name") not in scores:
                scores[entity["name"]] = dict(_score_row(entity["risk"]), calculated=src["@timestamp"])
    return scores


def _score_row(risk: dict) -> dict:
    criticality = risk.get("criticality_level")
    watchlists = []
    for modifier in risk.get("modifiers") or []:
        metadata = modifier.get("metadata") or {}
        if modifier.get("type") == "asset_criticality" and not criticality:
            criticality = metadata.get("criticality_level")
        elif modifier.get("type") == "watchlist":
            watchlists.append(modifier.get("subtype") or metadata.get("watchlist_id", "?"))
    return {
        "score":       float(risk.get("calculated_score_norm") or 0),
        "level":       risk.get("calculated_level", "Unknown"),
        "alerts":      int(risk.get("category_1_count") or 0),
        "criticality": criticality,
        "watchlists":  watchlists,
    }


def last_calculated(scores: dict) -> str:
    return max((row["calculated"] for row in scores.values()), default="")


def print_report(title: str, scores: dict, before: dict = None) -> None:
    print(title)
    print("-" * len(title))
    if not scores:
        print("  No risk scores yet. Kibana calculates them every hour, so the first scores")
        print("  can take up to an hour to appear.")
        print()
        return
    print(f"  Last calculated by Kibana: {last_calculated(scores)[:19].replace('T', ' ')} UTC")
    print()
    for kind, heading in (("host", "Hosts"), ("user", "Users")):
        rows = [e for e in _lab_entities() if e[0] == kind]
        rows.sort(key=lambda e: -(scores[e[3]]["score"] if e[3] in scores else -1))
        line = f"  {heading:<26} {'Score':>6}  {'Level':<9} {'Alerts':>6}  {'Criticality':<15} {'Watchlists':<22}"
        print(line + (f" {'Change':>7}" if before is not None else ""))
        for _, _, display, euid in rows:
            row = scores.get(euid)
            if not row or (row["score"] == 0 and row["alerts"] == 0):
                print(f"  {display:<26} {'-':>6}  {'No score':<9} {'0':>6}")
                continue
            wl = ", ".join(_short_watchlist(w) for w in row["watchlists"]) or "-"
            line = (f"  {display:<26} {row['score']:>6.1f}  {row['level']:<9} {row['alerts']:>6}  "
                    f"{row['criticality'] or '-':<15} {wl:<22}")
            if before is not None:
                delta = row["score"] - (before.get(euid) or {}).get("score", 0.0)
                line += f" {delta:>+7.1f}" if abs(delta) >= 0.05 else f" {'':>7}"
            print(line)
        print()
    print("Entities with no alerts have no risk score. Asset criticality and watchlists")
    print("change an existing score; they never create one on their own.")
    print()



# ---------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------

def _plan_suspicious(window_end: datetime) -> list:
    """The suspicious events for a window ending at window_end (for --dry-run)."""
    window_start = window_end - timedelta(days=CONFIG["days"])
    return _suspicious_docs({h["name"]: _host_state(h) for h in _HOSTS}, window_start, window_end)


def run_baseline(es: Elasticsearch, kb: Kibana) -> None:
    random.seed(CONFIG.get("random_seed"))
    window_end   = datetime.now(tz=timezone.utc).replace(second=0, microsecond=0)
    window_start = window_end - timedelta(days=CONFIG["days"])

    print("Removing anything left from a previous run...")
    close_lab_alerts(kb)
    delete_lab_rules(kb)
    print()
    if CONFIG["delete_existing"]:
        delete_existing_data(es)
    setup_templates(es)

    states = {h["name"]: _host_state(h) for h in _HOSTS}
    suspicious = _suspicious_docs(states, window_start, window_end)
    expected_alerts = sum(1 for rule, _ in suspicious if rule)

    print(f"Generating activity: {window_start:%Y-%m-%d %H:%M} -> {window_end:%Y-%m-%d %H:%M} UTC")
    index_docs(es, _baseline_docs(states, window_start, window_end))
    print(f"Adding the suspicious activity ({expected_alerts} events that raise alerts)...")
    index_docs(es, [doc for _, doc in suspicious])
    index_docs(es, _current_activity_docs(states))
    es.indices.refresh(index=_data_stream_name())
    print()

    create_lab_rules(kb)
    wait_for_alerts(es, expected_alerts,
                    "Waiting for the rules to run (this usually takes a minute or two)...")
    use_normal_lookback(kb)
    warn_about_other_alerts(es)

    print("Next steps:")
    print("  1. Start the live data and leave it running:")
    print("       python generate_entity_analytics_data.py --continuous")
    print("  2. Kibana calculates risk scores every hour. The first scores (the base")
    print("     level) appear after the next run; --continuous prints them when they do.")
    print("  3. Then assign asset criticality and create watchlists in Kibana, and watch")
    print("     the scores change at the following hourly runs.")


def run_continuous(es: Elasticsearch, kb: Kibana) -> None:
    """Writes live activity every interval until Ctrl+C, and reports each new risk calculation."""
    random.seed()
    interval = CONFIG["live_interval_seconds"]
    states = {h["name"]: _host_state(h) for h in _HOSTS}
    scores = read_scores(es)
    print_report("Current risk scores", scores)
    print(f"Writing live activity every {interval} seconds. Press Ctrl+C to stop.")
    print("New suspicious events become alerts within about 5 minutes, and Kibana")
    print("recalculates risk scores every hour. Each new calculation is printed here.")
    print()

    try:
        while True:
            live = _live_docs(states, interval)
            index_docs(es, (doc for _, doc in live), quiet=True)
            stamp = datetime.now(tz=timezone.utc).strftime("%H:%M:%S")
            alerts = [f"{doc['host']['name']} {_RULES[rule]['name']}" for rule, doc in live if rule]
            print(f"{stamp}  {len(live)} events" + (f"  + {'; '.join(alerts)}" if alerts else ""))

            latest = read_scores(es)
            if last_calculated(latest) > last_calculated(scores):
                print()
                print_report("Kibana recalculated the risk scores", latest, scores)
                scores = latest
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped.")


def run_cleanup(es: Elasticsearch, kb: Kibana) -> None:
    print("Removing everything this script created...")
    close_lab_alerts(kb)
    delete_lab_rules(kb)
    print(f"  Deleted rules: {', '.join(_RULE_IDS)}")
    ns = CONFIG["namespace"]
    es.options(ignore_status=404).indices.delete_data_stream(name=_data_stream_name())
    es.options(ignore_status=404).indices.delete_index_template(name=f"logs-endpoint.events-{ns}")
    es.options(ignore_status=404).cluster.delete_component_template(name=f"{ns}@custom")
    print(f"  Deleted data stream and templates for namespace {ns}")
    print()
    print("The hosts and users stay in the entity store. Their risk scores drop to zero")
    print("at the next hourly risk scoring run, because their alerts are now closed.")
    print("Asset criticality and watchlists set in Kibana are not changed; remove them")
    print("in Kibana if you no longer need them.")


def run_dry_run() -> None:
    random.seed(CONFIG.get("random_seed"))
    window_end = datetime.now(tz=timezone.utc).replace(second=0, microsecond=0)
    suspicious = _plan_suspicious(window_end)
    print("Sample documents (dry run — nothing will be written to Elasticsearch)\n")
    samples = {"lsass_dump": "Windows: LSASS dump on wks-fin-02",
               "sudo_root":  "Linux: root shell on srv-db-01"}
    for rule, doc in suspicious:
        if rule in samples:
            print(f"--- {samples.pop(rule)} ---")
            print(json.dumps(doc, indent=2))
            print()

    print("Alerts the lab rules will raise from the week of history:")
    counts = Counter((rule, doc["host"]["name"]) for rule, doc in suspicious if rule)
    for (rule, host), count in sorted(counts.items(), key=lambda x: (x[0][1], x[0][0])):
        print(f"  {host:<12} {count:>3} x {_RULES[rule]['name']} (risk {_RULES[rule]['risk_score']})")
    print()

    print("Expected base risk scores before any live data (Elastic's own calculation")
    print("may differ slightly):")
    print(f"  {'Entity':<26} {'Alerts':>6}  {'Score':>6}")
    expected = _expected_scores(suspicious)
    for _, _, display, euid in _lab_entities():
        if euid in expected:
            n, base = expected[euid]
            print(f"  {display:<26} {n:>6}  {base:>6.1f}")
    print()

    print("Live suspicious activity with --continuous (average alerts per hour):")
    for rate, rule, host, _, _, _ in _LIVE_SUSPICIOUS:
        print(f"  {host:<12} {rate:>4g} x {_RULES[rule]['name']}")
    print()

    print("Entity identifiers (EUIDs):")
    for _, _, display, euid in _lab_entities():
        print(f"  {display:<26} {euid}")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Chapter 16 — generate data for entity risk scoring.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--continuous", action="store_true",
                       help="write live activity until Ctrl+C, and print each new risk calculation")
    group.add_argument("--report", action="store_true",
                       help="print the current risk scores and change nothing")
    group.add_argument("--cleanup", action="store_true",
                       help="remove the data and rules this script created")
    group.add_argument("--dry-run", action="store_true",
                       help="print sample documents and the expected scores, then exit")
    return parser.parse_args()


def main():
    args = parse_args()
    if not CONFIG["verify_ssl"]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    print("=" * 65)
    print("  Chapter 16 — Entity Analytics Data Generator")
    print("=" * 65)
    print()

    if args.dry_run or CONFIG["dry_run"]:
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

    if args.report:
        print_report("Current risk scores", read_scores(es))
        return

    kb = Kibana()
    if args.cleanup:
        run_cleanup(es, kb)
        return
    check_entity_store(kb)

    if args.continuous:
        if count_lab_alerts(es) == 0:
            sys.exit("No lab alerts found. Run the script with no flags first.")
        run_continuous(es, kb)
    else:
        run_baseline(es, kb)


if __name__ == "__main__":
    main()
