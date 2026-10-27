#!/usr/bin/env python3
"""
generate_prebuilt_rules_data.py — Chapter 15 data for the prebuilt detection rules

Generates events that trigger two Elastic prebuilt (out-of-the-box) rules:

    User Account Creation          (Windows)  rule_id 1aa9181a-492b-4c01-8b16-fa0735786b2b
    Linux User Account Creation    (Linux)    rule_id edfd5ca9-9d6c-44d9-b615-1e56b920219c

Both rules detect the same thing: someone created a new user account.

Scenario
--------
Someone with access to s.kowalski's Windows workstation creates a backdoor
account with "net user support_admin ... /add".  They then sign in to the
Linux web server over SSH and create the same account with "sudo useradd".

The baseline contains look-alike activity that must NOT alert:
    * The IT admin looks up accounts with "net user <name> /domain" (no /add).
    * On the Linux server the IT admin creates a group and changes a password,
      but never creates a user.

Modes
-----
    python generate_prebuilt_rules_data.py            # 7-day baseline + historic attack
    python generate_prebuilt_rules_data.py --attack   # attack in the last 2 minutes
    python generate_prebuilt_rules_data.py --dry-run  # print samples, write nothing

Data produced
-------------
    logs-endpoint.events.process-ch15prebuilt   (Windows, Elastic Defend format)
    logs-system.auth-ch15prebuilt               (Linux, System integration format)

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
    "username": "",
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
    "namespace": "ch15prebuilt",

    # Inject one copy of the attack into the baseline so the rules have
    # something to find when you use a manual rule run.
    "historic_attack": True,
    "historic_attack_days_ago": 2,

    # Delete this script's data streams before generating the baseline, so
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
_DS_AUTH    = "system.auth"

_SID_PREFIX  = "S-1-5-21-1004336348-1177238915-682003330"
_SYSTEM_USER = {"name": "SYSTEM", "domain": "NT AUTHORITY", "id": "S-1-5-18"}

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


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------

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
        "name": "srv-web-01", "role": "linux",
        "ip": "10.10.0.40", "mac": "00-50-56-a1-00-40",
        "id": "3f6c2a1e-15a1-4c1d-9b11-000000000106",
        "agent_id": "c15a0001-0001-4001-8001-000000000106",
        "os": _UBUNTU,
        "user": {"name": "deploy", "id": "1001"},
    },
]

_HOST_BY_NAME  = {h["name"]: h for h in _HOSTS}
_WINDOWS_USERS = [h["user"]["name"] for h in _HOSTS if h["os"]["type"] == "windows"]
_ADMIN_HOST    = "wks-it-01"
_LINUX_HOST    = "srv-web-01"


# ---------------------------------------------------------------------------
# Executables
# ---------------------------------------------------------------------------

_EXE = {
    "explorer.exe":           r"C:\Windows\explorer.exe",
    "svchost.exe":            r"C:\Windows\System32\svchost.exe",
    "taskhostw.exe":          r"C:\Windows\System32\taskhostw.exe",
    "backgroundTaskHost.exe": r"C:\Windows\System32\backgroundTaskHost.exe",
    "chrome.exe":             r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "OUTLOOK.EXE":            r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
    "EXCEL.EXE":              r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE",
    "ms-teams.exe":           r"C:\Program Files\WindowsApps\MSTeams_24277.3507.3205.5228_x64__8wekyb3d8bbwe\ms-teams.exe",
    "cmd.exe":                r"C:\Windows\System32\cmd.exe",
    "net.exe":                r"C:\Windows\System32\net.exe",
    "ssh.exe":                r"C:\Windows\System32\OpenSSH\ssh.exe",
}

_PE_NAMES = {
    "explorer.exe": "EXPLORER.EXE",
    "OUTLOOK.EXE":  "Outlook.exe",
    "EXCEL.EXE":    "Excel.exe",
    "cmd.exe":      "Cmd.Exe",
}

_SYSTEM_TASKS = [("taskhostw.exe", []),
                 ("backgroundTaskHost.exe", ["-ServerName:BackgroundTaskHost.WebAccountProvider"])]
_USER_APPS    = ["chrome.exe", "OUTLOOK.EXE", "EXCEL.EXE", "ms-teams.exe"]

_SUDO_COMMANDS = [
    "/usr/bin/systemctl restart nginx",
    "/usr/bin/systemctl status nginx",
    "/usr/bin/apt list --upgradable",
    "/usr/bin/tail -n 100 /var/log/nginx/error.log",
]


# ---------------------------------------------------------------------------
# Attack definition
# ---------------------------------------------------------------------------
# Offsets are seconds from the start of the attack.

_ATTACK = {
    "live_host":     "wks-fin-02",
    "historic_host": "wks-hr-01",
    "live_lead":     timedelta(minutes=2),   # live attack starts 2 minutes ago
    "backdoor_user": "support_admin",
    "backdoor_uid":  1002,
}
_BACKDOOR_ARGS = ["user", _ATTACK["backdoor_user"], "LabOnly-2026!", "/add"]

_NET_USER_OFFSET  = 12
_SSH_OFFSET       = 30
_SUDO_OFFSET      = 38
_USERADD_OFFSET   = 39


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _ingested(ts: datetime) -> str:
    # Prebuilt rules search on event.ingested, so it must be present.
    return _fmt(ts + timedelta(milliseconds=random.randint(800, 4000)))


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
    """Long-running Windows parent processes (started before the window)."""
    return {
        "explorer": _new_proc("explorer.exe", [], host["user"]),
        "svchost":  _new_proc("svchost.exe", ["-k", "netsvcs", "-p", "-s", "Schedule"],
                              _SYSTEM_USER),
    }


def _is_business_hours(ts: datetime) -> bool:
    return ts.weekday() < 5 and 8 <= ts.hour < 18


def _host_fields(host: dict) -> dict:
    return {
        "name":         host["name"],
        "hostname":     host["name"],
        "id":           host["id"],
        "ip":           [host["ip"]],
        "mac":          [host["mac"]],
        "architecture": "x86_64",
        "os":           dict(host["os"]),
    }


# ---------------------------------------------------------------------------
# Windows process events (logs-endpoint.events.process-*)
# ---------------------------------------------------------------------------

def _process_doc(host: dict, ts: datetime, proc: dict, parent: dict) -> dict:
    return {
        "@timestamp": _fmt(ts),
        "ecs":   {"version": _ECS_VERSION},
        "agent": {"id": host["agent_id"], "type": "endpoint", "version": _AGENT_VERSION},
        "elastic": {"agent": {"id": host["agent_id"]}},
        "host":  _host_fields(host),
        "event": {
            "kind":     "event",
            "category": ["process"],
            "type":     ["start"],
            "action":   "start",
            "dataset":  _DS_PROCESS,
            "module":   "endpoint",
            "ingested": _ingested(ts),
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
# Linux auth.log events (logs-system.auth-*)
# ---------------------------------------------------------------------------
# These mirror what the System integration's ingest pipeline produces when it
# parses /var/log/auth.log, including event.category, event.type and outcome.

def _auth_doc(host: dict, ts: datetime, program: str, message: str,
              category: list, etype: list, action: str = None,
              outcome: str = None) -> dict:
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
        "ingested": _ingested(ts),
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
        "host":    _host_fields(host),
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


def _ssh_login_doc(host: dict, ts: datetime, user: str, src_ip: str,
                   method: str, success: bool = True) -> dict:
    port = random.randint(40000, 65000)
    if success:
        msg = f"Accepted {method} for {user} from {src_ip} port {port} ssh2"
        doc = _auth_doc(host, ts, "sshd", msg, ["authentication", "session"],
                        ["info"], "ssh_login", "success")
        ssh_event = "Accepted"
    else:
        msg = f"Failed {method} for {user} from {src_ip} port {port} ssh2"
        doc = _auth_doc(host, ts, "sshd", msg, ["authentication"],
                        ["info"], "ssh_login", "failure")
        ssh_event = "Failed"
    doc["system"] = {"auth": {"ssh": {"event": ssh_event, "method": method}}}
    doc["user"]   = {"name": user}
    doc["source"] = {"address": src_ip, "ip": src_ip, "port": port}
    doc["related"].update({"user": [user], "ip": [src_ip]})
    return doc


def _sudo_doc(host: dict, ts: datetime, user: str, command: str) -> dict:
    pwd = f"/home/{user}"
    msg = f"{user} : TTY=pts/0 ; PWD={pwd} ; USER=root ; COMMAND={command}"
    doc = _auth_doc(host, ts, "sudo", msg, ["process"], ["start"])
    doc["user"]   = {"name": user, "effective": {"name": "root"}}
    doc["system"] = {"auth": {"sudo": {"tty": "pts/0", "pwd": pwd,
                                       "user": "root", "command": command}}}
    doc["related"]["user"] = [user, "root"]
    return doc


def _groupadd_doc(host: dict, ts: datetime, group: str, gid: int) -> dict:
    """'new group' line: event.type is [group, creation], not user."""
    doc = _auth_doc(host, ts, "groupadd", f"new group: name={group}, GID={gid}",
                    ["iam"], ["group", "creation"], "group-created", "success")
    doc["group"] = {"name": group, "id": str(gid)}
    return doc


def _useradd_doc(host: dict, ts: datetime, new_user: str, uid: int) -> dict:
    """
    'new user' line: event.type is [user, creation].

    Current versions of the System integration store the new account in
    user.target.name; older versions stored it in user.name.  The Linux
    User Account Creation rule requires user.name, so both are populated.
    """
    home, shell = f"/home/{new_user}", "/bin/bash"
    msg = (f"new user: name={new_user}, UID={uid}, GID={uid}, "
           f"home={home}, shell={shell}")
    doc = _auth_doc(host, ts, "useradd", msg, ["iam"], ["user", "creation"],
                    "user-created", "success")
    doc["user"]   = {"name": new_user, "target": {"name": new_user, "id": str(uid)}}
    doc["group"]  = {"id": str(uid)}
    doc["system"] = {"auth": {"useradd": {"home": home, "shell": shell}}}
    doc["related"]["user"] = [new_user]
    return doc


def _passwd_change_doc(host: dict, ts: datetime, user: str) -> dict:
    """'password changed' line: event.type is [change], not creation."""
    doc = _auth_doc(host, ts, "passwd",
                    f"pam_unix(passwd:chauthtok): password changed for {user}",
                    ["iam"], ["change"], "password-changed", "success")
    doc["user"] = {"target": {"name": user}}
    doc["related"]["user"] = [user]
    return doc


# ---------------------------------------------------------------------------
# Baseline (benign) activity
# ---------------------------------------------------------------------------

def _windows_baseline_hour(host: dict, state: dict, hour_start: datetime) -> list:
    docs = []

    def at() -> datetime:
        return hour_start + timedelta(seconds=random.randint(0, 3599),
                                      microseconds=random.randint(0, 999999))

    for _ in range(random.randint(1, 3)):
        name, args = random.choice(_SYSTEM_TASKS)
        _spawn(docs, host, at(), state["svchost"], name, args, _SYSTEM_USER)

    if not _is_business_hours(hour_start):
        return docs

    for _ in range(random.randint(2, 5)):
        _spawn(docs, host, at(), state["explorer"], random.choice(_USER_APPS), [])

    if host["role"] == "admin" and random.random() < 0.25:
        # Help desk work: look up a colleague's account (a lookup, not a creation)
        ts    = at()
        cmd   = _spawn(docs, host, ts, state["explorer"], "cmd.exe", [])
        other = random.choice([u for u in _WINDOWS_USERS if u != host["user"]["name"]])
        _spawn(docs, host, ts + timedelta(seconds=random.randint(5, 120)),
               cmd, "net.exe", ["user", other, "/domain"])
    return docs


def _linux_baseline_hour(host: dict, hour_start: datetime) -> list:
    """IT admin SSH sessions with sudo during business hours."""
    docs = []
    if not _is_business_hours(hour_start) or random.random() >= 0.40:
        return docs

    admin_ip = _HOST_BY_NAME[_ADMIN_HOST]["ip"]
    user     = host["user"]["name"]
    ts = hour_start + timedelta(seconds=random.randint(0, 3000),
                                microseconds=random.randint(0, 999999))
    if random.random() < 0.10:
        # A mistyped password first: one failure, nowhere near brute force
        docs.append(_ssh_login_doc(host, ts, user, admin_ip, "password", success=False))
        ts += timedelta(seconds=random.randint(5, 20))
    docs.append(_ssh_login_doc(host, ts, user, admin_ip, "publickey"))
    for cmd in random.sample(_SUDO_COMMANDS, k=random.randint(1, 3)):
        ts += timedelta(seconds=random.randint(10, 240))
        docs.append(_sudo_doc(host, ts, user, cmd))
    return docs


def _linux_near_misses(host: dict, window_start: datetime) -> list:
    """
    Two one-off account-management events that are NOT user creations:
      day 2: sudo groupadd webadmins   -> event.type [group, creation]
      day 4: sudo passwd deploy        -> event.type [change]
    """
    docs     = []
    admin_ip = _HOST_BY_NAME[_ADMIN_HOST]["ip"]
    user     = host["user"]["name"]

    ts = (window_start + timedelta(days=2)).replace(hour=10, minute=30, second=0, microsecond=0)
    docs.append(_ssh_login_doc(host, ts, user, admin_ip, "publickey"))
    docs.append(_sudo_doc(host, ts + timedelta(seconds=40), user, "/usr/sbin/groupadd webadmins"))
    docs.append(_groupadd_doc(host, ts + timedelta(seconds=41), "webadmins", 1003))

    ts = (window_start + timedelta(days=4)).replace(hour=15, minute=5, second=0, microsecond=0)
    docs.append(_ssh_login_doc(host, ts, user, admin_ip, "publickey"))
    docs.append(_sudo_doc(host, ts + timedelta(seconds=30), user, f"/usr/bin/passwd {user}"))
    docs.append(_passwd_change_doc(host, ts + timedelta(seconds=52), user))
    return docs


# ---------------------------------------------------------------------------
# Attack
# ---------------------------------------------------------------------------

def _attack(host: dict, state: dict, start: datetime) -> list:
    """
      +0s   explorer.exe -> cmd.exe
      +12s  cmd.exe -> net.exe user support_admin ... /add   (User Account Creation)
      +30s  cmd.exe -> ssh.exe deploy@srv-web-01
      +31s  srv-web-01: Accepted password for deploy
      +38s  srv-web-01: sudo useradd -m -s /bin/bash support_admin
      +39s  srv-web-01: new group / new user support_admin  (Linux User Account Creation)
    """
    docs = []

    def t(seconds: int) -> datetime:
        return start + timedelta(seconds=seconds, microseconds=random.randint(0, 999999))

    backdoor = _ATTACK["backdoor_user"]
    linux    = _HOST_BY_NAME[_LINUX_HOST]
    deploy   = linux["user"]["name"]

    cmd = _spawn(docs, host, t(0), state["explorer"], "cmd.exe", [])
    _spawn(docs, host, t(_NET_USER_OFFSET), cmd, "net.exe", _BACKDOOR_ARGS)
    _spawn(docs, host, t(_SSH_OFFSET - 1), cmd, "ssh.exe", [f"{deploy}@{linux['name']}"])

    docs.append(_ssh_login_doc(linux, t(_SSH_OFFSET), deploy, host["ip"], "password"))
    docs.append(_sudo_doc(linux, t(_SUDO_OFFSET), deploy,
                          f"/usr/sbin/useradd -m -s /bin/bash {backdoor}"))
    docs.append(_groupadd_doc(linux, t(_USERADD_OFFSET), backdoor, _ATTACK["backdoor_uid"]))
    docs.append(_useradd_doc(linux, t(_USERADD_OFFSET), backdoor, _ATTACK["backdoor_uid"]))
    return docs


def _timeline() -> list:
    """(offset, description, rule) rows for console output."""
    b = _ATTACK["backdoor_user"]
    return [
        (0,                "explorer.exe starts cmd.exe", ""),
        (_NET_USER_OFFSET, f"cmd.exe runs net.exe {' '.join(_BACKDOOR_ARGS)}",
         "User Account Creation"),
        (_SSH_OFFSET - 1,  f"cmd.exe runs ssh.exe deploy@{_LINUX_HOST}", ""),
        (_SSH_OFFSET,      f"{_LINUX_HOST}: Accepted password for deploy", ""),
        (_SUDO_OFFSET,     f"{_LINUX_HOST}: sudo useradd -m -s /bin/bash {b}", ""),
        (_USERADD_OFFSET,  f"{_LINUX_HOST}: useradd new user: name={b}",
         "Linux User Account Creation"),
    ]


# ---------------------------------------------------------------------------
# Index template setup
# ---------------------------------------------------------------------------
# Built from the built-in logs@ and ecs@ component templates (the same
# building blocks Fleet integrations use) plus a small custom component that
# pins the field types the rules rely on.  Priority 500 overrides the
# Elastic Defend and System package templates (priority 200) for this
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
                "outcome":  {"type": "keyword"},
            }},
            "host": {"properties": {
                "name": {"type": "keyword"},
                "ip":   {"type": "ip"},
                "os":   {"properties": {"type": {"type": "keyword"}}},
            }},
            "user": {"properties": {
                "name":      {"type": "keyword"},
                "target":    {"properties": {"name": {"type": "keyword"}}},
                "effective": {"properties": {"name": {"type": "keyword"}}},
            }},
            "group":   {"properties": {"name": {"type": "keyword"}, "id": {"type": "keyword"}}},
            "process": {"properties": {
                "name":         {"type": "keyword"},
                "args":         {"type": "keyword"},
                "command_line": _COMMAND_LINE_MAPPING,
                "parent": {"properties": {
                    "name":         {"type": "keyword"},
                    "command_line": _COMMAND_LINE_MAPPING,
                }},
            }},
            "source": {"properties": {"ip": {"type": "ip"}, "address": {"type": "keyword"}}},
        }
    },
}


def _template_names() -> tuple:
    ns = CONFIG["namespace"]
    component = f"{ns}@custom"
    index_templates = [
        (f"logs-endpoint.events-{ns}", f"logs-endpoint.events.*-{ns}"),
        (f"logs-system.auth-{ns}",     f"logs-system.auth-{ns}"),
    ]
    return component, index_templates


def setup_templates(es: Elasticsearch) -> None:
    component, index_templates = _template_names()
    print("Setting up index templates...")
    es.cluster.put_component_template(name=component, template=_COMPONENT_TEMPLATE)
    print(f"  Component template : {component}")
    for name, pattern in index_templates:
        es.indices.put_index_template(
            name=name,
            index_patterns=[pattern],
            data_stream={},
            priority=500,
            composed_of=_BUILTIN_COMPONENTS + [component],
            ignore_missing_component_templates=_BUILTIN_COMPONENTS,
            meta={"description": "Chapter 15 lab — prebuilt detection rules", "managed": False},
        )
        print(f"  Index template     : {name}  ({pattern})")
    print()


def delete_existing_data(es: Elasticsearch) -> None:
    print("Removing previous data (delete_existing = True)...")
    for ds in (_DS_PROCESS, _DS_AUTH):
        name = f"logs-{ds}-{CONFIG['namespace']}"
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


def _baseline_docs(window_start: datetime, window_end: datetime):
    start_str, end_str = _fmt(window_start), _fmt(window_end)
    first = window_start.replace(minute=0, second=0, microsecond=0)

    def in_window(docs):
        return (d for d in docs if start_str <= d["@timestamp"] <= end_str)

    for host in _HOSTS:
        is_linux = host["os"]["type"] == "linux"
        state    = None if is_linux else _host_state(host)
        ts = first
        while ts <= window_end:
            if is_linux:
                yield from in_window(_linux_baseline_hour(host, ts))
            else:
                yield from in_window(_windows_baseline_hour(host, state, ts))
            ts += timedelta(hours=1)
        if is_linux:
            yield from in_window(_linux_near_misses(host, window_start))
        if CONFIG["historic_attack"] and host["name"] == _ATTACK["historic_host"]:
            yield from _attack(host, state, _historic_start(window_end))


def _historic_start(window_end: datetime) -> datetime:
    day = window_end - timedelta(days=CONFIG["historic_attack_days_ago"])
    return day.replace(hour=14, minute=12, second=0, microsecond=0)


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
    print(f"Attack starting on {host_name}:")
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
    print("--- Windows: net.exe user ... /add ---")
    print(json.dumps(docs[1], indent=2))
    print()
    print("--- Linux: useradd new user ---")
    print(json.dumps(docs[-1], indent=2))
    print()
    print_timeline(host["name"], start)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Chapter 15 — generate data for the prebuilt User Account Creation rules.")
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
    print("  Chapter 15 — Prebuilt Rules Data Generator")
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
        print("Done.  Enabled rules run every 5 minutes and look back 9 minutes,")
        print("so alerts appear in Security -> Alerts within about 5 minutes.")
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
    print(f"  logs-{_DS_PROCESS}-{ns}")
    print(f"  logs-{_DS_AUTH}-{ns}")
    print()
    print("Next steps:")
    print("  1. Install and enable 'User Account Creation' and")
    print("     'Linux User Account Creation' from Add Elastic rules.")
    print("  2. Run:  python generate_prebuilt_rules_data.py --attack")


if __name__ == "__main__":
    main()
