#!/usr/bin/env python3
"""
generate_machine_learning_rule_data.py — Chapter 16 data for the machine learning rule

Generates Windows logon events that trigger the prebuilt machine learning rule:

    Unusual Source IP for a User to Logon from
    rule_id d4b73fa0-9d43-465e-b8bf-50230da6718b
    ML job  auth_rare_source_ip_for_a_user_ea  (Security: Authentication module)

The job learns which source IP addresses each user normally logs on from
(function "rare", by source.ip, partitioned by user.name).  It creates an
anomaly when a user logs on from an address that is rare for that user, and
the rule turns anomalies that score 75 or more into alerts.

Scenario
--------
Three finance and HR users map network drives on the file server srv-file-01.
Each user has two normal addresses: a workstation used in business hours, and
a virtual desktop that stays connected around the clock.

The attacker has a.patel's password.  They use it from s.kowalski's
workstation (wks-fin-02, 10.10.20.22) to connect to the file server.  That
address is normal for s.kowalski but has never been used by a.patel.  Each
later attack comes from another address a.patel has not used.

The score depends on how many 15-minute buckets the job has seen, not on how
many events the attacker generates: see the note above _baseline_day.

The baseline contains activity that must NOT alert:
    * s.kowalski logging on from 10.10.20.22 hundreds of times.  The job
      models each user separately, so the address is only normal for s.kowalski.
    * l.nguyen mistyping a password.  Failed logons (event.outcome:
      failure) are not sent to the job at all.

Modes
-----
    python generate_machine_learning_rule_data.py               # 60-day baseline + historic attack
    python generate_machine_learning_rule_data.py --continuous  # live logons until Ctrl+C; Enter = attack
    python generate_machine_learning_rule_data.py --attack      # attack in the last minute, then exit
    python generate_machine_learning_rule_data.py --dry-run     # print samples, write nothing

--continuous keeps the job fed with live logons, so it stays in real time,
and prints each new anomaly and alert as it appears.

Data produced
-------------
    logs-system.security-ch16ml   (System integration format, Windows Security log)

Requirements
------------
    pip install -r requirements.txt
"""

import argparse
import json
import random
import sys
import threading
import urllib3
import uuid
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

    # Days of benign baseline activity to generate.  A shorter baseline
    # lowers the score of the attack, and below about 45 days it may not
    # reach the rule's threshold of 75.
    "days": 60,

    # Documents sent per bulk request.
    "batch_size": 500,

    # Data stream namespace.  Each Chapter 16 script uses its own namespace
    # so the scripts never overwrite each other's data.
    "namespace": "ch16ml",

    # The machine learning job the rule uses.  The script only reads its
    # status, to warn you if the datafeed is not running.
    "ml_job_id": "auth_rare_source_ip_for_a_user_ea",

    # --continuous writes a batch of live logons this often.
    "live_interval_seconds": 60,

    # Inject one copy of the attack into the baseline so the job has a
    # historic anomaly to show in the Anomaly Explorer.
    "historic_attack": True,
    "historic_attack_days_ago": 2,

    # Delete this script's data stream before generating the baseline, so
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

_DS_SECURITY = "system.security"

# Unusual Source IP for a User to Logon from
_RULE_ID         = "d4b73fa0-9d43-465e-b8bf-50230da6718b"
_RULE_THRESHOLD  = 75
_BUCKET_SPAN     = timedelta(minutes=15)

_SID_PREFIX = "S-1-5-21-1004336348-1177238915-682003330"
_DOMAIN     = "CORP"


# ---------------------------------------------------------------------------
# File server
# ---------------------------------------------------------------------------
# The System integration runs on srv-file-01 and reads its Windows Security
# log, so host.* is the file server and source.* is the computer the user
# connected from.

_SERVER = {
    "name": "srv-file-01",
    "ip": "10.10.0.30", "mac": "00-50-56-a1-00-30",
    "id": "3f6c2a1e-15a1-4c1d-9b11-000000000110",
    "agent_id": "c15a0001-0001-4001-8001-000000000110",
    "os": {
        "type": "windows", "family": "windows", "platform": "windows",
        "name": "Windows Server 2022 Standard", "version": "10.0",
        "full": "Windows Server 2022 Standard 21H2 (10.0.20348.2762)",
        "kernel": "10.0.20348.2762 (WinBuild.160101.0800)",
    },
}


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------
# Same names, workstations and SIDs as Chapter 15 and the entity analytics
# lab.  Each user connects from their own workstation in business hours, and
# from their own virtual desktop, which stays connected around the clock.

_USERS = [
    {"name": "a.patel",    "id": f"{_SID_PREFIX}-1104",
     "workstation": "WKS-FIN-01", "ip": "10.10.20.21",
     "vdi": "VDI-FIN-01", "vdi_ip": "10.10.70.21"},
    {"name": "s.kowalski", "id": f"{_SID_PREFIX}-1107",
     "workstation": "WKS-FIN-02", "ip": "10.10.20.22",
     "vdi": "VDI-FIN-02", "vdi_ip": "10.10.70.22"},
    {"name": "l.nguyen",   "id": f"{_SID_PREFIX}-1112",
     "workstation": "WKS-HR-01",  "ip": "10.10.30.31",
     "vdi": "VDI-HR-01",  "vdi_ip": "10.10.70.31"},
]

_USER_BY_NAME = {u["name"]: u for u in _USERS}


# ---------------------------------------------------------------------------
# Attack definition
# ---------------------------------------------------------------------------
# The attacker has a.patel's password and connects to the file server with
# NTLM: first with a typo, then twice successfully.  Domain-joined
# workstations normally use Kerberos, so NTLM is a second clue.
#
# The first live attack comes from s.kowalski's workstation, and each later
# one from the next compromised workstation in the list.  The historic copy
# comes from a laptop plugged into a meeting room network port, which is not
# in the asset inventory.  An address the job has already seen for a.patel
# scores lower, so every attack uses an address that is new for a.patel.

_ATTACK = {
    "user":      "a.patel",
    "live": [
        {"workstation": "WKS-FIN-02", "ip": "10.10.20.22"},
        {"workstation": "WKS-HR-01",  "ip": "10.10.30.31"},
        {"workstation": "WKS-IT-01",  "ip": "10.10.40.41"},
        {"workstation": "WKS-ENG-01", "ip": "10.10.50.51"},
    ],
    "historic":  {"workstation": "DESKTOP-4T7KQ2M", "ip": "10.10.60.77"},
    # The datafeed searches up to now minus its query delay (60-120 seconds),
    # so the live attack must be newer than that or the job never sees it.
    "live_lead": timedelta(seconds=40),
}

_ATTACK_STEPS = [
    # offset  outcome
    (0,  "failure"),
    (15, "success"),
    (30, "success"),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_record_id = 1_840_000


def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _is_working_day(day: datetime) -> bool:
    return day.weekday() < 5


def _logon_id() -> str:
    return f"0x{random.randint(0x1000000, 0xfffffff):x}"


def _next_record_id() -> int:
    global _record_id
    _record_id += random.randint(1, 40)
    return _record_id


# ---------------------------------------------------------------------------
# Windows Security events (logs-system.security-*)
# ---------------------------------------------------------------------------
# These mirror what the System integration writes for event 4624 ("An account
# was successfully logged on") and 4625 ("An account failed to log on").  A
# network logon (type 3) is what a file server records when someone opens a
# share.  The integration copies TargetUserName to user.name and IpAddress to
# source.ip: the two fields the job uses.

def _logon_doc(ts: datetime, user: dict, src_ip: str, workstation: str,
               success: bool = True, ntlm: bool = False) -> dict:
    src_port = random.randint(49152, 65535)
    created  = ts + timedelta(milliseconds=random.randint(200, 1500))
    event_data = {
        "SubjectUserSid":            "S-1-0-0",
        "SubjectUserName":           "-",
        "SubjectDomainName":         "-",
        "SubjectLogonId":            "0x0",
        "TargetUserSid":             user["id"] if success else "S-1-0-0",
        "TargetUserName":            user["name"],
        "TargetDomainName":          _DOMAIN,
        "LogonType":                 "3",
        "LogonProcessName":          "NtLmSsp " if ntlm else "Kerberos",
        "AuthenticationPackageName": "NTLM" if ntlm else "Kerberos",
        "WorkstationName":           workstation if ntlm else "-",
        "TransmittedServices":       "-",
        "LmPackageName":             "NTLM V2" if ntlm else "-",
        "KeyLength":                 "128" if ntlm else "0",
        "ProcessId":                 "0x0",
        "ProcessName":               "-",
        "IpAddress":                 src_ip,
        "IpPort":                    str(src_port),
    }
    if success:
        event_data.update({
            "TargetLogonId":          _logon_id(),
            "LogonGuid":              "{00000000-0000-0000-0000-000000000000}" if ntlm
                                      else "{" + str(uuid.uuid4()) + "}",
            "ImpersonationLevel":     "%%1833",
            "RestrictedAdminMode":    "-",
            "VirtualAccount":         "%%1843",
            "ElevatedToken":          "%%1842",
            "TargetLinkedLogonId":    "0x0",
        })
        code, action, outcome = "4624", "logged-in", "success"
        keywords, task = ["Audit Success"], "Logon"
        message = ("An account was successfully logged on.\n\n"
                   f"Logon Type:\t\t3\n\nNew Logon:\n\tAccount Name:\t\t{user['name']}\n"
                   f"\tAccount Domain:\t\t{_DOMAIN}\n\nNetwork Information:\n"
                   f"\tWorkstation Name:\t{event_data['WorkstationName']}\n"
                   f"\tSource Network Address:\t{src_ip}\n\tSource Port:\t\t{src_port}\n\n"
                   f"Detailed Authentication Information:\n"
                   f"\tLogon Process:\t\t{event_data['LogonProcessName']}\n"
                   f"\tAuthentication Package:\t{event_data['AuthenticationPackageName']}")
    else:
        event_data.update({
            "Status":        "0xc000006d",
            "SubStatus":     "0xc000006a",
            "FailureReason": "%%2313",
        })
        code, action, outcome = "4625", "logon-failed", "failure"
        keywords, task = ["Audit Failure"], "Logon"
        message = ("An account failed to log on.\n\n"
                   f"Logon Type:\t\t\t3\n\nAccount For Which Logon Failed:\n"
                   f"\tAccount Name:\t\t{user['name']}\n\tAccount Domain:\t\t{_DOMAIN}\n\n"
                   "Failure Information:\n\tFailure Reason:\t\tUnknown user name or bad password.\n"
                   "\tStatus:\t\t\t0xC000006D\n\tSub Status:\t\t0xC000006A\n\n"
                   f"Network Information:\n\tWorkstation Name:\t{event_data['WorkstationName']}\n"
                   f"\tSource Network Address:\t{src_ip}\n\tSource Port:\t\t{src_port}")

    logon = {"type": "Network"}
    if success:
        logon["id"] = event_data["TargetLogonId"]
    else:
        logon["failure"] = {
            "reason":     "Unknown user name or bad password.",
            "status":     "This is either due to a bad username or authentication information",
            "sub_status": "User logon with misspelled or bad password",
        }

    source = {"ip": src_ip, "port": src_port}
    if workstation and ntlm:
        source["domain"] = workstation

    user_fields = {"name": user["name"], "domain": _DOMAIN}
    if success:
        user_fields["id"] = user["id"]

    return {
        "@timestamp": _fmt(ts),
        "ecs":   {"version": _ECS_VERSION},
        "agent": {"id": _SERVER["agent_id"], "name": _SERVER["name"],
                  "type": "filebeat", "version": _AGENT_VERSION},
        "elastic_agent": {"id": _SERVER["agent_id"], "version": _AGENT_VERSION,
                          "snapshot": False},
        "host": {
            "name":         _SERVER["name"],
            "hostname":     _SERVER["name"],
            "id":           _SERVER["id"],
            "ip":           [_SERVER["ip"]],
            "mac":          [_SERVER["mac"]],
            "architecture": "x86_64",
            "os":           dict(_SERVER["os"]),
        },
        "event": {
            "kind":     "event",
            "category": ["authentication"],
            "type":     ["start"],
            "action":   action,
            "outcome":  outcome,
            "code":     code,
            "provider": "Microsoft-Windows-Security-Auditing",
            "module":   "system",
            "dataset":  _DS_SECURITY,
            "created":  _fmt(created),
            "ingested": _fmt(created + timedelta(milliseconds=random.randint(800, 4000))),
        },
        "log":     {"level": "information"},
        "message": message,
        "winlog": {
            "channel":       "Security",
            "event_id":      code,
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "provider_guid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
            "computer_name": f"{_SERVER['name']}.corp.local",
            "record_id":     str(_next_record_id()),
            "api":           "wineventlog",
            "opcode":        "Info",
            "task":          task,
            "keywords":      keywords,
            "process":       {"pid": 784, "thread": {"id": random.randint(800, 9000)}},
            "logon":         logon,
            "event_data":    event_data,
        },
        "user":    user_fields,
        "source":  source,
        "related": {"user": [user["name"]], "ip": [src_ip]},
        "data_stream": {"type": "logs", "dataset": _DS_SECURITY,
                        "namespace": CONFIG["namespace"]},
    }


def _user_logon(ts: datetime, user: dict, success: bool = True) -> dict:
    return _logon_doc(ts, user, user["ip"], user["workstation"], success)


def _vdi_logon(ts: datetime, user: dict) -> dict:
    return _logon_doc(ts, user, user["vdi_ip"], user["vdi"])


# ---------------------------------------------------------------------------
# Baseline (benign) activity
# ---------------------------------------------------------------------------
# Business hours are 08:00-18:00 UTC, Monday to Friday.  Each mapped drive,
# Explorer window and Office document on the share opens a new network
# logon, so every user logs on to the file server several times an hour.
# Each user's virtual desktop also reconnects its drives at least once in
# every 15-minute bucket, day and night.
#
# The rare function records whether an address appeared in a bucket, not how
# many times, and scores a new address by its share of everything seen for
# that user.  The rule needs a score of 75, which takes a share of about 1 in
# 2,000 or less.  Only the number of occupied buckets moves that share, which
# is why the baseline is long and has a logon in every bucket.  Extra events
# in the attack would make no difference.

def _baseline_day(day: datetime) -> list:
    docs = []
    for user in _USERS:
        for bucket in range(96):
            docs.append(_vdi_logon(day + _BUCKET_SPAN * bucket
                                   + timedelta(seconds=random.randint(0, 899),
                                               microseconds=random.randint(0, 999999)), user))

    if not _is_working_day(day):
        return docs

    for user in _USERS:
        # Roughly one day off a month
        if random.random() < 0.05:
            continue

        start_hour = random.choice([8, 8, 8, 9])
        end_hour   = random.choice([17, 17, 18, 18, 18, 19])
        for hour in range(start_hour, end_hour):
            hour_start = day.replace(hour=hour)
            if hour == 12 and random.random() < 0.5:
                continue   # lunch
            for _ in range(random.randint(2, 6)):
                ts = hour_start + timedelta(seconds=random.randint(0, 3599),
                                            microseconds=random.randint(0, 999999))
                docs.append(_user_logon(ts, user))

        # l.nguyen mistypes the password a couple of times a week.  Failed
        # logons are filtered out by the datafeed, so the job never sees them.
        if user["name"] == "l.nguyen" and random.random() < 0.4:
            ts = day.replace(hour=start_hour, minute=random.randint(0, 20),
                             second=random.randint(0, 59))
            docs.append(_user_logon(ts, user, success=False))
            docs.append(_user_logon(ts + timedelta(seconds=random.randint(8, 30)), user))
    return docs


def _live_docs() -> list:
    """
    Normal logons for --continuous, timestamped a few seconds ago so they are
    always newer than the point the datafeed has reached.  The workstations
    are only used in business hours; the virtual desktops never stop.
    """
    now = datetime.now(tz=timezone.utc)
    at_work = _is_working_day(now) and 8 <= now.hour < 18
    docs = []
    for user in _USERS:
        if random.random() >= 0.5:
            continue
        ts = now - timedelta(seconds=random.randint(2, 20),
                             microseconds=random.randint(0, 999999))
        docs.append(_user_logon(ts, user) if at_work and random.random() < 0.5
                    else _vdi_logon(ts, user))
    return docs


# ---------------------------------------------------------------------------
# Attack
# ---------------------------------------------------------------------------

def _attack(start: datetime, origin: dict) -> list:
    """
      +0s   4625  a.patel from <origin>, NTLM, bad password   (ignored by the job)
      +15s  4624  a.patel from <origin>, NTLM                  (rare source IP for a.patel)
      +30s  4624  a.patel from <origin>, NTLM
    """
    user = _USER_BY_NAME[_ATTACK["user"]]
    return [_logon_doc(start + timedelta(seconds=o, microseconds=random.randint(0, 999999)),
                       user, origin["ip"], origin["workstation"],
                       success=(outcome == "success"), ntlm=True)
            for o, outcome in _ATTACK_STEPS]


def _next_origin(es: Elasticsearch) -> dict:
    """The first attacker address that a.patel has not logged on from yet."""
    resp = es.options(ignore_status=404).search(
        index=_data_stream(),
        size=0,
        query={"bool": {"filter": [
            {"term": {"user.name": _ATTACK["user"]}},
            {"term": {"event.outcome": "success"}},
        ]}},
        aggs={"addresses": {"terms": {"field": "source.ip", "size": 100}}},
    )
    used = (set() if resp.meta.status != 200 else
            {b["key"] for b in resp.body["aggregations"]["addresses"]["buckets"]})
    for origin in _ATTACK["live"]:
        if origin["ip"] not in used:
            return origin
    return {"workstation": f"DESKTOP-{random.randint(0x1000000, 0xfffffff):X}",
            "ip": f"10.10.60.{random.randint(100, 250)}"}


def _timeline(origin: dict) -> list:
    src = f"{origin['ip']} ({origin['workstation']})"
    return [(o,
             f"{'4624 logon' if outcome == 'success' else '4625 failed'}  "
             f"{_ATTACK['user']} from {src} to {_SERVER['name']}",
             "anomaly: rare source.ip for user.name a.patel" if outcome == "success" else None)
            for o, outcome in _ATTACK_STEPS]


# ---------------------------------------------------------------------------
# Index template setup
# ---------------------------------------------------------------------------
# Built from the built-in logs@ and ecs@ component templates plus a small
# custom component that pins the field types the job relies on.  Priority
# 500 overrides the System integration template (priority 200) for this
# namespace only.

_BUILTIN_COMPONENTS = ["logs@mappings", "logs@settings", "ecs@mappings"]

_COMPONENT_TEMPLATE = {
    "settings": {"index.number_of_shards": 1, "index.auto_expand_replicas": "0-1"},
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "event": {"properties": {
                "created":  {"type": "date"},
                "ingested": {"type": "date"},
                "kind":     {"type": "keyword"},
                "category": {"type": "keyword"},
                "type":     {"type": "keyword"},
                "action":   {"type": "keyword"},
                "outcome":  {"type": "keyword"},
                "code":     {"type": "keyword"},
                "dataset":  {"type": "keyword"},
                "module":   {"type": "keyword"},
            }},
            "host": {"properties": {
                "name": {"type": "keyword"},
                "id":   {"type": "keyword"},
                "ip":   {"type": "ip"},
            }},
            "user": {"properties": {
                "name":   {"type": "keyword"},
                "id":     {"type": "keyword"},
                "domain": {"type": "keyword"},
            }},
            "source": {"properties": {
                "ip":     {"type": "ip"},
                "port":   {"type": "long"},
                "domain": {"type": "keyword"},
            }},
            "process": {"properties": {"name": {"type": "keyword"}}},
            "winlog": {"properties": {
                "event_id": {"type": "keyword"},
                "logon": {"properties": {
                    "id":   {"type": "keyword"},
                    "type": {"type": "keyword"},
                }},
            }},
            "related": {"properties": {
                "ip":   {"type": "ip"},
                "user": {"type": "keyword"},
            }},
        }
    },
}


def _data_stream() -> str:
    return f"logs-{_DS_SECURITY}-{CONFIG['namespace']}"


def setup_templates(es: Elasticsearch) -> None:
    ns        = CONFIG["namespace"]
    component = f"{ns}@custom"
    name      = _data_stream()

    print("Setting up index templates...")
    es.cluster.put_component_template(name=component, template=_COMPONENT_TEMPLATE)
    print(f"  Component template : {component}")
    es.indices.put_index_template(
        name=name,
        index_patterns=[name],
        data_stream={},
        priority=500,
        composed_of=_BUILTIN_COMPONENTS + [component],
        ignore_missing_component_templates=_BUILTIN_COMPONENTS,
        meta={"description": "Chapter 16 lab — machine learning rule", "managed": False},
    )
    print(f"  Index template     : {name}")
    print()


def delete_existing_data(es: Elasticsearch) -> None:
    print("Removing previous data (delete_existing = True)...")
    name = _data_stream()
    resp = es.options(ignore_status=404).indices.delete_data_stream(name=name)
    print(f"  {name:<45} {'deleted' if resp.meta.status == 200 else 'not present'}")
    print()


# ---------------------------------------------------------------------------
# Machine learning job check
# ---------------------------------------------------------------------------
# The job only sees new events while its datafeed is started.  The script
# never creates or changes the job: that is done in Kibana (see the README).

def datafeed_state(es: Elasticsearch) -> str:
    datafeed = f"datafeed-{CONFIG['ml_job_id']}"
    try:
        resp = es.options(ignore_status=404).ml.get_datafeed_stats(datafeed_id=datafeed)
    except Exception:
        return "unknown"
    if resp.meta.status == 404 or not resp.body.get("datafeeds"):
        return "missing"
    return resp.body["datafeeds"][0]["state"]


def check_ml_job(es: Elasticsearch, live: bool) -> None:
    state = datafeed_state(es)
    print(f"ML job {CONFIG['ml_job_id']}: datafeed {state}")
    if live and state != "started":
        print("[WARNING] The datafeed is not started, so the job will not see live events")
        print("          and the rule cannot alert.  Start the job (see the README), wait for")
        print("          it to finish reading the baseline, then run this again.")
    elif not live and state == "started":
        print("[WARNING] The datafeed is already running and has read the old baseline.")
        print("          It will not go back to read the new one.  Stop the datafeed and")
        print("          reset the job (rules/kibana_dev_tools_requests.txt, section 6),")
        print("          then start it again.")
    print()


def new_anomalies(es: Elasticsearch, since: datetime, seen: set) -> list:
    """Anomaly records written since `since` that have not been printed yet."""
    try:
        resp = es.ml.get_records(job_id=CONFIG["ml_job_id"],
                                 start=_fmt(since - _BUCKET_SPAN),
                                 sort="timestamp", page={"size": 100})
    except Exception:
        return []
    lines = []
    for rec in resp.body.get("records", []):
        key = (rec["timestamp"], rec.get("partition_field_value"), rec.get("by_field_value"))
        if key in seen:
            continue
        seen.add(key)
        bucket = datetime.fromtimestamp(rec["timestamp"] / 1000, tz=timezone.utc)
        score  = rec["record_score"]
        verdict = "the rule will alert" if score >= _RULE_THRESHOLD else "below the rule threshold"
        lines.append(f"  ANOMALY  bucket {bucket:%H:%M}  {rec.get('partition_field_value')} "
                     f"from {rec.get('by_field_value')}  score {score:.0f}  ({verdict})")
    return lines


def new_alerts(es: Elasticsearch, since: datetime, seen: set) -> list:
    """Alerts from the rule created since `since` that have not been printed yet."""
    try:
        resp = es.options(ignore_status=404).search(
            index=".alerts-security.alerts-*",
            ignore_unavailable=True,
            size=50,
            query={"bool": {"filter": [
                {"term":  {"kibana.alert.rule.rule_id": _RULE_ID}},
                {"range": {"@timestamp": {"gte": _fmt(since)}}},
            ]}},
            sort=[{"@timestamp": "asc"}],
        )
    except Exception:
        return []
    if resp.meta.status != 200:
        return []
    lines = []
    for hit in resp.body["hits"]["hits"]:
        if hit["_id"] in seen:
            continue
        seen.add(hit["_id"])
        lines.append(f"  ALERT    {_field(hit['_source'], 'kibana.alert.rule.name')}"
                     f"  user {_field(hit['_source'], 'user.name')}")
    return lines


def _field(source: dict, path: str):
    """Reads a field whether the alert stores it dotted ("a.b") or nested."""
    if path in source:
        return source[path]
    value = source
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return "?"
        value = value[part]
    return value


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
    day = window_start.replace(hour=0, minute=0, second=0, microsecond=0)
    while day <= window_end:
        for doc in _baseline_day(day):
            if start_str <= doc["@timestamp"] <= end_str:
                yield doc
        day += timedelta(days=1)
    if CONFIG["historic_attack"]:
        yield from _attack(_historic_start(window_end), _ATTACK["historic"])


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

def print_timeline(start: datetime, origin: dict) -> None:
    print(f"Attack on {_ATTACK['user']}'s account:")
    for offset, desc, result in _timeline(origin):
        ts = start + timedelta(seconds=offset)
        print(f"  {ts.strftime('%Y-%m-%d %H:%M:%S')}  {desc}")
        if result:
            print(f"  {'':19}  -> {result}")
    print()


def print_users() -> None:
    print("Normal logons (the job learns two addresses per user):")
    for user in _USERS:
        print(f"  {user['name']:<12} from {user['ip']:<13} ({user['workstation']}) "
              f"and {user['vdi_ip']:<13} ({user['vdi']})")
    print()


def run_dry_run() -> None:
    now   = datetime.now(tz=timezone.utc).replace(microsecond=0)
    start = now - _ATTACK["live_lead"]
    print("Sample documents (dry run — nothing will be written to Elasticsearch)\n")
    print("--- Normal logon: a.patel from wks-fin-01 (Kerberos) ---")
    print(json.dumps(_user_logon(now, _USER_BY_NAME["a.patel"]), indent=2))
    print()
    print("--- Failed logon: l.nguyen mistypes the password (ignored by the job) ---")
    print(json.dumps(_user_logon(now, _USER_BY_NAME["l.nguyen"], success=False), indent=2))
    print()
    print("--- Attack: a.patel's account from wks-fin-02 (NTLM, rare source IP) ---")
    print(json.dumps(_attack(start, _ATTACK["live"][0])[1], indent=2))
    print()
    print_users()
    print_timeline(start, _ATTACK["live"][0])


def _watch_enter(pressed: threading.Event) -> None:
    """Sets `pressed` each time Enter is pressed (runs in a background thread)."""
    while True:
        try:
            input()
        except (EOFError, OSError):
            return
        pressed.set()


def run_continuous(es: Elasticsearch) -> None:
    """Writes live logons every interval until Ctrl+C; Enter injects the attack."""
    random.seed()
    interval = CONFIG["live_interval_seconds"]
    since    = datetime.now(tz=timezone.utc)
    seen_anomalies, seen_alerts = set(), set()

    check_ml_job(es, live=True)
    print_users()
    print(f"Writing normal logons every {interval} seconds. Press Ctrl+C to stop.")
    print("Press Enter to inject the attack.  The job scores it when the current")
    print("15-minute bucket closes, and the rule runs every 15 minutes, so the")
    print("alert appears within about 35 minutes.  Anomalies and alerts are printed")
    print("here as they appear.")
    print()

    pressed = threading.Event()
    threading.Thread(target=_watch_enter, args=(pressed,), daemon=True).start()

    try:
        while True:
            live = _live_docs()
            index_docs(es, live, quiet=True)
            stamp = datetime.now(tz=timezone.utc).strftime("%H:%M:%S")
            users = ", ".join(doc["user"]["name"] for doc in live) or "none"
            print(f"{stamp}  {len(live)} normal logons ({users})")
            for line in new_anomalies(es, since, seen_anomalies) + new_alerts(es, since, seen_alerts):
                print(line)

            if pressed.wait(timeout=interval):
                pressed.clear()
                origin = _next_origin(es)
                start = datetime.now(tz=timezone.utc) - _ATTACK["live_lead"]
                print()
                print_timeline(start, origin)
                index_docs(es, _attack(start, origin), quiet=True)
                last = start + timedelta(seconds=_ATTACK_STEPS[-1][0])
                bucket_end = (last.replace(minute=last.minute - last.minute % 15,
                                           second=0, microsecond=0) + _BUCKET_SPAN)
                print(f"Attack written.  Its bucket closes at {bucket_end:%H:%M} UTC; "
                      "the anomaly follows a minute or two later.")
                print()
    except KeyboardInterrupt:
        print("\nStopped.")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Chapter 16 — generate data for the machine learning rule.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--continuous", action="store_true",
                       help="write live logons until Ctrl+C; press Enter to inject the attack")
    group.add_argument("--attack", action="store_true",
                       help="inject the attack now (last minute) and exit; no baseline is generated")
    group.add_argument("--dry-run", action="store_true",
                       help="print sample documents and the attack timeline, then exit")
    return parser.parse_args()


def main():
    args = parse_args()
    if not CONFIG["verify_ssl"]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    print("=" * 65)
    print("  Chapter 16 — Machine Learning Rule Data Generator")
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

    if args.continuous:
        run_continuous(es)
        return

    if args.attack:
        random.seed()
        check_ml_job(es, live=True)
        origin = _next_origin(es)
        start = datetime.now(tz=timezone.utc) - _ATTACK["live_lead"]
        print_timeline(start, origin)
        print("Indexing attack events...")
        index_docs(es, _attack(start, origin))
        print()
        print("Done.  The job scores the logons when the current 15-minute bucket closes,")
        print("and the rule runs every 15 minutes, so the alert appears in")
        print("Security -> Alerts within about 35 minutes.")
        return

    random.seed(CONFIG.get("random_seed"))
    window_end   = datetime.now(tz=timezone.utc).replace(second=0, microsecond=0)
    window_start = window_end - timedelta(days=CONFIG["days"])

    check_ml_job(es, live=False)

    if CONFIG["delete_existing"]:
        delete_existing_data(es)

    print(f"Generating baseline: {window_start:%Y-%m-%d %H:%M} -> {window_end:%Y-%m-%d %H:%M} UTC")
    print()
    print_users()
    if CONFIG["historic_attack"]:
        print_timeline(_historic_start(window_end), _ATTACK["historic"])
    index_docs(es, _baseline_docs(window_start, window_end))

    print()
    print("Data stream ready:")
    print(f"  {_data_stream()}")
    print()
    print("Next steps:")
    print("  1. Create and start the ML job, and wait for it to read the baseline")
    print("  2. Install and enable the rule 'Unusual Source IP for a User to Logon from'")
    print("  3. Run:  python generate_machine_learning_rule_data.py --continuous")
    print("     and press Enter to inject the attack")


if __name__ == "__main__":
    main()
