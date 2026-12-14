#!/usr/bin/env python3
"""
generate_indicator_match_rule_data.py — Chapter 16 data for the indicator match rule

Generates TLS network events that trigger the custom indicator match rule:

    Chapter 16 - AbuseCH JA3 Fingerprint Match
    rule_id c16-threat-match-abusech-ja3
    (rules/indicator_match_abusech_ja3.json)

The rule compares the JA3 fingerprint of every TLS connection (tls.client.ja3)
with the indicators in the AbuseCH JA3 Fingerprint Blacklist feed
(threat.indicator.name), and alerts when they are the same.

Scenario
--------
The finance workstation wks-fin-01 is infected with the Tofsee spam bot.  The
malware's TLS client has the JA3 fingerprint ffefafdb86336d057eda5fdf02b3d5ce,
which AbuseCH lists as Tofsee.  Its command and control server is a new
address that is not in any feed: the fingerprint gives it away.

The baseline contains normal TLS traffic that must NOT alert:
    * Browsers, Teams, Outlook, OneDrive and Windows services on the four
      workstations.  Each has its own JA3 fingerprint, and none is in the feed.
    * The IT admin browses the abuse.ch website and downloads the feed with a
      Python script.  Visiting the feed is not the same as matching it.

The script also writes the Tofsee indicator itself, in the same format as the
AbuseCH integration, so you do not need the integration installed.

Modes
-----
    python generate_indicator_match_rule_data.py            # 7-day baseline + historic attack + indicator
    python generate_indicator_match_rule_data.py --attack   # attack in the last 3 minutes
    python generate_indicator_match_rule_data.py --dry-run  # print samples, write nothing

Data produced
-------------
    logs-network_traffic.tls-ch16intel          (Network Packet Capture integration format)
    logs-ti_abusech.ja3_fingerprints-ch16intel  (AbuseCH integration format)

Requirements
------------
    pip install -r requirements.txt
"""

import argparse
import base64
import hashlib
import ipaddress
import json
import random
import struct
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

    # Data stream namespace.  Each Chapter 16 script uses its own namespace
    # so the scripts never overwrite each other's data.
    "namespace": "ch16intel",

    # Write the Tofsee JA3 indicator in the AbuseCH integration format.  Set
    # to False if the AbuseCH integration is already collecting the JA3
    # Fingerprint Blacklist feed: the indicator is part of the real feed.
    "create_indicator": True,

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
_TI_ECS_VERSION = "8.11.0"   # set by the AbuseCH integration's ingest pipeline

_DS_TLS = "network_traffic.tls"
_DS_TI  = "ti_abusech.ja3_fingerprints"

# ---------------------------------------------------------------------------
# The indicator
# ---------------------------------------------------------------------------
# Taken from the AbuseCH JA3 Fingerprint Blacklist
# (https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv):
#     ja3_md5,Firstseen,Lastseen,Listingreason
#     ffefafdb86336d057eda5fdf02b3d5ce,2019-10-26 07:31:49,2020-07-25 00:14:09,Tofsee

_INDICATOR = {
    "ja3":        "ffefafdb86336d057eda5fdf02b3d5ce",
    "first_seen": "2019-10-26T07:31:49.000Z",
    "last_seen":  "2020-07-25T00:14:09.000Z",
    "reason":     "Tofsee",
}

_FEED_NAME     = "AbuseCH JA3 Fingerprint Blacklist"
_FEED_DASHBOARD = "ti_abusech-c0d8d1f0-3b20-11ec-ae50-2fdf1e96c6a6"
_FEED_INTERVAL = "1h"   # the integration downloads the feed every hour


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------
# Same names and host.id values as Chapter 15 and the entity analytics lab.
# Network Packet Capture runs on each workstation, so host.* is the
# workstation that made the connection.

_WIN11 = {
    "type": "windows", "family": "windows", "platform": "windows",
    "name": "Windows 11 Pro", "version": "10.0",
    "full": "Windows 11 Pro 23H2 (10.0.22631.4317)",
    "kernel": "23H2 (10.0.22631.4317)",
}

_HOSTS = [
    {"name": "wks-fin-01", "role": "workstation",
     "ip": "10.10.20.21", "mac": "00-50-56-a1-20-21",
     "id": "3f6c2a1e-15a1-4c1d-9b11-000000000101",
     "agent_id": "c15a0001-0001-4001-8001-000000000101"},
    {"name": "wks-fin-02", "role": "workstation",
     "ip": "10.10.20.22", "mac": "00-50-56-a1-20-22",
     "id": "3f6c2a1e-15a1-4c1d-9b11-000000000102",
     "agent_id": "c15a0001-0001-4001-8001-000000000102"},
    {"name": "wks-hr-01", "role": "workstation",
     "ip": "10.10.30.31", "mac": "00-50-56-a1-30-31",
     "id": "3f6c2a1e-15a1-4c1d-9b11-000000000103",
     "agent_id": "c15a0001-0001-4001-8001-000000000103"},
    {"name": "wks-it-01", "role": "admin",
     "ip": "10.10.40.41", "mac": "00-50-56-a1-40-41",
     "id": "3f6c2a1e-15a1-4c1d-9b11-000000000104",
     "agent_id": "c15a0001-0001-4001-8001-000000000104"},
]

_HOST_BY_NAME = {h["name"]: h for h in _HOSTS}


# ---------------------------------------------------------------------------
# TLS clients and their JA3 fingerprints
# ---------------------------------------------------------------------------
# A JA3 fingerprint is the MD5 hash of five values from the TLS Client Hello:
#     version,ciphers,extensions,elliptic_curves,ec_point_formats
# It identifies the TLS library, not the application, so Outlook, OneDrive and
# Windows services (all using Windows SChannel) share one fingerprint.
# Chromium-based clients shuffle the order of their extensions on every
# connection, so they produce a different JA3 hash almost every time.

_CHROMIUM_CIPHERS    = "4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53"
_CHROMIUM_EXTENSIONS = [0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17513, 21]

_FIXED_JA3_STRINGS = {
    "schannel": "771,49196-49195-49200-49199-159-158-49188-49187-49192-49191-49162-49161-"
                "49172-49171-157-156-61-60-53-47-10,0-10-11-13-35-23-65281,29-23-24,0",
    "python":   "771,4866-4867-4865-49196-49200-159-52393-52392-52394-49195-49199-158-49188-"
                "49192-107-49187-49191-103-49162-49172-57-49161-49171-51-157-156-61-60-53-47-255,"
                "0-11-10-16-22-23-49-13-43-45-51-21,29-23-30-25-24,0-1-2",
}

_CLIENTS = {
    # client      TLS     cipher                          ALPN
    "chrome":   ("1.3", "TLS_AES_128_GCM_SHA256",        "h2"),
    "edge":     ("1.3", "TLS_AES_128_GCM_SHA256",        "h2"),
    "teams":    ("1.3", "TLS_AES_256_GCM_SHA384",        "h2"),
    "schannel": ("1.2", "ECDHE-RSA-AES-256-GCM-SHA384",  None),
    "python":   ("1.3", "TLS_AES_256_GCM_SHA384",        "http/1.1"),
}


def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def _ja3(client: str) -> str:
    if client in _FIXED_JA3_STRINGS:
        return _md5(_FIXED_JA3_STRINGS[client])
    extensions = _CHROMIUM_EXTENSIONS[:]
    random.shuffle(extensions)
    ext = "-".join(str(e) for e in extensions)
    return _md5(f"771,{_CHROMIUM_CIPHERS},{ext},29-23-24,0")


# ---------------------------------------------------------------------------
# Destinations
# ---------------------------------------------------------------------------
# Internet addresses use the IANA documentation ranges (RFC 5737), so the
# dataset never contains a real public IP address.

_SITES = [
    # (server name,                  address,          client,     weight)
    ("www.google.com",               "192.0.2.10",     "chrome",   20),
    ("outlook.office365.com",        "192.0.2.20",     "schannel", 20),
    ("teams.microsoft.com",          "192.0.2.21",     "teams",    15),
    ("login.microsoftonline.com",    "192.0.2.22",     "edge",     10),
    ("corp-my.sharepoint.com",       "192.0.2.23",     "schannel", 10),
    ("www.linkedin.com",             "198.51.100.31",  "edge",      5),
    ("www.bbc.co.uk",                "198.51.100.30",  "chrome",    5),
]

# Windows services, around the clock
_BACKGROUND = [
    ("settings-win.data.microsoft.com", "192.0.2.40", "schannel"),
    ("wdcp.microsoft.com",              "192.0.2.41", "schannel"),
    ("ctldl.windowsupdate.com",         "192.0.2.42", "schannel"),
]

# The IT admin only: looks at the abuse.ch site and downloads the feed
_IT_SITES = [
    ("sslbl.abuse.ch",  "198.51.100.60", "edge",   2),
    ("sslbl.abuse.ch",  "198.51.100.60", "python", 2),
    ("api.github.com",  "198.51.100.50", "python", 3),
    ("pypi.org",        "198.51.100.51", "python", 2),
]


# ---------------------------------------------------------------------------
# Attack definition
# ---------------------------------------------------------------------------
# Tofsee checks in with its command and control server over TLS.  It sends no
# server name (SNI) and connects straight to an IP address.

_ATTACK = {
    "host":      "wks-fin-01",
    "c2_ip":     "203.0.113.88",
    "c2_port":   443,
    "tls":       ("1.2", "ECDHE-RSA-AES-256-CBC-SHA"),
    "live_lead": timedelta(minutes=3),   # live attack starts 3 minutes ago
}

_BEACON_OFFSETS = [0, 70, 140]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _is_business_hours(ts: datetime) -> bool:
    return ts.weekday() < 5 and 8 <= ts.hour < 18


def _community_id(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                  proto: int = 6, seed: int = 0) -> str:
    """Community ID v1 flow hash, as calculated by Network Packet Capture."""
    src, dst = ipaddress.ip_address(src_ip).packed, ipaddress.ip_address(dst_ip).packed
    if (src, src_port) > (dst, dst_port):
        src, dst, src_port, dst_port = dst, src, dst_port, src_port
    data = (struct.pack("!H", seed) + src + dst + struct.pack("!BB", proto, 0)
            + struct.pack("!HH", src_port, dst_port))
    return "1:" + base64.b64encode(hashlib.sha1(data).digest()).decode()


# ---------------------------------------------------------------------------
# TLS events (logs-network_traffic.tls-*)
# ---------------------------------------------------------------------------
# These mirror what the Network Packet Capture integration writes for a TLS
# handshake: one document per connection, with the JA3 fingerprint of the
# client in tls.client.ja3.

def _tls_doc(host: dict, ts: datetime, dst_ip: str, dst_port: int, ja3: str,
             version: str, cipher: str, server_name: str = None,
             alpn: str = None) -> dict:
    src_port  = random.randint(49152, 65535)
    duration  = timedelta(milliseconds=random.randint(40, 4000))
    out_bytes = random.randint(500, 4000)
    in_bytes  = random.randint(3000, 60000)
    tls = {
        "version":          version,
        "version_protocol": "tls",
        "established":      True,
        "resumed":          False,
        "cipher":           cipher,
        "client":           {"ja3": ja3},
    }
    if server_name:
        tls["client"]["server_name"] = server_name
    if alpn:
        tls["next_protocol"] = alpn
    source = {"ip": host["ip"], "port": src_port, "bytes": out_bytes, "mac": host["mac"]}
    dest   = {"ip": dst_ip, "port": dst_port, "bytes": in_bytes}
    if server_name:
        dest["domain"] = server_name
    return {
        "@timestamp": _fmt(ts),
        "ecs":   {"version": _ECS_VERSION},
        "agent": {"id": host["agent_id"], "name": host["name"],
                  "type": "packetbeat", "version": _AGENT_VERSION},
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
            "category": ["network"],
            "type":     ["connection", "protocol"],
            "dataset":  _DS_TLS,
            "start":    _fmt(ts),
            "end":      _fmt(ts + duration),
            "duration": int(duration.total_seconds() * 1e9),
            "ingested": _fmt(ts + duration + timedelta(milliseconds=random.randint(800, 4000))),
        },
        "network": {
            "type":         "ipv4",
            "transport":    "tcp",
            "protocol":     "tls",
            "direction":    "egress",
            "bytes":        out_bytes + in_bytes,
            "community_id": _community_id(host["ip"], dst_ip, src_port, dst_port),
        },
        "source":      source,
        "destination": dest,
        "client":      dict(source),
        "server":      dict(dest),
        "tls":         tls,
        "type":        "tls",
        "status":      "OK",
        "related":     {"ip": [host["ip"], dst_ip], "hosts": [host["name"]]},
        "data_stream": {"type": "logs", "dataset": _DS_TLS,
                        "namespace": CONFIG["namespace"]},
    }


def _site_doc(host: dict, ts: datetime, site: tuple) -> dict:
    server_name, ip, client = site[0], site[1], site[2]
    version, cipher, alpn = _CLIENTS[client]
    return _tls_doc(host, ts, ip, 443, _ja3(client), version, cipher, server_name, alpn)


def _tofsee_doc(ts: datetime) -> dict:
    version, cipher = _ATTACK["tls"]
    return _tls_doc(_HOST_BY_NAME[_ATTACK["host"]], ts, _ATTACK["c2_ip"],
                    _ATTACK["c2_port"], _INDICATOR["ja3"], version, cipher)


# ---------------------------------------------------------------------------
# Threat intelligence indicator (logs-ti_abusech.ja3_fingerprints-*)
# ---------------------------------------------------------------------------
# Mirrors what the AbuseCH integration's ingest pipeline produces for one row
# of the JA3 Fingerprint Blacklist: the fingerprint is in threat.indicator.name
# and the malware family in threat.indicator.description.

def _indicator_doc(ts: datetime) -> dict:
    ingested   = ts + timedelta(milliseconds=random.randint(800, 4000))
    # The integration marks each copy for deletion one interval after it was
    # downloaded, less 90 seconds, because the next download replaces it.
    deleted_at = ingested + timedelta(hours=1) - timedelta(seconds=90)
    return {
        "@timestamp": _fmt(ts),
        "ecs":   {"version": _TI_ECS_VERSION},
        "event": {
            "kind":     "enrichment",
            "category": ["threat"],
            "type":     ["indicator"],
            "dataset":  _DS_TI,
            "module":   "ti_abusech",
            "ingested": _fmt(ingested),
        },
        "threat": {
            "feed": {"name": _FEED_NAME, "dashboard_id": _FEED_DASHBOARD},
            "indicator": {
                "type":        "software",
                "name":        _INDICATOR["ja3"],
                "description": _INDICATOR["reason"],
                "first_seen":  _INDICATOR["first_seen"],
                "last_seen":   _INDICATOR["last_seen"],
            },
        },
        "abusech": {"ja3_fingerprints": {"deleted_at": _fmt(deleted_at)}},
        "labels":  {"interval": _FEED_INTERVAL},
        "related": {"hash": [_INDICATOR["ja3"]]},
        "input":   {"type": "cel"},
        "tags":    ["forwarded", "abusech-ja3_fingerprints"],
        "data_stream": {"type": "logs", "dataset": _DS_TI,
                        "namespace": CONFIG["namespace"]},
    }


# ---------------------------------------------------------------------------
# Baseline (benign) activity
# ---------------------------------------------------------------------------

def _pick(sites: list) -> tuple:
    return random.choices(sites, weights=[s[3] for s in sites])[0]


def _baseline_hour(hour_start: datetime) -> list:
    docs = []

    def at() -> datetime:
        return hour_start + timedelta(seconds=random.randint(0, 3599),
                                      microseconds=random.randint(0, 999999))

    for host in _HOSTS:
        # Windows services check in whether anyone is signed in or not
        if random.random() < 0.6:
            docs.append(_site_doc(host, at(), random.choice(_BACKGROUND)))

        if not _is_business_hours(hour_start):
            continue

        # The user at work: browsing, email, Teams and OneDrive
        for _ in range(random.randint(3, 8)):
            docs.append(_site_doc(host, at(), _pick(_SITES)))

        # The IT admin checks the abuse.ch feed and runs Python scripts
        if host["role"] == "admin" and random.random() < 0.3:
            docs.append(_site_doc(host, at(), _pick(_IT_SITES)))
    return docs


# ---------------------------------------------------------------------------
# Attack
# ---------------------------------------------------------------------------

def _attack(start: datetime) -> list:
    """
      +0s, +70s, +140s  wks-fin-01 -> 203.0.113.88:443, JA3 ffefafdb...  (indicator match rule)
    """
    return [_tofsee_doc(start + timedelta(seconds=o, microseconds=random.randint(0, 999999)))
            for o in _BEACON_OFFSETS]


def _timeline() -> list:
    dst = f"{_ATTACK['c2_ip']}:{_ATTACK['c2_port']}"
    return [(o, f"TLS {_ATTACK['host']} -> {dst}  JA3 {_INDICATOR['ja3']}",
             "Chapter 16 - AbuseCH JA3 Fingerprint Match")
            for o in _BEACON_OFFSETS]


# ---------------------------------------------------------------------------
# Index template setup
# ---------------------------------------------------------------------------
# Built from the built-in logs@ and ecs@ component templates plus a small
# custom component that pins the field types the rule relies on.  Priority
# 500 overrides the Network Packet Capture and AbuseCH integration templates
# (priority 200) for this namespace only.

_BUILTIN_COMPONENTS = ["logs@mappings", "logs@settings", "ecs@mappings"]

_COMPONENT_TEMPLATE = {
    "settings": {"index.number_of_shards": 1, "index.auto_expand_replicas": "0-1"},
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "event": {"properties": {
                "ingested": {"type": "date"},
                "start":    {"type": "date"},
                "end":      {"type": "date"},
                "duration": {"type": "long"},
                "kind":     {"type": "keyword"},
                "category": {"type": "keyword"},
                "type":     {"type": "keyword"},
                "dataset":  {"type": "keyword"},
                "module":   {"type": "keyword"},
            }},
            "host": {"properties": {
                "name": {"type": "keyword"},
                "ip":   {"type": "ip"},
            }},
            "source":      {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"},
                                           "bytes": {"type": "long"}}},
            "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"},
                                           "bytes": {"type": "long"},
                                           "domain": {"type": "keyword"}}},
            "tls": {"properties": {
                "version":     {"type": "keyword"},
                "cipher":      {"type": "keyword"},
                "established": {"type": "boolean"},
                "client": {"properties": {
                    "ja3":         {"type": "keyword"},
                    "server_name": {"type": "keyword"},
                }},
            }},
            "threat": {"properties": {
                "feed": {"properties": {"name": {"type": "keyword"}}},
                "indicator": {"properties": {
                    "type":        {"type": "keyword"},
                    "name":        {"type": "keyword"},
                    "description": {"type": "keyword"},
                    "first_seen":  {"type": "date"},
                    "last_seen":   {"type": "date"},
                }},
            }},
            "abusech": {"properties": {"ja3_fingerprints": {"properties": {
                "deleted_at": {"type": "date"},
            }}}},
            "related": {"properties": {
                "ip":   {"type": "ip"},
                "hash": {"type": "keyword"},
            }},
        }
    },
}


def _data_streams() -> list:
    ns = CONFIG["namespace"]
    return [f"logs-{_DS_TLS}-{ns}", f"logs-{_DS_TI}-{ns}"]


def setup_templates(es: Elasticsearch) -> None:
    ns        = CONFIG["namespace"]
    component = f"{ns}@custom"

    print("Setting up index templates...")
    es.cluster.put_component_template(name=component, template=_COMPONENT_TEMPLATE)
    print(f"  Component template : {component}")
    for name in _data_streams():
        es.indices.put_index_template(
            name=name,
            index_patterns=[name],
            data_stream={},
            priority=500,
            composed_of=_BUILTIN_COMPONENTS + [component],
            ignore_missing_component_templates=_BUILTIN_COMPONENTS,
            meta={"description": "Chapter 16 lab — indicator match rule", "managed": False},
        )
        print(f"  Index template     : {name}")
    print()


def delete_existing_data(es: Elasticsearch) -> None:
    print("Removing previous data (delete_existing = True)...")
    for name in _data_streams():
        resp = es.options(ignore_status=404).indices.delete_data_stream(name=name)
        print(f"  {name:<45} {'deleted' if resp.meta.status == 200 else 'not present'}")
    print()


# ---------------------------------------------------------------------------
# Indicator check
# ---------------------------------------------------------------------------
# The rule's indicator index query only uses indicators from the last 30 days.

def indicator_present(es: Elasticsearch) -> bool:
    resp = es.options(ignore_status=404).count(
        index=f"logs-{_DS_TI}-*",
        ignore_unavailable=True,
        query={"bool": {"filter": [
            {"term":  {"threat.indicator.name": _INDICATOR["ja3"]}},
            {"range": {"@timestamp": {"gte": "now-30d/d"}}},
        ]}},
    )
    return resp.meta.status == 200 and resp.body.get("count", 0) > 0


def ensure_indicator(es: Elasticsearch, write_new: bool) -> None:
    if CONFIG["create_indicator"]:
        if write_new or not indicator_present(es):
            print(f"Writing indicator {_INDICATOR['ja3']} ({_INDICATOR['reason']})...")
            index_docs(es, [_indicator_doc(datetime.now(tz=timezone.utc))])
            print()
        return
    if indicator_present(es):
        print(f"Indicator {_INDICATOR['ja3']} found in logs-{_DS_TI}-*")
    else:
        print(f"[WARNING] Indicator {_INDICATOR['ja3']} not found in logs-{_DS_TI}-* "
              "(last 30 days).")
        print("          Check the AbuseCH integration is collecting the JA3 feed, or set")
        print("          create_indicator to True.  The rule cannot alert without it.")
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
    return day.replace(hour=3, minute=14, second=0, microsecond=0)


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
    print(f"Tofsee beacons from {_ATTACK['host']}:")
    for offset, desc, rule in _timeline():
        ts = start + timedelta(seconds=offset)
        print(f"  {ts.strftime('%Y-%m-%d %H:%M:%S')}  {desc}")
        if rule:
            print(f"  {'':19}  -> triggers {rule}")
    print()


def run_dry_run() -> None:
    now   = datetime.now(tz=timezone.utc).replace(microsecond=0)
    start = now - _ATTACK["live_lead"]
    print("Sample documents (dry run — nothing will be written to Elasticsearch)\n")
    print(f"--- AbuseCH JA3 indicator (logs-{_DS_TI}-*) ---")
    print(json.dumps(_indicator_doc(now), indent=2))
    print()
    print("--- Outlook connection, Windows SChannel JA3 (does not alert) ---")
    print(json.dumps(_site_doc(_HOST_BY_NAME["wks-fin-01"], now, _SITES[1]), indent=2))
    print()
    print("--- Tofsee beacon (alerts) ---")
    print(json.dumps(_attack(start)[0], indent=2))
    print()
    print_timeline(start)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Chapter 16 — generate data for the indicator match rule.")
    parser.add_argument("--attack", action="store_true",
                        help="inject the attack now (last 3 minutes); no baseline is generated")
    parser.add_argument("--dry-run", action="store_true",
                        help="print sample documents and the attack timeline, then exit")
    return parser.parse_args()


def main():
    args = parse_args()
    if not CONFIG["verify_ssl"]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    print("=" * 65)
    print("  Chapter 16 — Indicator Match Rule Data Generator")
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
        ensure_indicator(es, write_new=False)
        start = datetime.now(tz=timezone.utc) - _ATTACK["live_lead"]
        print_timeline(start)
        print("Indexing attack events...")
        index_docs(es, _attack(start))
        print()
        print("Done.  The rule runs every 5 minutes and looks back 9 minutes,")
        print("so the alerts appear in Security -> Alerts within about 5 minutes.")
        return

    random.seed(CONFIG.get("random_seed"))
    window_end   = datetime.now(tz=timezone.utc).replace(second=0, microsecond=0)
    window_start = window_end - timedelta(days=CONFIG["days"])

    if CONFIG["delete_existing"]:
        delete_existing_data(es)

    ensure_indicator(es, write_new=True)

    print(f"Generating baseline: {window_start:%Y-%m-%d %H:%M} -> {window_end:%Y-%m-%d %H:%M} UTC")
    print()
    if CONFIG["historic_attack"]:
        print_timeline(_historic_start(window_end))
    index_docs(es, _baseline_docs(window_start, window_end))

    print()
    print("Data streams ready:")
    for name in _data_streams():
        print(f"  {name}")
    print()
    print("Next steps:")
    print("  1. Create the rule, preview it over the last week, and enable it")
    print("  2. Run:  python generate_indicator_match_rule_data.py --attack")


if __name__ == "__main__":
    main()
