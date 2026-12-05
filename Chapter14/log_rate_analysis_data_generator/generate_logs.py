#!/usr/bin/env python3
"""
generate_logs.py — Chapter 14 log rate analysis data generator

Generates two weeks of ECS-compliant Nginx access logs across the two
web-tier hosts and indexes them into an Elasticsearch data stream ready
for use in the Log Rate Analysis exercises.

A log-volume spike is injected in the same 90-minute window as the CPU
anomaly in generate_metrics.py (day 12 at 09:00 UTC).  During the spike,
the majority of requests fail with HTTP 500 and a specific error message
("Database connection pool exhausted"), giving the Log Rate Analysis tool
a clear, attributable signal to surface.

The shared host names, agent IDs, and anomaly timing with generate_metrics.py
allow readers to correlate the log spike against the concurrent CPU and
memory anomalies identified by the ML jobs.

Requirements
------------
    pip install -r requirements.txt

Usage
-----
    1. Edit the CONFIG block below to match your Elasticsearch cluster.
    2. python generate_logs.py

Data produced
-------------
    Data stream
        logs-nginx.access-chapter14

    Hosts   : web-server-01  web-server-02
    Window  : last <days> days
"""

import json
import math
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

    # Days of log history to generate.
    # 14 days gives a clear baseline before the spike.
    "days": 14,

    # Documents sent per bulk request.
    "batch_size": 500,

    # Data stream namespace.  Using the same namespace as generate_metrics.py
    # keeps all chapter lab data together.
    "namespace": "chapter14",

    # Seed for the random number generator.  A fixed seed produces the
    # same data on every run, making it easier to reproduce screenshots.
    "random_seed": 42,

    # Set to True to print one sample document of each type and exit
    # without writing anything to Elasticsearch.
    "dry_run": False,
}
# =============================================================================

# ---------------------------------------------------------------------------
# Module-level constants
# ---------------------------------------------------------------------------

_AGENT_VERSION = "9.0.0"
_ECS_VERSION   = "9.4.0"


# ---------------------------------------------------------------------------
# Host profiles
# ---------------------------------------------------------------------------
# Only the web-tier hosts are included.  Agent IDs match generate_metrics.py
# so log and metric documents share the same host identity for correlation.

_HOSTS = [
    {
        "name":         "web-server-01",
        "ip":           "10.0.1.10",
        "mac":          "00-0c-29-1a-2b-3c",
        "agent_id":     "a1b2c3d4-0001-0001-0001-000000000001",
        "ephemeral_id": "e1f2a3b4-0001-0001-0001-000000000001",
    },
    {
        "name":         "web-server-02",
        "ip":           "10.0.1.11",
        "mac":          "00-0c-29-2b-3c-4d",
        "agent_id":     "a1b2c3d4-0002-0002-0002-000000000002",
        "ephemeral_id": "e1f2a3b4-0002-0002-0002-000000000002",
    },
]


# ---------------------------------------------------------------------------
# Anomaly definition
# ---------------------------------------------------------------------------
# The spike is timed to coincide with the CPU anomaly in generate_metrics.py
# (day 12 at 09:00 UTC) so readers can correlate the two datasets.
#
# During the spike, the log rate rises ~10x and the majority of requests
# fail with HTTP 500.  Every failure carries the same error.message value
# so the Log Rate Analysis tool can attribute the spike to a single cause.

_ANOMALY = {
    "offset":        timedelta(days=11, hours=9),    # day 12 at 09:00 UTC
    "duration":      timedelta(hours=1, minutes=30), # 90-minute spike
    "error_message": "Database connection pool exhausted",
    "label":         "Login service failing — database connection pool exhausted",
}


# ---------------------------------------------------------------------------
# Request profiles
# ---------------------------------------------------------------------------
# Each entry is (weight, method, path, normal_status_pool).
# Weights control how often each endpoint appears in normal traffic.
# The status pool is sampled uniformly; duplicate entries increase frequency.

_NORMAL_REQUESTS = [
    (25, "GET",  "/api/products",         [200, 200, 200, 304]),
    (18, "GET",  "/api/products/{id}",    [200, 200, 404]),
    ( 8, "GET",  "/api/categories",       [200, 304]),
    (20, "POST", "/api/login",            [200, 200, 200, 401]),
    (10, "POST", "/api/cart",             [200, 201]),
    (12, "GET",  "/",                     [200, 304]),
    ( 5, "GET",  "/static/css/style.css", [200, 304, 304]),
    ( 2, "GET",  "/static/js/app.js",     [200, 304, 304]),
]

_NORMAL_WEIGHTS = [r[0] for r in _NORMAL_REQUESTS]

# Approximate response body size ranges (bytes) per status code
_BODY_SIZES = {
    200: (512,   15360),
    201: (64,    512),
    304: (0,     0),
    301: (0,     0),
    401: (64,    256),
    404: (128,   512),
    500: (64,    256),
}

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
    "python-requests/2.31.0",
    "axios/1.6.8",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _diurnal(ts: datetime) -> float:
    """0.0–1.0 business-hours multiplier, peak 14:00 UTC, trough 03:00 UTC."""
    angle = (ts.hour + ts.minute / 60.0 - 3.0) * math.pi / 12.0
    return max(0.0, math.sin(angle))


def _in_anomaly(ts: datetime, window_start: datetime) -> bool:
    a_start = window_start + _ANOMALY["offset"]
    return a_start <= ts < (a_start + _ANOMALY["duration"])


def _logs_per_minute(ts: datetime, in_spike: bool) -> int:
    """
    Number of log entries to generate for one host in one minute.
    During the spike the rate rises ~10x to model a retry storm.
    """
    if in_spike:
        return random.randint(50, 80)
    base = 1.0 + _diurnal(ts) * 7.0   # 1 at night, up to 8 at peak
    return max(1, round(base + random.gauss(0, 0.8)))


def _rand_client_ip() -> str:
    return f"192.168.{random.randint(1, 5)}.{random.randint(10, 250)}"


def _resolve_path(template: str) -> str:
    if "{id}" in template:
        return template.replace("{id}", str(random.randint(1, 17)))
    return template


def _body_bytes(status: int) -> int:
    lo, hi = _BODY_SIZES.get(status, (128, 1024))
    return random.randint(lo, hi) if hi > lo else lo


def _log_level(status: int) -> str:
    if status >= 500:
        return "error"
    if status >= 400:
        return "warn"
    return "info"


def _event_outcome(status: int) -> str:
    return "failure" if status >= 400 else "success"


# ---------------------------------------------------------------------------
# Document builders
# ---------------------------------------------------------------------------

def _base_fields(host: dict, ts: datetime, status: int) -> dict:
    """ECS fields common to every log document."""
    namespace = CONFIG["namespace"]
    ts_str    = ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"
    return {
        "@timestamp": ts_str,
        "ecs":  {"version": _ECS_VERSION},
        "agent": {
            "id":           host["agent_id"],
            "name":         host["name"],
            "type":         "filebeat",
            "version":      _AGENT_VERSION,
            "ephemeral_id": host["ephemeral_id"],
        },
        "host": {
            "name":     host["name"],
            "hostname": host["name"],
            "ip":       [host["ip"]],
            "mac":      [host["mac"]],
        },
        "event": {
            "dataset":  "nginx.access",
            "module":   "nginx",
            "kind":     "event",
            "category": ["web"],
            "type":     ["access"],
            "outcome":  _event_outcome(status),
        },
        "log": {
            "level": _log_level(status),
            "file":  {"path": "/var/log/nginx/access.log"},
        },
        "data_stream": {
            "type":      "logs",
            "dataset":   "nginx.access",
            "namespace": namespace,
        },
    }


def _make_normal_doc(host: dict, ts: datetime) -> dict:
    """Produces a single normal web access log document."""
    _, method, path_tpl, status_pool = random.choices(
        _NORMAL_REQUESTS, weights=_NORMAL_WEIGHTS
    )[0]
    path       = _resolve_path(path_tpl)
    status     = random.choice(status_pool)
    body_bytes = _body_bytes(status)
    client_ip  = _rand_client_ip()
    ua         = random.choice(_USER_AGENTS)
    client_port = random.randint(32768, 65535)

    ts_nginx = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    message  = (f'{client_ip} - - [{ts_nginx}] '
                f'"{method} {path} HTTP/1.1" {status} {body_bytes} "-" "{ua}"')

    doc = _base_fields(host, ts, status)
    doc.update({
        "message": message,
        "http": {
            "request":  {"method": method.lower()},
            "response": {
                "status_code": status,
                "body":        {"bytes": body_bytes},
            },
            "version": "1.1",
        },
        "url": {
            "path":   path,
            "scheme": "http",
        },
        "source": {
            "address": client_ip,
            "ip":      client_ip,
            "port":    client_port,
        },
        "user_agent": {
            "original": ua,
        },
    })
    return doc


def _make_error_doc(host: dict, ts: datetime) -> dict:
    """
    Produces a failed request document for the anomaly window.
    70 % target POST /api/login; 30 % target GET /api/products.
    All fail with HTTP 500 and the same error.message value so the
    Log Rate Analysis tool can attribute the spike to a single cause.
    """
    if random.random() < 0.70:
        method, path = "POST", "/api/login"
    else:
        method, path = "GET",  "/api/products"

    status      = 500
    body_bytes  = _body_bytes(status)
    client_ip   = _rand_client_ip()
    ua          = random.choice(_USER_AGENTS)
    client_port = random.randint(32768, 65535)
    error_msg   = _ANOMALY["error_message"]

    ts_nginx = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    message  = (f'{client_ip} - - [{ts_nginx}] '
                f'"{method} {path} HTTP/1.1" {status} {body_bytes} "-" "{ua}" '
                f'"{error_msg}"')

    doc = _base_fields(host, ts, status)
    doc.update({
        "message": message,
        "http": {
            "request":  {"method": method.lower()},
            "response": {
                "status_code": status,
                "body":        {"bytes": body_bytes},
            },
            "version": "1.1",
        },
        "url": {
            "path":   path,
            "scheme": "http",
        },
        "source": {
            "address": client_ip,
            "ip":      client_ip,
            "port":    client_port,
        },
        "user_agent": {
            "original": ua,
        },
        "error": {
            "message": error_msg,
        },
    })
    return doc


def _make_log_doc(host: dict, ts: datetime, in_spike: bool) -> dict:
    """Returns an error doc during the spike (90 % chance), normal doc otherwise."""
    if in_spike and random.random() < 0.90:
        return _make_error_doc(host, ts)
    return _make_normal_doc(host, ts)


# ---------------------------------------------------------------------------
# Index template setup
# ---------------------------------------------------------------------------

_COMPONENT_TEMPLATE_NAME = "logs-nginx-chapter14-mappings"
_INDEX_TEMPLATE_NAME     = "logs-nginx-chapter14"

_COMPONENT_BODY = {
    "template": {
        "settings": {
            "index.number_of_shards":     1,
            "index.auto_expand_replicas": "0-1",
            "index.codec":                "best_compression",
        },
        "mappings": {
            "dynamic": True,
            "properties": {
                "@timestamp": {"type": "date"},
                "host": {
                    "properties": {
                        "name":     {"type": "keyword"},
                        "hostname": {"type": "keyword"},
                        "ip":       {"type": "ip"},
                        "mac":      {"type": "keyword"},
                    }
                },
                "agent": {
                    "properties": {
                        "id":      {"type": "keyword"},
                        "name":    {"type": "keyword"},
                        "type":    {"type": "keyword"},
                        "version": {"type": "keyword"},
                    }
                },
                "data_stream": {
                    "properties": {
                        "type":      {"type": "constant_keyword"},
                        "dataset":   {"type": "constant_keyword"},
                        "namespace": {"type": "constant_keyword"},
                    }
                },
                "event": {
                    "properties": {
                        "dataset":  {"type": "keyword"},
                        "module":   {"type": "keyword"},
                        "kind":     {"type": "keyword"},
                        "category": {"type": "keyword"},
                        "type":     {"type": "keyword"},
                        "outcome":  {"type": "keyword"},
                    }
                },
                "log": {
                    "properties": {
                        "level": {"type": "keyword"},
                    }
                },
                "message": {"type": "wildcard"},
                "http": {
                    "properties": {
                        "request": {
                            "properties": {
                                "method": {"type": "keyword"},
                            }
                        },
                        "response": {
                            "properties": {
                                "status_code": {"type": "long"},
                                "body": {
                                    "properties": {
                                        "bytes": {"type": "long"},
                                    }
                                },
                            }
                        },
                        "version": {"type": "keyword"},
                    }
                },
                "url": {
                    "properties": {
                        "path":   {"type": "keyword"},
                        "scheme": {"type": "keyword"},
                    }
                },
                "source": {
                    "properties": {
                        "address": {"type": "keyword"},
                        "ip":      {"type": "ip"},
                        "port":    {"type": "long"},
                    }
                },
                "user_agent": {
                    "properties": {
                        "original": {"type": "keyword"},
                    }
                },
                "error": {
                    "properties": {
                        "message": {"type": "keyword"},
                    }
                },
            }
        },
    }
}


def setup_templates(es: Elasticsearch) -> None:
    namespace = CONFIG["namespace"]

    print("Setting up index templates...")
    es.cluster.put_component_template(
        name=_COMPONENT_TEMPLATE_NAME,
        body=_COMPONENT_BODY,
    )
    es.indices.put_index_template(
        name=_INDEX_TEMPLATE_NAME,
        body={
            "index_patterns": [f"logs-nginx.*-{namespace}"],
            "data_stream":    {},
            "priority":       500,
            "composed_of":    [_COMPONENT_TEMPLATE_NAME],
            "_meta": {
                "description": "Chapter 14 lab — Nginx access logs for Log Rate Analysis",
                "managed":     False,
            },
        },
    )
    print(f"  Component template : {_COMPONENT_TEMPLATE_NAME}")
    print(f"  Index template     : {_INDEX_TEMPLATE_NAME}")
    print(f"  Pattern            : logs-nginx.*-{namespace}")
    print()


# ---------------------------------------------------------------------------
# Bulk indexing
# ---------------------------------------------------------------------------

def _action(doc: dict) -> dict:
    """Wraps a log document as a data stream bulk create action."""
    dataset   = doc["data_stream"]["dataset"]
    namespace = doc["data_stream"]["namespace"]
    return {
        "_index":   f"logs-{dataset}-{namespace}",
        "_op_type": "create",
        "_source":  doc,
    }


def _all_actions(window_start: datetime, window_end: datetime):
    """
    Generator that yields bulk actions for every log entry in the window.
    Each minute bucket produces a variable number of entries per host,
    with sub-minute random offsets so timestamps are not all on the minute.
    """
    minute = timedelta(minutes=1)
    ts_min = window_start
    while ts_min <= window_end:
        in_spike = _in_anomaly(ts_min, window_start)
        for host in _HOSTS:
            n = _logs_per_minute(ts_min, in_spike)
            for _ in range(n):
                ts = ts_min + timedelta(seconds=random.randint(0, 59),
                                        microseconds=random.randint(0, 999999))
                yield _action(_make_log_doc(host, ts, in_spike))
        ts_min += minute


def index_data(es: Elasticsearch, window_start: datetime, window_end: datetime) -> None:
    total_minutes = int((window_end - window_start).total_seconds() / 60) + 1
    batch_sz      = CONFIG["batch_size"]

    print(f"Generating log documents ({total_minutes:,} minute buckets "
          f"× {len(_HOSTS)} hosts, variable rate)...")
    print(f"  Window   : {window_start.strftime('%Y-%m-%d %H:%M')} → "
          f"{window_end.strftime('%Y-%m-%d %H:%M')} UTC")
    print(f"  Normal rate   : ~1–8 entries/host/minute")
    print(f"  Spike rate    : ~50–80 entries/host/minute")
    print()

    indexed      = 0
    errors       = 0
    batch        = []
    docs_seen    = 0

    for action in _all_actions(window_start, window_end):
        batch.append(action)
        if len(batch) >= batch_sz:
            try:
                ok, failed = bulk(es, batch, raise_on_error=False)
                indexed += ok
                errors  += len(failed)
            except Exception as exc:
                print(f"\n  [ERROR] {exc}")
                errors += len(batch)
            docs_seen += len(batch)
            batch = []
            print(f"\r  Indexed: {indexed:,}   Errors: {errors}", end="", flush=True)

    if batch:
        try:
            ok, failed = bulk(es, batch, raise_on_error=False)
            indexed += ok
            errors  += len(failed)
        except Exception as exc:
            print(f"\n  [ERROR] {exc}")
            errors += len(batch)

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
        sys.exit(
            "No credentials found in CONFIG.\n"
            "Set api_key, or set username and password."
        )

    return Elasticsearch(**kwargs)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    random.seed(CONFIG.get("random_seed"))

    if not CONFIG["verify_ssl"]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    print("=" * 65)
    print("  Chapter 14 — Nginx Access Log Generator")
    print("=" * 65)
    print()

    # ── Dry run ───────────────────────────────────────────────────────

    if CONFIG["dry_run"]:
        now   = datetime.now(tz=timezone.utc).replace(second=0, microsecond=0)
        start = now - timedelta(days=CONFIG["days"])
        host  = _HOSTS[0]
        print("Sample documents (dry run — nothing will be written to Elasticsearch)\n")
        print("--- Normal request ---")
        print(json.dumps(_make_normal_doc(host, now), indent=2))
        print()
        print("--- Spike error request ---")
        print(json.dumps(_make_error_doc(host, now), indent=2))
        print()
        return

    # ── Connect ───────────────────────────────────────────────────────

    es = build_client()
    try:
        info = es.info()
        print(f"Connected : {info['name']}")
        print(f"Version   : Elasticsearch {info['version']['number']}")
        print()
    except Exception as exc:
        sys.exit(f"Connection failed: {exc}")

    # ── Time window ───────────────────────────────────────────────────

    window_end   = datetime.now(tz=timezone.utc).replace(second=0, microsecond=0)
    window_start = window_end - timedelta(days=CONFIG["days"])

    # ── Announce anomaly schedule ─────────────────────────────────────

    a_start = window_start + _ANOMALY["offset"]
    a_end   = a_start + _ANOMALY["duration"]
    print("Injected spike:")
    print(f"  Hosts   : {', '.join(h['name'] for h in _HOSTS)}")
    print(f"  Window  : {a_start.strftime('%Y-%m-%d %H:%M')} → "
          f"{a_end.strftime('%Y-%m-%d %H:%M')} UTC")
    print(f"  Details : {_ANOMALY['label']}")
    print(f"  Signal  : http.response.status_code=500 + "
          f"error.message=\"{_ANOMALY['error_message']}\"")
    print()

    # ── Create templates, then index data ─────────────────────────────

    setup_templates(es)
    index_data(es, window_start, window_end)

    # ── Summary ───────────────────────────────────────────────────────

    namespace = CONFIG["namespace"]
    print()
    print(f"Data stream ready:  logs-nginx.access-{namespace}")

    print()
    print("Next steps — Log Rate Analysis in Kibana:")
    print("  1. Navigate to Discover and open logs-nginx.access-chapter14")
    print("  2. Identify the spike window in the histogram")
    print("  3. Select the spike, then click 'Run log rate analysis'")
    print("  4. The analysis will surface:")
    print(f"       http.response.status_code : 500")
    print(f"       error.message             : {_ANOMALY['error_message']}")
    print(f"       url.path                  : /api/login")


if __name__ == "__main__":
    main()
