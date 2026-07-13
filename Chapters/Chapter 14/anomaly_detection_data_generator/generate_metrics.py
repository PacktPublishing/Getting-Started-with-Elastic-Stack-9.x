#!/usr/bin/env python3
"""
generate_metrics.py — Chapter 14 sample data generator

Generates two weeks of ECS-compliant system metrics (CPU, memory, and
filesystem) across three hosts and indexes them into Elasticsearch data
streams ready for use in the Machine Learning anomaly detection exercises.

Three anomalies are injected near the end of the data window — a CPU
spike, a memory pressure event, and a disk fill event — each on a
different host and at a different time, giving the ML jobs a clear
signal to detect after training on the preceding baseline.

Requirements
------------
    pip install -r requirements.txt

Usage
-----
    1. Edit the CONFIG block below to match your Elasticsearch cluster.
    2. python generate_metrics.py

Data produced
-------------
    Data streams
        metrics-system.cpu-chapter14
        metrics-system.memory-chapter14
        metrics-system.filesystem-chapter14

    Hosts   : web-server-01  web-server-02  db-server-01
    Window  : last <days> days, sampled every <interval_seconds> seconds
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
    "es_url": "<your_es_url>",

    # Authentication.
    # Option 1 (recommended): paste the base64-encoded id:api_key value here.
    # Option 2: leave api_key blank and fill in username + password instead.
    "api_key":  "<api_key>",
    "username": "<username>",
    "password": "<password>",

    # Set to True if your cluster uses a valid, trusted TLS certificate.
    # Leave as False for self-signed certificates in lab environments.
    "verify_ssl": False,

    # Days of metric history to generate.
    # 14 days gives the ML job a solid training baseline before the anomaly.
    "days": 30,

    # Seconds between each metric sample.
    # The real Elastic system integration defaults to 10 s; 60 s keeps
    # the generated dataset to a manageable size for lab use.
    "interval_seconds": 60,

    # Documents sent per bulk request.
    "batch_size": 500,

    # Data stream namespace.  Using a dedicated namespace keeps lab data
    # separate from any real metrics already collected by Elastic Agent.
    "namespace": "chapter14",

    # Seed for the random number generator.  A fixed seed produces the
    # same data on every run, making it easier to reproduce screenshots.
    "random_seed": 42,

    # Set to True to print one sample document per metric type and exit
    # without writing anything to Elasticsearch.
    "dry_run": False,
}
# =============================================================================

# ---------------------------------------------------------------------------
# Module-level constants
# ---------------------------------------------------------------------------

_AGENT_VERSION = "9.0.0"
_ECS_VERSION   = "9.4.0"

_GB = 1_073_741_824    # bytes in 1 GiB


# ---------------------------------------------------------------------------
# Host profiles
# ---------------------------------------------------------------------------
# Each host has a realistic baseline utilisation profile.  The diurnal
# curve (see _diurnal()) causes metrics to rise during business hours
# and fall overnight, just as they would on a real production system.

_HOSTS = [
    {
        "name":          "web-server-01",
        "ip":            "10.0.1.10",
        "mac":           "00-0c-29-1a-2b-3c",
        "os_name":       "Ubuntu",
        "os_version":    "22.04.3 LTS (Jammy Jellyfish)",
        "os_platform":   "ubuntu",
        "os_family":     "debian",
        "os_kernel":     "5.15.0-91-generic",
        "architecture":  "x86_64",
        "cpu_cores":     4,
        "memory_total":  16 * _GB,
        "disk_total":    200 * _GB,
        "agent_id":      "a1b2c3d4-0001-0001-0001-000000000001",
        "ephemeral_id":  "e1f2a3b4-0001-0001-0001-000000000001",
        # Baseline CPU utilisation (fractional 0–1)
        "cpu_day":    0.18,    # average during business hours
        "cpu_night":  0.05,    # average overnight
        # Memory and disk are relatively stable throughout the day
        "memory_pct": 0.57,
        "disk_pct":   0.51,
    },
    {
        "name":          "web-server-02",
        "ip":            "10.0.1.11",
        "mac":           "00-0c-29-2b-3c-4d",
        "os_name":       "Ubuntu",
        "os_version":    "22.04.3 LTS (Jammy Jellyfish)",
        "os_platform":   "ubuntu",
        "os_family":     "debian",
        "os_kernel":     "5.15.0-91-generic",
        "architecture":  "x86_64",
        "cpu_cores":     4,
        "memory_total":  16 * _GB,
        "disk_total":    200 * _GB,
        "agent_id":      "a1b2c3d4-0002-0002-0002-000000000002",
        "ephemeral_id":  "e1f2a3b4-0002-0002-0002-000000000002",
        "cpu_day":    0.22,
        "cpu_night":  0.06,
        "memory_pct": 0.61,
        "disk_pct":   0.48,
    },
    {
        "name":          "db-server-01",
        "ip":            "10.0.1.20",
        "mac":           "00-0c-29-3c-4d-5e",
        "os_name":       "Ubuntu",
        "os_version":    "22.04.3 LTS (Jammy Jellyfish)",
        "os_platform":   "ubuntu",
        "os_family":     "debian",
        "os_kernel":     "5.15.0-91-generic",
        "architecture":  "x86_64",
        "cpu_cores":     8,
        "memory_total":  32 * _GB,
        "disk_total":    500 * _GB,
        "agent_id":      "a1b2c3d4-0003-0003-0003-000000000003",
        "ephemeral_id":  "e1f2a3b4-0003-0003-0003-000000000003",
        # Databases carry a heavier steady-state CPU load
        "cpu_day":    0.31,
        "cpu_night":  0.08,
        # Databases keep large working sets resident in memory
        "memory_pct": 0.73,
        "disk_pct":   0.63,
    },
]


# ---------------------------------------------------------------------------
# Anomaly definitions
# ---------------------------------------------------------------------------
# Offsets are relative to the start of the data window so the anomaly
# appears in the final third regardless of when the script is run.
# Placing each anomaly after 10+ days of normal behaviour gives the
# ML job enough training data to identify the spikes as anomalous.

_ANOMALIES = [
    {
        "host":     "web-server-01",
        "metric":   "cpu",
        "offset":   timedelta(days=11, hours=9),     # day 12 at 09:00 UTC
        "duration": timedelta(hours=1, minutes=30),  # 90-minute spike
        "min_pct":  0.82,
        "max_pct":  0.95,
        "label":    "Runaway application process — CPU saturated",
    },
    {
        "host":     "db-server-01",
        "metric":   "memory",
        "offset":   timedelta(days=10, hours=14),    # day 11 at 14:00 UTC
        "duration": timedelta(hours=3),              # 3-hour pressure event
        "min_pct":  0.88,
        "max_pct":  0.97,
        "label":    "Unbounded query result set retained in memory",
    },
    {
        "host":     "web-server-02",
        "metric":   "disk",
        "offset":   timedelta(days=12, hours=2),     # day 13 at 02:00 UTC
        "duration": timedelta(hours=4),              # 4-hour fill event
        "min_pct":  0.85,
        "max_pct":  0.93,
        "label":    "Disk filling rapidly — log rotation failure",
    },
]


# ---------------------------------------------------------------------------
# Metric value helpers
# ---------------------------------------------------------------------------

def _diurnal(ts: datetime) -> float:
    """
    Returns a 0.0–1.0 multiplier that models typical business-hours load.
    The curve peaks at 14:00 UTC and reaches its trough at 03:00 UTC.
    """
    angle = (ts.hour + ts.minute / 60.0 - 3.0) * math.pi / 12.0
    return max(0.0, math.sin(angle))


def _in_anomaly(ts: datetime, anomaly: dict, window_start: datetime) -> bool:
    a_start = window_start + anomaly["offset"]
    return a_start <= ts < (a_start + anomaly["duration"])


def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, v))


def _jitter(base: float, sigma: float = 0.015) -> float:
    """Adds Gaussian noise to a base value and clamps the result to [0, 1]."""
    return _clamp(base + random.gauss(0, sigma))


def _cpu_pct(host: dict, ts: datetime, window_start: datetime) -> float:
    """
    Returns the total CPU utilisation fraction for this host at this moment.
    During an anomaly window the value jumps to a randomly selected level
    within the anomaly's min/max range; outside anomaly windows it follows
    the host's diurnal baseline with small random perturbations.
    """
    for anomaly in _ANOMALIES:
        if anomaly["host"] == host["name"] and anomaly["metric"] == "cpu":
            if _in_anomaly(ts, anomaly, window_start):
                return _jitter(
                    random.uniform(anomaly["min_pct"], anomaly["max_pct"]),
                    sigma=0.025,
                )

    factor = _diurnal(ts)
    base   = host["cpu_night"] + factor * (host["cpu_day"] - host["cpu_night"])
    return _jitter(base, sigma=0.015)


def _memory_pct(host: dict, ts: datetime, window_start: datetime) -> float:
    for anomaly in _ANOMALIES:
        if anomaly["host"] == host["name"] and anomaly["metric"] == "memory":
            if _in_anomaly(ts, anomaly, window_start):
                return _jitter(
                    random.uniform(anomaly["min_pct"], anomaly["max_pct"]),
                    sigma=0.015,
                )
    return _jitter(host["memory_pct"], sigma=0.008)


def _disk_pct(host: dict, ts: datetime, window_start: datetime) -> float:
    for anomaly in _ANOMALIES:
        if anomaly["host"] == host["name"] and anomaly["metric"] == "disk":
            if _in_anomaly(ts, anomaly, window_start):
                return _jitter(
                    random.uniform(anomaly["min_pct"], anomaly["max_pct"]),
                    sigma=0.01,
                )
    # Disk utilisation is very stable; tiny jitter models minor filesystem churn.
    return _jitter(host["disk_pct"], sigma=0.002)


# ---------------------------------------------------------------------------
# Document builders
# ---------------------------------------------------------------------------

def _base_fields(host: dict, ts: datetime, dataset: str) -> dict:
    """Returns the ECS fields common to every metric document."""
    namespace = CONFIG["namespace"]
    return {
        "@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "ecs": {"version": _ECS_VERSION},
        "agent": {
            "id":           host["agent_id"],
            "name":         host["name"],
            "type":         "metricbeat",
            "version":      _AGENT_VERSION,
            "ephemeral_id": host["ephemeral_id"],
        },
        "host": {
            "name":         host["name"],
            "hostname":     host["name"],
            "ip":           [host["ip"]],
            "mac":          [host["mac"]],
            "architecture": host["architecture"],
            "os": {
                "name":     host["os_name"],
                "type":     "linux",
                "family":   host["os_family"],
                "platform": host["os_platform"],
                "version":  host["os_version"],
                "kernel":   host["os_kernel"],
            },
        },
        "event": {
            "dataset":  dataset,
            "module":   "system",
            "duration": random.randint(200_000, 800_000),  # nanoseconds
        },
        "metricset": {
            "name":   dataset.split(".")[-1],
            "period": CONFIG["interval_seconds"] * 1000,
        },
        "service": {
            "type":    "system",
            "address": "localhost",
        },
        "data_stream": {
            "type":      "metrics",
            "dataset":   dataset,
            "namespace": namespace,
        },
    }


def _make_cpu_doc(host: dict, ts: datetime, window_start: datetime) -> dict:
    """
    Produces a document matching the system.cpu metricset from the
    Elastic system integration.  The key ML field is system.cpu.total.pct,
    which records total CPU utilisation as a fraction between 0 and 1.
    """
    cores     = host["cpu_cores"]
    total_pct = _cpu_pct(host, ts, window_start)

    # Split total CPU across the standard categories.
    user_pct   = _clamp(total_pct * random.uniform(0.65, 0.80))
    system_pct = _clamp(total_pct * random.uniform(0.12, 0.20))
    iowait_pct = _clamp(total_pct * random.uniform(0.03, 0.08))
    idle_pct   = _clamp(1.0 - user_pct - system_pct - iowait_pct)

    def _r(v):
        return round(v, 4)

    def _norm(v):
        return _r(v / cores)

    doc = _base_fields(host, ts, "system.cpu")
    doc["system"] = {
        "cpu": {
            "cores": cores,
            "total": {
                "pct":  _r(total_pct),
                "norm": {"pct": _norm(total_pct)},
            },
            "user": {
                "pct":  _r(user_pct),
                "norm": {"pct": _norm(user_pct)},
            },
            "system": {
                "pct":  _r(system_pct),
                "norm": {"pct": _norm(system_pct)},
            },
            "idle": {
                "pct":  _r(idle_pct),
                "norm": {"pct": _norm(idle_pct)},
            },
            "iowait": {
                "pct":  _r(iowait_pct),
                "norm": {"pct": _norm(iowait_pct)},
            },
            "nice":    {"pct": 0.0, "norm": {"pct": 0.0}},
            "irq":     {"pct": 0.0, "norm": {"pct": 0.0}},
            "softirq": {"pct": 0.0, "norm": {"pct": 0.0}},
            "steal":   {"pct": 0.0, "norm": {"pct": 0.0}},
        }
    }
    return doc


def _make_memory_doc(host: dict, ts: datetime, window_start: datetime) -> dict:
    """
    Produces a document matching the system.memory metricset.
    'actual' values exclude OS page cache so they reflect the memory
    genuinely consumed by applications, matching Kibana's memory widgets.
    """
    total      = host["memory_total"]
    used_pct   = _memory_pct(host, ts, window_start)
    used_bytes = int(total * used_pct)
    free_bytes = total - used_bytes

    # The OS reclaims a portion of used pages from cache; actual used is lower.
    cache_ratio  = random.uniform(0.06, 0.13)
    actual_used  = int(used_bytes * (1.0 - cache_ratio))
    actual_free  = total - actual_used

    swap_total = 2 * _GB
    swap_used  = int(swap_total * random.uniform(0.0, 0.04))

    doc = _base_fields(host, ts, "system.memory")
    doc["system"] = {
        "memory": {
            "total": total,
            "used":  {"bytes": used_bytes, "pct": round(used_pct, 4)},
            "free":  free_bytes,
            "actual": {
                "used": {
                    "bytes": actual_used,
                    "pct":   round(actual_used / total, 4),
                },
                "free": actual_free,
            },
            "swap": {
                "total": swap_total,
                "used":  {
                    "bytes": swap_used,
                    "pct":   round(swap_used / swap_total, 4),
                },
                "free": swap_total - swap_used,
            },
        }
    }
    return doc


def _make_filesystem_doc(host: dict, ts: datetime, window_start: datetime) -> dict:
    """
    Produces a document matching the system.filesystem metricset.
    'available' is slightly less than 'free' because ext4 reserves
    5 % of space for the root user by default.
    """
    total      = host["disk_total"]
    used_pct   = _disk_pct(host, ts, window_start)
    used_bytes = int(total * used_pct)
    free_bytes = total - used_bytes

    doc = _base_fields(host, ts, "system.filesystem")
    doc["system"] = {
        "filesystem": {
            "device_name": "/dev/sda1",
            "mount_point": "/",
            "type":        "ext4",
            "total":       total,
            "used":        {"bytes": used_bytes, "pct": round(used_pct, 4)},
            "free":        free_bytes,
            "available":   int(free_bytes * 0.95),
        }
    }
    return doc


# ---------------------------------------------------------------------------
# Index template setup
# ---------------------------------------------------------------------------
# These templates mirror the field mappings used by the Elastic system
# integration.  They are created under a dedicated namespace so they do
# not interfere with any Fleet-managed templates already on the cluster.
#
# scaled_float with scaling_factor: 1000 stores percentage values as
# integers (e.g. 0.1523 → 152), matching the system integration spec
# and reducing index storage by ~30 % compared with plain float.

_COMPONENT_TEMPLATE_NAME = "metrics-system-chapter14-mappings"
_INDEX_TEMPLATE_NAME     = "metrics-system-chapter14"


def _pct_field():
    return {"type": "scaled_float", "scaling_factor": 1000}


def _pct_with_norm():
    return {
        "properties": {
            "pct":  _pct_field(),
            "norm": {"properties": {"pct": _pct_field()}},
        }
    }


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
                        "name":         {"type": "keyword"},
                        "hostname":     {"type": "keyword"},
                        "ip":           {"type": "ip"},
                        "mac":          {"type": "keyword"},
                        "architecture": {"type": "keyword"},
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
                        "dataset": {"type": "keyword"},
                        "module":  {"type": "keyword"},
                    }
                },
                "system": {
                    "properties": {
                        "cpu": {
                            "properties": {
                                "cores":   {"type": "long"},
                                "total":   _pct_with_norm(),
                                "user":    _pct_with_norm(),
                                "system":  _pct_with_norm(),
                                "idle":    _pct_with_norm(),
                                "iowait":  _pct_with_norm(),
                                "nice":    _pct_with_norm(),
                                "irq":     _pct_with_norm(),
                                "softirq": _pct_with_norm(),
                                "steal":   _pct_with_norm(),
                            }
                        },
                        "memory": {
                            "properties": {
                                "total": {"type": "long"},
                                "free":  {"type": "long"},
                                "used": {
                                    "properties": {
                                        "bytes": {"type": "long"},
                                        "pct":   _pct_field(),
                                    }
                                },
                                "actual": {
                                    "properties": {
                                        "free": {"type": "long"},
                                        "used": {
                                            "properties": {
                                                "bytes": {"type": "long"},
                                                "pct":   _pct_field(),
                                            }
                                        },
                                    }
                                },
                                "swap": {
                                    "properties": {
                                        "total": {"type": "long"},
                                        "free":  {"type": "long"},
                                        "used": {
                                            "properties": {
                                                "bytes": {"type": "long"},
                                                "pct":   _pct_field(),
                                            }
                                        },
                                    }
                                },
                            }
                        },
                        "filesystem": {
                            "properties": {
                                "device_name": {"type": "keyword"},
                                "mount_point": {"type": "keyword"},
                                "type":        {"type": "keyword"},
                                "total":       {"type": "long"},
                                "free":        {"type": "long"},
                                "available":   {"type": "long"},
                                "used": {
                                    "properties": {
                                        "bytes": {"type": "long"},
                                        "pct":   _pct_field(),
                                    }
                                },
                            }
                        },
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
            "index_patterns": [f"metrics-system.*-{namespace}"],
            "data_stream":    {},
            "priority":       500,
            "composed_of":    [_COMPONENT_TEMPLATE_NAME],
            "_meta": {
                "description": "Chapter 14 lab — system metrics for ML anomaly detection",
                "managed":     False,
            },
        },
    )
    print(f"  Component template : {_COMPONENT_TEMPLATE_NAME}")
    print(f"  Index template     : {_INDEX_TEMPLATE_NAME}")
    print(f"  Pattern            : metrics-system.*-{namespace}")
    print()


# ---------------------------------------------------------------------------
# Bulk indexing
# ---------------------------------------------------------------------------

def _action(doc: dict) -> dict:
    """Wraps a metric document as a data stream bulk create action."""
    dataset   = doc["data_stream"]["dataset"]
    namespace = doc["data_stream"]["namespace"]
    return {
        "_index":   f"metrics-{dataset}-{namespace}",
        "_op_type": "create",   # data streams require create, not index
        "_source":  doc,
    }


def _all_actions(window_start: datetime, window_end: datetime):
    """Generator that yields one bulk action per host per metric per timestamp."""
    interval = timedelta(seconds=CONFIG["interval_seconds"])
    ts = window_start
    while ts <= window_end:
        for host in _HOSTS:
            yield _action(_make_cpu_doc(host, ts, window_start))
            yield _action(_make_memory_doc(host, ts, window_start))
            yield _action(_make_filesystem_doc(host, ts, window_start))
        ts += interval


def index_data(es: Elasticsearch, window_start: datetime, window_end: datetime) -> None:
    interval_secs = CONFIG["interval_seconds"]
    num_ts        = int((window_end - window_start).total_seconds() / interval_secs) + 1
    num_docs      = num_ts * len(_HOSTS) * 3    # 3 metric types
    batch_sz      = CONFIG["batch_size"]
    total_batches = math.ceil(num_docs / batch_sz)

    print(f"Generating {num_docs:,} documents ({num_ts:,} timestamps "
          f"× {len(_HOSTS)} hosts × 3 metrics)...")
    print(f"  Window   : {window_start.strftime('%Y-%m-%d %H:%M')} → "
          f"{window_end.strftime('%Y-%m-%d %H:%M')} UTC")
    print(f"  Interval : {interval_secs} s   Batch size: {batch_sz}")
    print()

    indexed      = 0
    errors       = 0
    batch        = []
    batches_done = 0

    for action in _all_actions(window_start, window_end):
        batch.append(action)
        if len(batch) >= batch_sz:
            try:
                ok, failed = bulk(es, batch, raise_on_error=False)
                indexed += ok
                errors  += len(failed)
            except Exception as exc:
                print(f"\n  [ERROR] Batch {batches_done + 1}: {exc}")
                errors += len(batch)
            batch = []
            batches_done += 1
            pct = int(batches_done / total_batches * 100)
            print(f"\r  Progress: {pct:3d}%  |  {indexed:,} indexed  {errors} errors",
                  end="", flush=True)

    # Flush the final partial batch
    if batch:
        try:
            ok, failed = bulk(es, batch, raise_on_error=False)
            indexed += ok
            errors  += len(failed)
        except Exception as exc:
            print(f"\n  [ERROR] Final batch: {exc}")
            errors += len(batch)

    print(f"\r  Progress: 100%  |  {indexed:,} indexed  {errors} errors          ")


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
    print("  Chapter 14 — System Metrics Generator")
    print("=" * 65)
    print()

    # ── Dry run: print sample documents and exit ──────────────────────

    if CONFIG["dry_run"]:
        now   = datetime.now(tz=timezone.utc).replace(second=0, microsecond=0)
        start = now - timedelta(days=CONFIG["days"])
        host  = _HOSTS[0]
        print("Sample documents (dry run — nothing will be written to Elasticsearch)\n")
        for doc in [
            _make_cpu_doc(host, now, start),
            _make_memory_doc(host, now, start),
            _make_filesystem_doc(host, now, start),
        ]:
            print(json.dumps(doc, indent=2))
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

    print("Injected anomalies:")
    for a in _ANOMALIES:
        a_start = window_start + a["offset"]
        a_end   = a_start + a["duration"]
        print(f"  Host    : {a['host']}")
        print(f"  Metric  : {a['metric']}")
        print(f"  Window  : {a_start.strftime('%Y-%m-%d %H:%M')} → "
              f"{a_end.strftime('%Y-%m-%d %H:%M')} UTC")
        print(f"  Details : {a['label']}")
        print()

    # ── Create templates, then index data ─────────────────────────────

    setup_templates(es)
    index_data(es, window_start, window_end)

    # ── Summary ───────────────────────────────────────────────────────

    namespace = CONFIG["namespace"]
    print()
    print("Data streams ready:")
    for dataset in ["system.cpu", "system.memory", "system.filesystem"]:
        print(f"  metrics-{dataset}-{namespace}")

    print()
    print("Next steps — create one Single Metric ML job per data stream:")
    print()
    print("  CPU job")
    print(f"    Data view : metrics-system.cpu-{namespace}")
    print( "    Function  : Mean   |   Field : system.cpu.total.pct")
    print( "    Split by  : host.name")
    print()
    print("  Memory job")
    print(f"    Data view : metrics-system.memory-{namespace}")
    print( "    Function  : Mean   |   Field : system.memory.actual.used.pct")
    print( "    Split by  : host.name")
    print()
    print("  Disk job")
    print(f"    Data view : metrics-system.filesystem-{namespace}")
    print( "    Function  : Mean   |   Field : system.filesystem.used.pct")
    print( "    Split by  : host.name")
    print()
    print(f"  Set the time range to the last {CONFIG['days']} days for all three jobs.")


if __name__ == "__main__":
    main()
