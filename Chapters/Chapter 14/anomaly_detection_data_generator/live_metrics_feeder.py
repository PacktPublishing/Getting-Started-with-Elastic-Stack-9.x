#!/usr/bin/env python3
"""
live_metrics_feeder.py — Chapter 14 live metrics feeder

Writes one frame of system metrics (CPU, memory, filesystem) to Elasticsearch
every <interval_seconds> seconds with @timestamp set to the current time.
After a configurable warm-up period it shifts into anomaly mode, injecting a
CPU spike on web-server-01 that the running ML anomaly detection job will
detect and alert on.

Run generate_metrics.py first to create the index templates and give the ML
job enough historical data to train on.  Then start this script and watch the
alert fire in Kibana.

Requirements
------------
    pip install -r requirements.txt

Usage
-----
    1. Run generate_metrics.py to build the historical baseline.
    2. Create and start the ML anomaly detection job in Kibana.
    3. Set up an alert rule on the job.
    4. Edit the CONFIG block below and run:

           python live_metrics_feeder.py

    5. After <warm_up_minutes> minutes the CPU spike begins.
       The alert should fire within one ML bucket span.

Data written to
---------------
    metrics-system.cpu-chapter14
    metrics-system.memory-chapter14
    metrics-system.filesystem-chapter14
"""

import math
import random
import sys
import time
import urllib3
from datetime import datetime, timezone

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
    "es_url": "https://<your-elastic-url>",

    # Authentication.
    # Option 1 (recommended): paste the base64-encoded id:api_key value here.
    # Option 2: leave api_key blank and fill in username + password instead.
    "api_key":  "<your_api_key>",
    "username": "<your_user_name>",
    "password": "<your_password>",

    # Set to True if your cluster uses a valid, trusted TLS certificate.
    # Leave as False for self-signed certificates in lab environments.
    "verify_ssl": False,

    # Data stream namespace — must match the value used in generate_metrics.py
    # so that live documents land in the same streams the ML job watches.
    "namespace": "chapter14",

    # Seconds between each write.  60 s matches the historical dataset and
    # the default Elastic system integration collection interval used in labs.
    "interval_seconds": 60,

    # Minutes of normal data to generate before the anomaly begins.
    # Use this time to confirm the ML job is running and create the alert rule.
    "warm_up_minutes": 10,

    # How long the CPU spike lasts.  20 minutes covers at least one full
    # 15-minute ML bucket, which is enough for the job to score the anomaly
    # and the alert rule to fire.
    "anomaly_duration_minutes": 20,

    # Seed for the random number generator.  Set to None for non-deterministic
    # output; a fixed value keeps metrics consistent across runs.
    "random_seed": 42,
}
# =============================================================================

# ---------------------------------------------------------------------------
# Module-level constants
# ---------------------------------------------------------------------------

_AGENT_VERSION = "9.0.0"
_ECS_VERSION   = "9.4.0"

_GB = 1_073_741_824


# ---------------------------------------------------------------------------
# Host profiles
# ---------------------------------------------------------------------------
# Agent IDs match generate_metrics.py so the ML job sees live documents as
# coming from the same hosts it trained on.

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
        "cpu_day":   0.18,
        "cpu_night": 0.05,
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
        "cpu_day":   0.22,
        "cpu_night": 0.06,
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
        "cpu_day":   0.31,
        "cpu_night": 0.08,
        "memory_pct": 0.73,
        "disk_pct":   0.63,
    },
]


# ---------------------------------------------------------------------------
# Metric value helpers
# ---------------------------------------------------------------------------

def _diurnal(ts: datetime) -> float:
    angle = (ts.hour + ts.minute / 60.0 - 3.0) * math.pi / 12.0
    return max(0.0, math.sin(angle))


def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, v))


def _jitter(base: float, sigma: float = 0.015) -> float:
    return _clamp(base + random.gauss(0, sigma))


def _cpu_pct(host: dict, ts: datetime, in_anomaly: bool) -> float:
    if in_anomaly and host["name"] == "web-server-01":
        return _jitter(random.uniform(0.82, 0.95), sigma=0.025)
    factor = _diurnal(ts)
    base   = host["cpu_night"] + factor * (host["cpu_day"] - host["cpu_night"])
    return _jitter(base, sigma=0.015)


def _memory_pct(host: dict) -> float:
    return _jitter(host["memory_pct"], sigma=0.008)


def _disk_pct(host: dict) -> float:
    return _jitter(host["disk_pct"], sigma=0.002)


# ---------------------------------------------------------------------------
# Document builders
# ---------------------------------------------------------------------------

def _base_fields(host: dict, ts: datetime, dataset: str) -> dict:
    namespace = CONFIG["namespace"]
    return {
        "@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "ecs":   {"version": _ECS_VERSION},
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
            "duration": random.randint(200_000, 800_000),
        },
        "metricset": {
            "name":   dataset.split(".")[-1],
            "period": CONFIG["interval_seconds"] * 1000,
        },
        "service": {"type": "system", "address": "localhost"},
        "data_stream": {
            "type":      "metrics",
            "dataset":   dataset,
            "namespace": namespace,
        },
    }


def _make_cpu_doc(host: dict, ts: datetime, in_anomaly: bool) -> dict:
    cores     = host["cpu_cores"]
    total_pct = _cpu_pct(host, ts, in_anomaly)

    user_pct   = _clamp(total_pct * random.uniform(0.65, 0.80))
    system_pct = _clamp(total_pct * random.uniform(0.12, 0.20))
    iowait_pct = _clamp(total_pct * random.uniform(0.03, 0.08))
    idle_pct   = _clamp(1.0 - user_pct - system_pct - iowait_pct)

    def _r(v): return round(v, 4)
    def _n(v): return _r(v / cores)

    doc = _base_fields(host, ts, "system.cpu")
    doc["system"] = {
        "cpu": {
            "cores": cores,
            "total":   {"pct": _r(total_pct), "norm": {"pct": _n(total_pct)}},
            "user":    {"pct": _r(user_pct),   "norm": {"pct": _n(user_pct)}},
            "system":  {"pct": _r(system_pct), "norm": {"pct": _n(system_pct)}},
            "idle":    {"pct": _r(idle_pct),   "norm": {"pct": _n(idle_pct)}},
            "iowait":  {"pct": _r(iowait_pct), "norm": {"pct": _n(iowait_pct)}},
            "nice":    {"pct": 0.0, "norm": {"pct": 0.0}},
            "irq":     {"pct": 0.0, "norm": {"pct": 0.0}},
            "softirq": {"pct": 0.0, "norm": {"pct": 0.0}},
            "steal":   {"pct": 0.0, "norm": {"pct": 0.0}},
        }
    }
    return doc


def _make_memory_doc(host: dict, ts: datetime) -> dict:
    total        = host["memory_total"]
    used_pct     = _memory_pct(host)
    used_bytes   = int(total * used_pct)
    free_bytes   = total - used_bytes
    cache_ratio  = random.uniform(0.06, 0.13)
    actual_used  = int(used_bytes * (1.0 - cache_ratio))
    swap_total   = 2 * _GB
    swap_used    = int(swap_total * random.uniform(0.0, 0.04))

    doc = _base_fields(host, ts, "system.memory")
    doc["system"] = {
        "memory": {
            "total": total,
            "used":  {"bytes": used_bytes, "pct": round(used_pct, 4)},
            "free":  free_bytes,
            "actual": {
                "used": {"bytes": actual_used, "pct": round(actual_used / total, 4)},
                "free": total - actual_used,
            },
            "swap": {
                "total": swap_total,
                "used":  {"bytes": swap_used, "pct": round(swap_used / swap_total, 4)},
                "free":  swap_total - swap_used,
            },
        }
    }
    return doc


def _make_filesystem_doc(host: dict, ts: datetime) -> dict:
    total      = host["disk_total"]
    used_pct   = _disk_pct(host)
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
# Indexing
# ---------------------------------------------------------------------------

def _index_frame(es: Elasticsearch, ts: datetime, in_anomaly: bool) -> list:
    """
    Builds and indexes one metric document per host per metric type (9 total).
    Returns a list of per-host CPU/memory/disk values for the status display.
    """
    actions  = []
    readings = []
    namespace = CONFIG["namespace"]

    for host in _HOSTS:
        cpu_doc  = _make_cpu_doc(host, ts, in_anomaly)
        mem_doc  = _make_memory_doc(host, ts)
        disk_doc = _make_filesystem_doc(host, ts)

        for doc in (cpu_doc, mem_doc, disk_doc):
            dataset = doc["data_stream"]["dataset"]
            actions.append({
                "_index":   f"metrics-{dataset}-{namespace}",
                "_op_type": "create",
                "_source":  doc,
            })

        readings.append({
            "host":   host["name"],
            "cpu":    cpu_doc["system"]["cpu"]["total"]["pct"],
            "memory": mem_doc["system"]["memory"]["used"]["pct"],
            "disk":   disk_doc["system"]["filesystem"]["used"]["pct"],
        })

    try:
        bulk(es, actions, raise_on_error=False)
    except Exception as exc:
        print(f"\n  [ERROR] Failed to index frame: {exc}")

    return readings


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def _fmt_duration(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    return f"{m:02d}:{s:02d}"


def _print_frame(tick: int, ts: datetime, elapsed: float, in_anomaly: bool,
                 warm_up_secs: float, anomaly_secs: float,
                 readings: list) -> None:

    if in_anomaly:
        into_anomaly = elapsed - warm_up_secs
        remaining    = anomaly_secs - into_anomaly
        phase_line   = (f"[ANOMALY]  {_fmt_duration(into_anomaly)} into anomaly  |  "
                        f"Returns to normal in {_fmt_duration(remaining)}")
    elif elapsed < warm_up_secs:
        remaining = warm_up_secs - elapsed
        phase_line = (f"[NORMAL]   {_fmt_duration(elapsed)} elapsed  |  "
                      f"Anomaly begins in {_fmt_duration(remaining)}")
    else:
        post = elapsed - warm_up_secs - anomaly_secs
        phase_line = f"[NORMAL]   Anomaly complete  |  {_fmt_duration(post)} since recovery"

    print(f"\n{'─' * 65}")
    print(f"  Tick {tick:>4}   {ts.strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"  {phase_line}")
    print(f"{'─' * 65}")

    for r in readings:
        cpu_str  = f"{r['cpu']*100:5.1f}%"
        mem_str  = f"{r['memory']*100:5.1f}%"
        disk_str = f"{r['disk']*100:5.1f}%"
        flag     = "  <<< ANOMALY" if (in_anomaly and r["host"] == "web-server-01") else ""
        print(f"  {r['host']:<16}  CPU {cpu_str}   MEM {mem_str}   DISK {disk_str}{flag}")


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

    warm_up_secs  = CONFIG["warm_up_minutes"] * 60
    anomaly_secs  = CONFIG["anomaly_duration_minutes"] * 60
    interval      = CONFIG["interval_seconds"]
    namespace     = CONFIG["namespace"]

    print("=" * 65)
    print("  Chapter 14 — Live Metrics Feeder")
    print("=" * 65)
    print()

    es = build_client()
    try:
        info = es.info()
        print(f"Connected : {info['name']}")
        print(f"Version   : Elasticsearch {info['version']['number']}")
        print()
    except Exception as exc:
        sys.exit(f"Connection failed: {exc}")

    print("Target data streams:")
    for ds in ["system.cpu", "system.memory", "system.filesystem"]:
        print(f"  metrics-{ds}-{namespace}")
    print()
    print(f"Schedule:")
    print(f"  00:00 → {_fmt_duration(warm_up_secs)}   Normal baseline")
    print(f"  {_fmt_duration(warm_up_secs)} → {_fmt_duration(warm_up_secs + anomaly_secs)}   "
          f"CPU spike on web-server-01 (82–95%)")
    print(f"  {_fmt_duration(warm_up_secs + anomaly_secs)} onward    Normal — press Ctrl+C to stop")
    print()
    print("Writing one frame every", interval, "seconds.  Press Ctrl+C to stop.")

    start_time = datetime.now(tz=timezone.utc)
    tick = 0

    try:
        while True:
            tick += 1
            now     = datetime.now(tz=timezone.utc)
            elapsed = (now - start_time).total_seconds()

            in_anomaly = warm_up_secs <= elapsed < (warm_up_secs + anomaly_secs)

            readings = _index_frame(es, now, in_anomaly)
            _print_frame(tick, now, elapsed, in_anomaly,
                         warm_up_secs, anomaly_secs, readings)

            time.sleep(interval)

    except KeyboardInterrupt:
        print(f"\n\nStopped after {tick} ticks ({_fmt_duration(elapsed)}).")


if __name__ == "__main__":
    main()
