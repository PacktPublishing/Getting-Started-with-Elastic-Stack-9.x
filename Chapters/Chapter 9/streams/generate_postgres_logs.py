#!/usr/bin/env python3
"""
generate_postgres_logs.py
--------------------------
Generates synthetic PostgreSQL log events and bulk-indexes them into
an Elasticsearch deployment.

Configuration
-------------
Edit the CONFIG block below — it is the single place you need to change
settings before running the script.

Requirements
------------
    pip install -r requirements.txt

Usage
-----
    python generate_postgres_logs.py
"""

import json
import math
import random
import time
import requests
import urllib3
from datetime import datetime, timedelta

# =============================================================================
# CONFIGURATION — edit this block only
# =============================================================================
CONFIG = {
    # Elasticsearch endpoint (include scheme and port)
    "es_url":     "https://172.16.0.4:9200",

    # API key — base64-encoded id:secret value
    # (the first line from api_Keys.txt)
    "api_key":    "VFFCMW1LQUJBRmdXMUxUeGZMMW06bTFBX3pRWks3aTY4OUJIakJHaVpkQQ==",

    # Elasticsearch index to write logs into
    "index":      "postgres-logs",

    # Total number of log events to generate
    "num_events": 500,

    # Number of events sent per bulk request
    "batch_size": 50,

    # Set to False if your Elasticsearch uses a valid, trusted TLS certificate.
    # True suppresses the self-signed-cert warning for lab/dev setups.
    "verify_ssl": False,

    # PostgreSQL hostname that will appear in generated log lines
    "pg_host":    "db-server-01",

    # Databases to cycle through in log messages
    "databases":  ["inventory", "users", "analytics"],

    # PostgreSQL users to cycle through in log messages
    "pg_users":   ["app_user", "readonly_user", "admin", "replication_user"],

    # Seconds between batches when running continuously (Ctrl+C to stop).
    # Also the span of synthetic time each batch covers, so timestamps run
    # back-to-back with no gaps or overlaps between batches.
    "interval_seconds": 10,
}
# =============================================================================

if not CONFIG["verify_ssl"]:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Log message templates
# Each entry is (severity, message_template).
# Template placeholders are filled by build_message().
# ---------------------------------------------------------------------------
_LOG_TEMPLATES = [
    ("LOG",     "connection received: host={client_ip} port={port}"),
    ("LOG",     "connection authorized: user={user} database={db} SSL enabled "
                "(protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256, compression=off)"),
    ("LOG",     "disconnection: session time: {session_time} user={user} "
                "database={db} host={client_ip} port={port}"),
    ("LOG",     "checkpoint starting: time"),
    ("LOG",     "checkpoint complete: wrote {blocks} buffers ({pct}%); "
                "{wal_size} kB WAL data added, {recycled} recycled"),
    ("LOG",     "automatic vacuum of table \"{db}.public.{table}\": index scans: {scans}, "
                "pages: {pages} removed, {live} remain, {dead} dead"),
    ("LOG",     "automatic analyze of table \"{db}.public.{table}\" system usage: "
                "CPU: user {cpu}s/sys {sys}s elapsed {elapsed}s"),
    ("LOG",     "statement: SELECT * FROM {table} WHERE id = {row_id}"),
    ("LOG",     "statement: SELECT {cols} FROM {table} "
                "JOIN {table2} ON {table}.id = {table2}.{table}_id "
                "WHERE {table2}.status = '{status}'"),
    ("LOG",     "statement: INSERT INTO {table} ({cols}) VALUES ({vals}) RETURNING id"),
    ("LOG",     "statement: UPDATE {table} SET status = '{status}' WHERE id = {row_id}"),
    ("LOG",     "statement: DELETE FROM {table} WHERE created_at < NOW() - INTERVAL '30 days'"),
    ("LOG",     "duration: {duration} ms  statement: "
                "SELECT * FROM {table} WHERE name LIKE '%{term}%'"),
    ("LOG",     "duration: {duration} ms  statement: "
                "UPDATE {table} SET last_seen = NOW() WHERE session_token = '{token}'"),
    ("WARNING", "there is already a transaction in progress"),
    ("WARNING", "could not flush dirty data: No space left on device"),
    ("WARNING", "autovacuum: found orphan temp table \"{db}.pg_toast.pg_toast_{row_id}\""),
    ("ERROR",   "invalid input syntax for type integer: \"{bad_val}\""),
    ("ERROR",   "duplicate key value violates unique constraint \"{table}_pkey\""),
    ("ERROR",   "canceling statement due to conflict with recovery"),
    ("ERROR",   "deadlock detected\nDETAIL:  "
                "Process {pid} waits for ShareLock on transaction {txid}; blocked by process {pid2}.\n"
                "Process {pid2} waits for ShareLock on transaction {txid2}; blocked by process {pid}."),
    ("ERROR",   "could not connect to the primary server: connection to server at "
                "\"{pg_host}\" ({client_ip}), port 5432 failed: "
                "FATAL:  password authentication failed for user \"{user}\""),
    ("FATAL",   "password authentication failed for user \"{user}\""),
    ("FATAL",   "role \"{user}\" does not exist"),
    ("NOTICE",  "table \"{table}\" does not exist, skipping"),
    ("NOTICE",  "identifier \"very_long_identifier_that_exceeds_namedatalen\" "
                "will be truncated to \"very_long_identifier_that_exceed\""),
]

_TABLES = [
    "products", "orders", "users", "sessions",
    "inventory", "audit_log", "events", "notifications",
]
_COLS = {
    "products":      "id, name, category, price, stock",
    "orders":        "id, user_id, total, status, created_at",
    "users":         "id, email, name, role",
    "sessions":      "id, user_id, token, created_at, expires_at",
    "inventory":     "id, product_id, quantity, updated_at",
    "audit_log":     "id, action, user_id, target_id, created_at",
    "events":        "id, type, payload, created_at",
    "notifications": "id, user_id, message, read, created_at",
}
_STATUSES = ["active", "pending", "completed", "archived", "deleted"]
_SEARCH_TERMS = ["search", "test", "foo", "bar", "widget", "demo"]
_BAD_VALS = ["abc", "null", "undefined", "NaN", "true", "-1"]


def _rand_ip():
    return f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def _rand_duration():
    """Return a realistic query duration in milliseconds (mostly fast, occasionally slow)."""
    if random.random() < 0.85:
        return round(random.uniform(0.1, 50.0), 3)
    return round(random.uniform(100.0, 8000.0), 3)


def _build_message(template: str, user: str, db: str, pid: int) -> str:
    table  = random.choice(_TABLES)
    table2 = random.choice([t for t in _TABLES if t != table])
    pid2   = random.randint(10000, 65000)
    return template.format(
        client_ip    = _rand_ip(),
        port         = random.randint(40000, 65000),
        session_time = (f"0:{random.randint(0, 59):02d}:"
                        f"{random.randint(0, 59):02d}.{random.randint(0, 999):03d}"),
        blocks       = random.randint(0, 2048),
        pct          = round(random.uniform(0.0, 100.0), 1),
        wal_size     = random.randint(0, 10240),
        recycled     = random.randint(0, 64),
        db           = db,
        table        = table,
        table2       = table2,
        scans        = random.randint(0, 5),
        pages        = random.randint(0, 1024),
        live         = random.randint(1000, 500000),
        dead         = random.randint(0, 5000),
        cpu          = round(random.uniform(0.0, 2.0), 2),
        sys          = round(random.uniform(0.0, 0.5), 2),
        elapsed      = round(random.uniform(0.0, 5.0), 2),
        row_id       = random.randint(1, 100000),
        cols         = _COLS.get(table, "id, name"),
        vals         = ", ".join(["DEFAULT"] + [f"'{random.randint(1, 9999)}'"] * 3),
        status       = random.choice(_STATUSES),
        bad_val      = random.choice(_BAD_VALS),
        pid          = pid,
        pid2         = pid2,
        txid         = random.randint(1_000_000, 9_999_999),
        txid2        = random.randint(1_000_000, 9_999_999),
        pg_host      = CONFIG["pg_host"],
        user         = user,
        duration     = _rand_duration(),
        term         = random.choice(_SEARCH_TERMS),
        token        = "tok_" + "".join(
            random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=32)
        ),
    )


# ---------------------------------------------------------------------------
# Event generation
# ---------------------------------------------------------------------------

def generate_events(num: int, spread_seconds: float = 2 * 7 * 24 * 3600) -> list:
    """
    Return a list of Elasticsearch documents representing PostgreSQL log lines.
    Timestamps are in local time, spread uniformly between now and
    `spread_seconds` from now (default: two weeks), then sorted chronologically.
    """
    now = datetime.now().astimezone()

    events = []
    for _ in range(num):
        offset_sec = random.uniform(0, spread_seconds)
        ts         = now + timedelta(seconds=offset_sec)

        severity, template = random.choice(_LOG_TEMPLATES)
        pid  = random.randint(10000, 65000)
        db   = random.choice(CONFIG["databases"])
        user = random.choice(CONFIG["pg_users"])

        try:
            message_body = _build_message(template, user, db, pid)
        except KeyError:
            message_body = template

        # Full log line as PostgreSQL would write it
        ts_str = ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        tz_str = ts.strftime("%Z")
        raw_line = f"{ts_str} {tz_str} [{pid}] {user}@{db} {severity}:  {message_body}"

        events.append({
            "@timestamp": ts.isoformat(),
            "log": {
                "level": severity,
            },
            "host": {
                "hostname": CONFIG["pg_host"],
            },
            "process": {
                "pid": pid,
            },
            "postgresql": {
                "database": db,
                "user":     user,
            },
            "message": raw_line,
        })

    events.sort(key=lambda e: e["@timestamp"])
    return events


# ---------------------------------------------------------------------------
# Elasticsearch bulk indexing
# ---------------------------------------------------------------------------

def bulk_index(events: list) -> None:
    # Wired stream endpoint for ECS-formatted documents — Streams owns the
    # underlying index/data stream, so we always post to "logs.ecs" rather
    # than a custom index name.
    # https://www.elastic.co/docs/solutions/observability/streams/get-data-in
    url     = f"{CONFIG['es_url'].rstrip('/')}/logs.ecs/_bulk"
    headers = {
        "Content-Type":  "application/x-ndjson",
        "Authorization": f"ApiKey {CONFIG['api_key']}",
    }

    total   = len(events)
    batches = math.ceil(total / CONFIG["batch_size"])
    indexed = 0
    errors  = 0

    print(f"Indexing {total} events in {batches} batch(es) of up to {CONFIG['batch_size']}…\n")

    for i in range(batches):
        batch = events[i * CONFIG["batch_size"] : (i + 1) * CONFIG["batch_size"]]

        body = ""
        for doc in batch:
            # Data streams (which back wired streams) only accept the
            # "create" bulk action — "index" is rejected.
            body += json.dumps({"create": {}}) + "\n"
            body += json.dumps(doc) + "\n"

        try:
            resp = requests.post(
                url,
                data=body.encode("utf-8"),
                headers=headers,
                verify=CONFIG["verify_ssl"],
                timeout=30,
            )
        except requests.exceptions.RequestException as exc:
            print(f"  [ERROR] Batch {i + 1}: request failed — {exc}")
            errors += len(batch)
            continue

        if resp.status_code not in (200, 201):
            print(f"  [ERROR] Batch {i + 1}: HTTP {resp.status_code} — {resp.text[:300]}")
            errors += len(batch)
            continue

        result = resp.json()
        if result.get("errors"):
            for item in result.get("items", []):
                action = item.get("create", {})
                if action.get("error"):
                    print(f"  [WARN]  Doc error: {action['error']}")
                    errors += 1
                else:
                    indexed += 1
        else:
            indexed += len(batch)

        print(f"  Batch {i + 1}/{batches} — {indexed} indexed, {errors} errors")

    print(f"\nDone. {indexed}/{total} documents indexed successfully. {errors} error(s).")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 60)
    print("  PostgreSQL log generator → Elasticsearch")
    print("=" * 60)
    print(f"  Target  : {CONFIG['es_url']}")
    print(f"  Stream  : logs.ecs")
    print(f"  Events  : {CONFIG['num_events']} every {CONFIG['interval_seconds']}s — Ctrl+C to stop")
    print()

    try:
        while True:
            events = generate_events(
                CONFIG["num_events"], spread_seconds=CONFIG["interval_seconds"]
            )

            print(f"  Time range : {events[0]['@timestamp']}")
            print(f"           → : {events[-1]['@timestamp']}")
            print()

            bulk_index(events)
            print()

            time.sleep(CONFIG["interval_seconds"])
    except KeyboardInterrupt:
        print("\nStopped.")
