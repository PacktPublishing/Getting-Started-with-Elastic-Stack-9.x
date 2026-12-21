# Anomaly Detection Data Generator

Generates 30 days of synthetic, ECS-compliant system metrics across three hosts and indexes them into Elasticsearch data streams. The data is used in the Machine Learning exercises in **Chapter 14: Accelerate Root Cause Analysis using Generative AI, AIOps and Machine Learning**.

Three anomalies are embedded in the dataset — one per metric type, each on a different host — giving the ML jobs a clear signal to detect after training on the preceding baseline.

---

## Prerequisites

- Python 3.10 or later
- Access to an Elasticsearch 9 cluster (local or cloud)
- An API key or username/password with permissions to create index templates and write to data streams

---

## Installation

Install the required Python packages:

```bash
pip install -r requirements.txt
```

---

## Configuration

Open `generate_metrics.py` and edit the `CONFIG` block near the top of the file. The only values you need to change are the connection details for your cluster.

| Setting | Description | Default |
|---|---|---|
| `es_url` | Elasticsearch endpoint including scheme and port | `https://127.0.0.1:9200` |
| `api_key` | Base64-encoded API key (recommended) | _(empty)_ |
| `username` | Username — used only when `api_key` is empty | `elastic` |
| `password` | Password — used only when `api_key` is empty | _(empty)_ |
| `verify_ssl` | Set to `True` if your cluster uses a trusted certificate | `False` |
| `days` | Days of metric history to generate | `30` |
| `interval_seconds` | Seconds between each sample | `60` |
| `batch_size` | Documents per bulk request | `500` |
| `namespace` | Data stream namespace | `chapter14` |
| `random_seed` | Seed for reproducible output | `42` |
| `dry_run` | Print sample documents without indexing | `False` |

### Getting an API key

In Kibana, navigate to **Stack Management → API Keys → Create API key**. Copy the Base64-encoded value and paste it into the `api_key` field.

---

## Usage

### Preview the data (recommended first step)

Set `"dry_run": True` in the CONFIG block and run the script to print one sample document per metric type without writing anything to Elasticsearch:

```bash
python generate_metrics.py
```

### Generate and index the full dataset

Set `"dry_run": False` and run:

```bash
python generate_metrics.py
```

The script will display a progress indicator and print a summary when complete.

---

## What gets created

### Index templates

Two index templates are created automatically on the cluster before any data is indexed:

| Template | Purpose |
|---|---|
| `metrics-system-chapter14-mappings` | Component template defining field mappings and settings |
| `metrics-system-chapter14` | Index template that applies the mappings to all matching data streams |

The templates use a dedicated namespace (`chapter14`) so they do not interfere with any existing Fleet-managed templates on the cluster.

### Data streams

| Data stream | Key ML field |
|---|---|
| `metrics-system.cpu-chapter14` | `system.cpu.total.pct` |
| `metrics-system.memory-chapter14` | `system.memory.actual.used.pct` |
| `metrics-system.filesystem-chapter14` | `system.filesystem.used.pct` |

### Hosts

| Host | Role | CPU cores | Memory | Disk |
|---|---|---|---|---|
| `web-server-01` | Web tier | 4 | 16 GB | 200 GB |
| `web-server-02` | Web tier | 4 | 16 GB | 200 GB |
| `db-server-01` | Database tier | 8 | 32 GB | 500 GB |

All metrics follow a diurnal pattern — rising during business hours (peak ~14:00 UTC) and falling overnight (trough ~03:00 UTC) — reflecting realistic production behaviour.

---

## Injected anomalies

The anomalies are placed in the final third of the data window so the ML jobs have a solid baseline before encountering them. Exact timestamps shift with the current time each time the script is run.

| Metric | Host | Timing (relative to start) | Duration | Range | Scenario |
|---|---|---|---|---|---|
| CPU | `web-server-01` | Day 12, 09:00 UTC | 90 minutes | 82 – 95% | Runaway application process |
| Memory | `db-server-01` | Day 11, 14:00 UTC | 3 hours | 88 – 97% | Unbounded query result set retained in memory |
| Disk | `web-server-02` | Day 13, 02:00 UTC | 4 hours | 85 – 93% | Disk filling rapidly due to log rotation failure |

---

## Next steps in Kibana

Once the script has finished, create one **Single Metric** anomaly detection job per data stream.

In Kibana navigate to **Machine Learning → Anomaly Detection → Create job → Single metric** and use the settings below for each job. Select **Use full data** (or set the time range to the last 30 days) for all three.

**CPU job**
- Data view: `metrics-system.cpu-chapter14`
- Function: Mean
- Field: `system.cpu.total.pct`
- Split by: `host.name`

**Memory job**
- Data view: `metrics-system.memory-chapter14`
- Function: Mean
- Field: `system.memory.actual.used.pct`
- Split by: `host.name`

**Disk job**
- Data view: `metrics-system.filesystem-chapter14`
- Function: Mean
- Field: `system.filesystem.used.pct`
- Split by: `host.name`
