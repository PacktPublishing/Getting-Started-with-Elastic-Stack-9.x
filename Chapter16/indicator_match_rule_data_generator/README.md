# Indicator Match Rule Data Generator

Generates synthetic, ECS-compliant TLS network events that trigger a custom **indicator match** rule against the **AbuseCH JA3 Fingerprint Blacklist** threat intelligence feed. The data is used in the indicator match rule exercises in **Chapter 16**.

| Rule | In plain English |
|---|---|
| **Chapter 16 - AbuseCH JA3 Fingerprint Match** | A host made a TLS connection with client software that AbuseCH lists as malware |

The TLS events use the same shape as the **Network Packet Capture** integration. The script also writes the indicator in the same shape as the **AbuseCH** integration. You do **not** need Elastic Agent or either integration installed.

---

## The rule

An indicator match rule compares two sets of documents: the **source events** (here, TLS connections) and the **indicators** (here, the AbuseCH JA3 feed). It creates an alert for every source event where a field has the same value as a field in an indicator.

| Setting | Value | Meaning |
|---|---|---|
| Index patterns | `logs-network_traffic.tls-*` | The source events: TLS connections |
| Custom query | `tls.client.ja3 : *` | …that have a JA3 fingerprint |
| Indicator index patterns | `logs-ti_abusech.ja3_fingerprints-*` | The indicators: the AbuseCH JA3 feed |
| Indicator index query | `@timestamp >= "now-30d/d" and event.dataset : "ti_abusech.ja3_fingerprints" and threat.indicator.name : *` | …collected in the last 30 days |
| Indicator mapping | `tls.client.ja3` **MATCHES** `threat.indicator.name` | Alert when the connection's fingerprint is in the feed |

The AbuseCH integration stores the JA3 fingerprint in `threat.indicator.name` and the malware family in `threat.indicator.description`. `threat.indicator.name` is a general field that other feeds use for URLs, domains and file names, so the indicator index pattern and query are limited to the JA3 feed.

The full rule definition, with investigation guide and MITRE ATT&CK mapping, is in [`rules/indicator_match_abusech_ja3.json`](rules/indicator_match_abusech_ja3.json).

### What is a JA3 fingerprint?

When a TLS connection starts, the client sends a **Client Hello** listing the TLS version, ciphers, extensions and elliptic curves it supports. JA3 joins these values into one string and takes its MD5 hash. The hash identifies the TLS **client software**, not the server or the user. Malware that uses its own TLS code often has a fingerprint no normal application shares, so it can be detected even when it connects to a new server that no feed lists yet.

---

## Prerequisites

- Python 3.10 or later
- An Elasticsearch 9 cluster with Kibana and Elastic Security
- An API key or username/password that can create index templates, write to data streams and manage detection rules

---

## Installation

Use a virtual environment, and do not use `sudo` with it:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## Configuration

Open `generate_indicator_match_rule_data.py` and edit the `CONFIG` block near the top of the file. Usually only the connection details need changing.

| Setting | Description | Default |
|---|---|---|
| `es_url` | Elasticsearch endpoint including scheme and port | `https://127.0.0.1:9200` |
| `api_key` | Base64-encoded API key (recommended) | _(empty)_ |
| `username` | Username, used only when `api_key` is empty | `elastic` |
| `password` | Password, used only when `api_key` is empty | _(empty)_ |
| `verify_ssl` | Set to `True` if your cluster uses a trusted certificate | `False` |
| `days` | Days of benign baseline activity to generate | `7` |
| `batch_size` | Documents per bulk request | `500` |
| `namespace` | Data stream namespace | `ch16intel` |
| `create_indicator` | Write the Tofsee JA3 indicator. Set to `False` if the AbuseCH integration already collects the JA3 feed | `True` |
| `historic_attack` | Add one copy of the attack to the baseline | `True` |
| `historic_attack_days_ago` | How far back the historic attack is placed | `2` |
| `delete_existing` | Delete this script's data streams before generating the baseline | `True` |
| `random_seed` | Seed for reproducible baseline data | `16` |
| `dry_run` | Print sample documents without indexing | `False` |

### Getting an API key

In Kibana, go to **Stack Management → API Keys → Create API key**. Copy the Base64-encoded value and paste it into the `api_key` field.

---

## Usage

```bash
# Optional: preview sample documents and the attack timeline (writes nothing)
python generate_indicator_match_rule_data.py --dry-run

# Step 1: the indicator, a week of benign activity, and one historic attack
python generate_indicator_match_rule_data.py

# Step 2: create the rule, preview it, and enable it (see below)

# Step 3: the attack, timestamped in the last three minutes
python generate_indicator_match_rule_data.py --attack
```

### Why there are two modes

A detection rule runs on a schedule and only searches a short window of recent data. This rule runs **every 5 minutes** and looks back **9 minutes** (`from: now-9m`). This is why:

- the **baseline** run gives you a week of history to explore in Discover, to test the rule in **Rule preview**, and to show that the rule does not fire on normal activity
- the **attack** run writes fresh events that the enabled rule picks up on its next run, within about 5 minutes

The look-back window applies to the source events only. The indicators are searched with the indicator index query, so any indicator collected in the last 30 days is used.

`--attack` never deletes anything. You can run it as often as you like to raise new alerts. If the indicator is missing or more than 30 days old, `--attack` writes it again first. If you enable the rule more than about 6 minutes after an attack run, the events will have aged out of the look-back window. Run `--attack` again.

---

## Creating the rule

Choose one of the following:

- **Create it by hand** (recommended for learning): in **Security → Rules → Detection rules (SIEM)**, click **Create new rule** and choose **Indicator Match**. Fill in the settings from [The rule](#the-rule): set the index pattern and custom query, replace the default indicator index pattern with `logs-ti_abusech.ja3_fingerprints-*`, enter the indicator index query, and in **Indicator mapping** choose `tls.client.ja3` for the field and `threat.indicator.name` for the indicator index field. Copy the name, severity (High, 73) and schedule (every 5 minutes, 4 minutes additional look-back) from the JSON file.
- **Import it**: click **Import rules** and select [`rules/indicator_match_abusech_ja3.ndjson`](rules/indicator_match_abusech_ja3.ndjson).
- **Use the API**: run the requests in [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt) from Dev Tools.

Before enabling the rule, open **Rule preview**, select **Last week**, and confirm that the only hits are the three historic beacons from `wks-fin-01` two days ago at about 03:14 UTC.

You can also look at the indicator in **Security → Explore → Intelligence** (or **Threat Intelligence**, depending on your navigation), which lists indicators from `logs-ti_*` by feed.

---

## The scenario

The finance workstation `wks-fin-01` is infected with **Tofsee**, a spam bot. Tofsee checks in with its command and control server over TLS, connecting straight to an IP address without a server name.

The AbuseCH JA3 Fingerprint Blacklist lists the fingerprint of Tofsee's TLS client:

| `ja3_md5` | First seen | Last seen | Listing reason |
|---|---|---|---|
| `ffefafdb86336d057eda5fdf02b3d5ce` | 2019-10-26 07:31:49 | 2020-07-25 00:14:09 | Tofsee |

The command and control address, `203.0.113.88`, is not in any feed. It is the fingerprint that gives the malware away.

| Offset | Event | Rule |
|---|---|---|
| +0 s | TLS `wks-fin-01` → `203.0.113.88:443`, JA3 `ffefafdb86336d057eda5fdf02b3d5ce` | **alert** |
| +70 s | TLS `wks-fin-01` → `203.0.113.88:443`, JA3 `ffefafdb86336d057eda5fdf02b3d5ce` | **alert** |
| +140 s | TLS `wks-fin-01` → `203.0.113.88:443`, JA3 `ffefafdb86336d057eda5fdf02b3d5ce` | **alert** |

The live attack (`--attack`) starts 3 minutes before the run. The historic copy in the baseline is two days ago at 03:14 UTC, overnight while nobody was using the workstation.

### Expected alerts after `--attack`

Three alerts on `wks-fin-01`, one per connection, with `destination.ip: 203.0.113.88` and `tls.client.ja3: ffefafdb86336d057eda5fdf02b3d5ce`. Each alert has a `threat.enrichments` entry showing what matched:

| Field | Value |
|---|---|
| `threat.enrichments.matched.field` | `tls.client.ja3` |
| `threat.enrichments.matched.atomic` | `ffefafdb86336d057eda5fdf02b3d5ce` |
| `threat.enrichments.matched.type` | `indicator_match_rule` |
| `threat.enrichments.indicator.description` | `Tofsee` |
| `threat.enrichments.feed.name` | `AbuseCH JA3 Fingerprint Blacklist` |

Open an alert and select the **Threat Intel** tab to see the enrichment in the alert flyout.

---

## Why the baseline is quiet

An indicator match is an exact comparison of two field values. None of the normal traffic has a fingerprint that is in the feed:

| Benign activity | Client fingerprint | Matches the feed? |
|---|---|---|
| Chrome, Edge and Teams on all four workstations | A different JA3 hash on almost every connection: Chromium shuffles the order of its TLS extensions | No |
| Outlook, OneDrive and Windows services (around the clock) | One shared hash: they all use the Windows SChannel TLS library | No |
| IT admin (`wks-it-01`) browses `sslbl.abuse.ch` and downloads the feed with a Python script | Edge and Python `requests` fingerprints | No |

The last row is a useful lesson. A connection **to** the abuse.ch website, or a script that downloads the feed, is not a match. The rule only alerts when the fingerprint of the client making the connection is one of the indicators.

---

## What gets created

### Data streams

| Data stream | Content |
|---|---|
| `logs-network_traffic.tls-ch16intel` | TLS connections from four Windows workstations (Network Packet Capture integration format) |
| `logs-ti_abusech.ja3_fingerprints-ch16intel` | The Tofsee JA3 indicator (AbuseCH integration format). Only written when `create_indicator` is `True` |

### Index templates

| Template | Purpose |
|---|---|
| `ch16intel@custom` | Component template that pins the field types the rule depends on |
| `logs-network_traffic.tls-ch16intel` | Index template for the TLS data stream |
| `logs-ti_abusech.ja3_fingerprints-ch16intel` | Index template for the indicator data stream |

The index templates are built from the built-in `logs@mappings`, `logs@settings` and `ecs@mappings` component templates plus the custom one. They have priority 500 and only match this namespace, so existing Network Packet Capture or AbuseCH integrations are not affected.

### Hosts and addresses

| Name | Address | Role |
|---|---|---|
| `wks-fin-01` | `10.10.20.21` | Finance workstation. **Infected with Tofsee** |
| `wks-fin-02` | `10.10.20.22` | Finance workstation |
| `wks-hr-01` | `10.10.30.31` | HR workstation |
| `wks-it-01` | `10.10.40.41` | IT admin workstation |
| Internet services | `192.0.2.0/24`, `198.51.100.0/24` | Microsoft 365, Google, abuse.ch and other normal destinations |
| Command and control server | `203.0.113.88` | Tofsee's server |

The workstations have the same names and `host.id` values as in Chapter 15 and the entity analytics lab. Business hours are 08:00–18:00 UTC, Monday to Friday. Internet addresses come from the IANA documentation ranges, so the data never contains a real public address.

---

## Notes

- **Using the real AbuseCH integration.** The Tofsee fingerprint is part of the real JA3 feed, so you can install the AbuseCH integration, turn on the **JA3 Fingerprints** data stream, and set `create_indicator` to `False`. The integration downloads the feed every hour, so its data stream holds many copies of each indicator. The integration also keeps one copy of each current indicator in `logs-ti_abusech_latest.ja3_fingerprints`. You can use that as the indicator index pattern instead.
- **JA3 is not unique.** A fingerprint identifies a TLS library and its settings. A legitimate application that happens to use the same library in the same way produces the same hash, so treat a match as a lead to investigate. Modern browsers shuffle their TLS extensions, which is why newer fingerprints such as JA4 sort the values before hashing.
- **Lots of alerts?** An indicator match rule alerts once per matching source event. A beacon that checks in every minute raises an alert every minute. Enable **Alert suppression** on `host.name` and `destination.ip` to group them into one alert. This makes a good follow-on exercise.
- **Entity analytics.** These alerts count towards the risk score of `wks-fin-01`. If you run the entity analytics lab afterwards, close these alerts first to match its README.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| No alert after `--attack` | The rule must be enabled **before** the attack events age out (about 6 minutes). Run `--attack` again. |
| Rule preview shows nothing | Check the indicator index pattern is `logs-ti_abusech.ja3_fingerprints-*`, not the default `logs-ti_*` filter list, and the mapping is `tls.client.ja3` → `threat.indicator.name`. Check the preview time range covers two days ago. |
| `Indicator ... not found` warning | `create_indicator` is `False` and no indicator was found. Check the AbuseCH integration is collecting the JA3 feed, or set `create_indicator` to `True`. |
| Bulk errors during indexing | The first error is printed. Usually a permissions problem: the user needs `create_doc` on `logs-network_traffic.tls-ch16intel` and `logs-ti_abusech.ja3_fingerprints-ch16intel`. |
| `Permission denied` from `pip install` | The `.venv` folder was created with `sudo`. Remove it with `sudo rm -rf .venv`, then recreate it without `sudo`. |

---

## Cleanup

From Kibana Dev Tools:

```
DELETE _data_stream/logs-network_traffic.tls-ch16intel
DELETE _data_stream/logs-ti_abusech.ja3_fingerprints-ch16intel
DELETE _index_template/logs-network_traffic.tls-ch16intel
DELETE _index_template/logs-ti_abusech.ja3_fingerprints-ch16intel
DELETE _component_template/ch16intel@custom
DELETE kbn:/api/detection_engine/rules?rule_id=c16-threat-match-abusech-ja3
```
