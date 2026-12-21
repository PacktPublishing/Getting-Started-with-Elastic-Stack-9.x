# Custom ES|QL Rule Data Generator

Generates synthetic, ECS-compliant Windows endpoint events that trigger a custom **ES|QL** rule. The data is used in the custom ES|QL rule exercises in **Chapter 15**.

| Rule | In plain English |
|---|---|
| **Chapter 15 - Burst of Discovery Commands on a Host** | One user ran four or more different "look around" commands (`whoami`, `ipconfig`, …) on the same computer in a few minutes |

Events use the same shape as the **Elastic Defend** integration. You do **not** need Elastic Agent or Elastic Defend installed.

---

## The rule

```esql
FROM logs-endpoint.events.process-*
| WHERE host.os.type == "windows" AND event.type == "start"
| EVAL process_name = TO_LOWER(process.name)
| WHERE process_name IN ("whoami.exe", "ipconfig.exe", "systeminfo.exe", "net.exe", "net1.exe", "nltest.exe", "tasklist.exe", "hostname.exe", "quser.exe", "netstat.exe")
| STATS discovery_tool_count = COUNT_DISTINCT(process_name),
        discovery_tools = VALUES(process_name),
        parent_process_names = VALUES(process.parent.name),
        event_count = COUNT(*)
    BY host.name, user.name
| WHERE discovery_tool_count >= 4
| KEEP host.name, user.name, discovery_tool_count, discovery_tools, parent_process_names, event_count
```

| Step | Meaning |
|---|---|
| `FROM …` | Read Windows process events |
| `WHERE … event.type == "start"` | Only programs starting |
| `EVAL … TO_LOWER(process.name)` | Make the name lower case, because ES\|QL comparisons are case-sensitive |
| `WHERE … IN (…)` | Keep only built-in discovery tools |
| `STATS … BY host.name, user.name` | For each user on each computer, count how many **different** tools they ran |
| `WHERE discovery_tool_count >= 4` | Alert only when four or more different tools were used |
| `KEEP …` | Show the host, user and the counts in the alert |

Kibana runs the query over the rule's time window (the last 9 minutes), so "four different tools" means "four different tools within a few minutes".

The full rule definition, with investigation guide and MITRE ATT&CK mapping, is in [`rules/custom_esql_discovery_burst.json`](rules/custom_esql_discovery_burst.json).

---

## Prerequisites

- Python 3.10 or later
- An Elasticsearch 9 cluster with Kibana and Elastic Security
- An API key or username/password that can create index templates, write to data streams and manage detection rules

---

## Installation

```bash
pip install -r requirements.txt
```

---

## Configuration

Open `generate_custom_esql_rule_data.py` and edit the `CONFIG` block near the top of the file. Usually only the connection details need changing.

| Setting | Description | Default |
|---|---|---|
| `es_url` | Elasticsearch endpoint including scheme and port | `https://127.0.0.1:9200` |
| `api_key` | Base64-encoded API key (recommended) | _(empty)_ |
| `username` | Username, used only when `api_key` is empty | `elastic` |
| `password` | Password, used only when `api_key` is empty | _(empty)_ |
| `verify_ssl` | Set to `True` if your cluster uses a trusted certificate | `False` |
| `days` | Days of benign baseline activity to generate | `7` |
| `batch_size` | Documents per bulk request | `500` |
| `namespace` | Data stream namespace | `ch15esql` |
| `historic_attack` | Add one copy of the attack to the baseline | `True` |
| `historic_attack_days_ago` | How far back the historic attack is placed | `2` |
| `delete_existing` | Delete this script's data stream before generating the baseline | `True` |
| `random_seed` | Seed for reproducible baseline data | `15` |
| `dry_run` | Print sample documents without indexing | `False` |

### Getting an API key

In Kibana, go to **Stack Management → API Keys → Create API key**. Copy the Base64-encoded value and paste it into the `api_key` field.

---

## Usage

```bash
# Optional: preview sample documents and the attack timeline (writes nothing)
python generate_custom_esql_rule_data.py --dry-run

# Step 1: a week of benign activity plus one historic attack
python generate_custom_esql_rule_data.py

# Step 2: create the rule, preview it, and enable it (see below)

# Step 3: the attack, timestamped in the last two minutes
python generate_custom_esql_rule_data.py --attack
```

### Why there are two modes

A detection rule runs on a schedule and only searches a short window of recent data. This rule runs **every 5 minutes** and looks back **9 minutes** (`from: now-9m`). This is why:

- the **baseline** run gives you a week of history to explore in Discover, to test the query in **Rule preview**, and to show that the rule does not fire on normal activity
- the **attack** run writes fresh events that the enabled rule picks up on its next run, within about 5 minutes

`--attack` never deletes anything. You can run it as often as you like to raise a new alert. If you enable the rule more than about 7 minutes after an attack run, the events will have aged out of the look-back window. Run `--attack` again.

---

## Creating the rule

Choose one of the following:

- **Create it by hand** (recommended for learning): in **Security → Rules → Detection rules (SIEM)**, click **Create new rule** and choose **ES|QL**. Paste the query above, and copy the name, severity (Medium, 47) and schedule (every 5 minutes, 4 minutes additional look-back) from the JSON file.
- **Import it**: click **Import rules** and select [`rules/custom_esql_discovery_burst.ndjson`](rules/custom_esql_discovery_burst.ndjson).
- **Use the API**: run the requests in [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt) from Dev Tools. That file also runs the query without the threshold, so you can see every user's count before choosing the number four.

Before enabling the rule, open **Rule preview**, select **Last week**, and confirm that the only hits are from the historic attack on `wks-hr-01`.

---

## The scenario

Someone using `s.kowalski`'s workstation opens a hidden PowerShell window and runs six discovery tools in under a minute.

| Offset | Event | Question it answers | Distinct tools so far |
|---|---|---|---|
| +0 s | `explorer.exe` → `powershell.exe -NoLogo -W Hidden` | | |
| +10 s | `whoami.exe /all` | Who am I? | 1 |
| +17 s | `ipconfig.exe /all` | What network am I on? | 2 |
| +30 s | `systeminfo.exe` | What computer is this? | 3 |
| +38 s | `net.exe group "Domain Admins" /domain` | Who are the admins? | **4: alert** |
| +46 s | `nltest.exe /domain_trusts` | What domains are there? | 5 |
| +55 s | `tasklist.exe /v` | What is running? | 6 |

The live attack (`--attack`) starts 2 minutes before the run on `wks-fin-02`. The historic copy in the baseline is two days ago at 14:12 UTC on `wks-hr-01`.

### Expected alert after `--attack`

One alert with `host.name: wks-fin-02`, `user.name: s.kowalski`, `discovery_tool_count: 6` and the six tool names in `discovery_tools`.

---

## Why the baseline is quiet

| Benign activity | Why the rule does not fire |
|---|---|
| IT admin runs `ipconfig`, `hostname` and `net user <name> /domain` while troubleshooting | Only three different tools across the whole week, and only one or two at a time. The threshold is four |
| Everyone else runs Chrome, Outlook, Word, Excel and Teams | None of these are discovery tools |

This is a good place to discuss **choosing a threshold**. Running the query without the final `WHERE` (see the Dev Tools file) shows the admin at 3 and the attack at 6, so 4 separates them cleanly.

---

## What gets created

### Data streams

| Data stream | Content |
|---|---|
| `logs-endpoint.events.process-ch15esql` | Process start events (`event.category: process`) |

### Index templates

| Template | Purpose |
|---|---|
| `ch15esql@custom` | Component template that pins the field types the rule depends on |
| `logs-endpoint.events-ch15esql` | Index template for `logs-endpoint.events.*-ch15esql` |

The index template is built from the built-in `logs@mappings`, `logs@settings` and `ecs@mappings` component templates plus the custom one. It has priority 500 and only matches this namespace, so an existing Elastic Defend deployment is not affected.

### Hosts

| Host | User | Role |
|---|---|---|
| `wks-fin-01` | `a.patel` | Workstation |
| `wks-fin-02` | `s.kowalski` | Workstation. **Where the live attack happens** |
| `wks-hr-01` | `l.nguyen` | Workstation. **Where the historic attack happens** |
| `wks-it-01` | `r.okafor` | IT admin: occasional `ipconfig`, `hostname` and `net user` lookups |

All hosts run Windows 11. Business hours are 08:00–18:00 UTC, Monday to Friday.

---

## Notes

- **Case sensitivity.** Elastic Defend reports some program names in upper case (`WINWORD.EXE`). ES|QL `==` and `IN` are case-sensitive, which is why the rule lower-cases `process.name` with `TO_LOWER()` before comparing.
- **Duplicate alerts.** With a 5-minute interval and a 9-minute look-back, consecutive runs overlap by 4 minutes. An aggregating ES|QL rule can therefore alert twice on the same burst. To prevent this, enable **Alert suppression** on the rule, grouped by `host.name` and `user.name`. This makes a good follow-on exercise. Rule preview simulates every run across the week, so it may show the historic burst twice for the same reason.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| No alert after `--attack` | The rule must be enabled **before** the attack events age out (about 7 minutes). Run `--attack` again. |
| ES\|QL rule error mentioning an unknown column | Confirm the baseline run completed and `logs-endpoint.events.process-ch15esql` exists. |
| Bulk errors during indexing | The first error is printed. Usually a permissions problem: the user needs `create_doc` on `logs-endpoint.events.*-ch15esql`. |

---

## Cleanup

From Kibana Dev Tools:

```
DELETE _data_stream/logs-endpoint.events.process-ch15esql
DELETE _index_template/logs-endpoint.events-ch15esql
DELETE _component_template/ch15esql@custom
DELETE kbn:/api/detection_engine/rules?rule_id=c15-esql-discovery-command-burst
```
