# Custom Query Rule Data Generator

Generates synthetic, ECS-compliant Linux authentication events that trigger a custom **query** rule. The data is used in the custom query rule exercises in **Chapter 15**.

| Rule | In plain English |
|---|---|
| **Chapter 15 - SSH Login as Root** | Someone signed in to a Linux server directly as `root` over SSH |

Events use the same shape as the **System** integration reading `/var/log/auth.log`. You do **not** need Elastic Agent or the System integration installed.

---

## The rule

A custom query rule is the simplest rule type: it runs a KQL search on a schedule and creates an alert for every matching event.

```kql
event.category : "authentication" and event.action : "ssh_login" and event.outcome : "success" and user.name : "root"
```

| Condition | Meaning |
|---|---|
| `event.category : "authentication"` | A sign-in event |
| `event.action : "ssh_login"` | …made over SSH |
| `event.outcome : "success"` | …that worked |
| `user.name : "root"` | …using the `root` account |

Index pattern: `logs-system.auth-*`

Each of the four conditions is there for a reason. The baseline data includes events that match three of the four, so readers can see what each one filters out (see [Why the baseline is quiet](#why-the-baseline-is-quiet)).

The full rule definition, with investigation guide and MITRE ATT&CK mapping, is in [`rules/custom_query_ssh_root_login.json`](rules/custom_query_ssh_root_login.json).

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

Open `generate_custom_query_rule_data.py` and edit the `CONFIG` block near the top of the file. Usually only the connection details need changing.

| Setting | Description | Default |
|---|---|---|
| `es_url` | Elasticsearch endpoint including scheme and port | `https://127.0.0.1:9200` |
| `api_key` | Base64-encoded API key (recommended) | _(empty)_ |
| `username` | Username, used only when `api_key` is empty | `elastic` |
| `password` | Password, used only when `api_key` is empty | _(empty)_ |
| `verify_ssl` | Set to `True` if your cluster uses a trusted certificate | `False` |
| `days` | Days of benign baseline activity to generate | `7` |
| `batch_size` | Documents per bulk request | `500` |
| `namespace` | Data stream namespace | `ch15query` |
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
python generate_custom_query_rule_data.py --dry-run

# Step 1: a week of benign activity plus one historic attack
python generate_custom_query_rule_data.py

# Step 2: create the rule, preview it, and enable it (see below)

# Step 3: the attack, timestamped in the last two minutes
python generate_custom_query_rule_data.py --attack
```

### Why there are two modes

A detection rule runs on a schedule and only searches a short window of recent data. This rule runs **every 5 minutes** and looks back **9 minutes** (`from: now-9m`). This is why:

- the **baseline** run gives you a week of history to explore in Discover, to test the query in **Rule preview**, and to show that the rule does not fire on normal activity
- the **attack** run writes fresh events that the enabled rule picks up on its next run, within about 5 minutes

`--attack` never deletes anything. You can run it as often as you like to raise a new alert. If you enable the rule more than about 7 minutes after an attack run, the events will have aged out of the look-back window. Run `--attack` again.

---

## Creating the rule

Choose one of the following:

- **Create it by hand** (recommended for learning): in **Security → Rules → Detection rules (SIEM)**, click **Create new rule** and choose **Custom query**. Set the index pattern to `logs-system.auth-*`, paste the KQL above, and copy the name, severity (Medium, 47) and schedule (every 5 minutes, 4 minutes additional look-back) from the JSON file.
- **Import it**: click **Import rules** and select [`rules/custom_query_ssh_root_login.ndjson`](rules/custom_query_ssh_root_login.ndjson).
- **Use the API**: run the requests in [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt) from Dev Tools.

Before enabling the rule, open **Rule preview**, select **Last week**, and confirm that the only hit is the historic attack two days ago at 02:37 UTC.

You can also try the query in **Discover** first: select the `logs-system.auth-*` data view, paste the KQL into the search bar, and set the time range to the last 7 days.

---

## The scenario

Someone on the internet tries a few passwords for the `root` account on the Linux web server `srv-web-01`, then gets in.

| Offset | Event | Rule |
|---|---|---|
| +0 s | `sshd: Failed password for root from 203.0.113.45` | |
| +6 s | `sshd: Failed password for root from 203.0.113.45` | |
| +13 s | `sshd: Failed password for root from 203.0.113.45` | |
| +21 s | `sshd: Accepted password for root from 203.0.113.45` | **alert** |

The live attack (`--attack`) starts 2 minutes before the run. The historic copy in the baseline is two days ago at 02:37 UTC: a root login in the middle of the night, which makes a good talking point when triaging.

### Expected alert after `--attack`

One alert on `srv-web-01` with `user.name: root`, `source.ip: 203.0.113.45` and `system.auth.ssh.method: password`.

---

## Why the baseline is quiet

Each look-alike matches three of the rule's four conditions:

| Benign activity | `category` | `action` | `outcome` | `user.name` | Fails on |
|---|---|---|---|---|---|
| IT admin signs in as `deploy` from `10.10.40.41` (working days) | authentication | ssh_login | success | `deploy` | `user.name` |
| Internet scanners try to sign in as `root` and fail (a few times a day) | authentication | ssh_login | **failure** | root | `event.outcome` |
| IT admin runs `sudo systemctl restart nginx` (acts as root) | **process** | _(none)_ | _(none)_ | `deploy` (root is in `user.effective.name`) | `event.category`, `event.action` |

The `sudo` row is a useful lesson in choosing fields. A query for `"root"` across all fields would match `sudo` events too. Searching `user.name` specifically only matches the account that **signed in**.

---

## What gets created

### Data stream

| Data stream | Content |
|---|---|
| `logs-system.auth-ch15query` | Linux `/var/log/auth.log` events: SSH sign-ins and `sudo` commands (System integration format) |

### Index templates

| Template | Purpose |
|---|---|
| `ch15query@custom` | Component template that pins the field types the rule depends on |
| `logs-system.auth-ch15query` | Index template for `logs-system.auth-ch15query` |

The index template is built from the built-in `logs@mappings`, `logs@settings` and `ecs@mappings` component templates plus the custom one. It has priority 500 and only matches this namespace, so an existing System integration is not affected.

### Hosts and addresses

| Name | Address | Role |
|---|---|---|
| `srv-web-01` | `10.10.0.40` | Ubuntu 24.04 web server: where all events are logged |
| `wks-it-01` | `10.10.40.41` | The IT admin's workstation: source of normal `deploy` logins |
| Internet scanners | `198.51.100.0/24`, `192.0.2.0/24` | Source of failed root logins |
| Attacker | `203.0.113.45` | Source of the successful root login |

Business hours are 08:00–18:00 UTC, Monday to Friday. Internet addresses come from the IANA documentation ranges, so the data never contains a real public address.

---

## Notes

- **KQL and keyword fields.** `user.name : "root"` is an exact match on a keyword field, so it does not match `rootkit` or `Root`.
- **Lots of alerts?** A query rule alerts once per matching event. If the same address signs in as root repeatedly, enable **Alert suppression** on `host.name` and `source.ip` to group them into one alert. This makes a good follow-on exercise.
- **Prebuilt rules.** The three failed passwords are far below the thresholds of Elastic's prebuilt SSH brute-force rules, so those rules do not fire on this data.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| No alert after `--attack` | The rule must be enabled **before** the attack events age out (about 7 minutes). Run `--attack` again. |
| Rule preview shows nothing | Check the preview time range covers two days ago, and that the baseline run completed. |
| Bulk errors during indexing | The first error is printed. Usually a permissions problem: the user needs `create_doc` on `logs-system.auth-ch15query`. |
| `Permission denied` from `pip install` | The `.venv` folder was created with `sudo`. Remove it with `sudo rm -rf .venv`, then recreate it without `sudo`. |

---

## Cleanup

From Kibana Dev Tools:

```
DELETE _data_stream/logs-system.auth-ch15query
DELETE _index_template/logs-system.auth-ch15query
DELETE _component_template/ch15query@custom
DELETE kbn:/api/detection_engine/rules?rule_id=c15-query-ssh-root-login
```
