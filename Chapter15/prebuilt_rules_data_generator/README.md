# Prebuilt Rules Data Generator

Generates synthetic, ECS-compliant Windows and Linux events that trigger two of Elastic's prebuilt (out-of-the-box) detection rules. The data is used in the prebuilt rules exercises in **Chapter 15**.

| Rule | In plain English | Rule ID |
|---|---|---|
| **User Account Creation** | Someone created a new **Windows** user account from the command line | `1aa9181a-492b-4c01-8b16-fa0735786b2b` |
| **Linux User Account Creation** | Someone created a new **Linux** user account | `edfd5ca9-9d6c-44d9-b615-1e56b920219c` |

Both rules detect the same idea on different operating systems, so they can be presented together. A full explanation of each rule, with a line-by-line walkthrough of its query, is in [`rules/prebuilt_user_account_creation.md`](rules/prebuilt_user_account_creation.md).

Windows events use the same shape as the **Elastic Defend** integration, and Linux events use the same shape as the **System** integration. You do **not** need Elastic Agent or either integration installed.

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

Open `generate_prebuilt_rules_data.py` and edit the `CONFIG` block near the top of the file. Usually only the connection details need changing.

| Setting | Description | Default |
|---|---|---|
| `es_url` | Elasticsearch endpoint including scheme and port | `https://127.0.0.1:9200` |
| `api_key` | Base64-encoded API key (recommended) | _(empty)_ |
| `username` | Username, used only when `api_key` is empty | `elastic` |
| `password` | Password, used only when `api_key` is empty | _(empty)_ |
| `verify_ssl` | Set to `True` if your cluster uses a trusted certificate | `False` |
| `days` | Days of benign baseline activity to generate | `7` |
| `batch_size` | Documents per bulk request | `500` |
| `namespace` | Data stream namespace | `ch15prebuilt` |
| `historic_attack` | Add one copy of the attack to the baseline | `True` |
| `historic_attack_days_ago` | How far back the historic attack is placed | `2` |
| `delete_existing` | Delete this script's data streams before generating the baseline | `True` |
| `random_seed` | Seed for reproducible baseline data | `15` |
| `dry_run` | Print sample documents without indexing | `False` |

### Getting an API key

In Kibana, go to **Stack Management → API Keys → Create API key**. Copy the Base64-encoded value and paste it into the `api_key` field.

---

## Usage

```bash
# Optional: preview sample documents and the attack timeline (writes nothing)
python generate_prebuilt_rules_data.py --dry-run

# Step 1: a week of benign activity plus one historic attack
python generate_prebuilt_rules_data.py

# Step 2: install and enable the two prebuilt rules (see below)

# Step 3: the attack, timestamped in the last two minutes
python generate_prebuilt_rules_data.py --attack
```

### Why there are two modes

A detection rule runs on a schedule and only searches a short window of recent data. Both rules run **every 5 minutes** and look back **9 minutes** (`from: now-9m`). Events older than that are never seen by a scheduled run. This is why:

- the **baseline** run gives you a week of history to explore in Discover and to show that the rules do not fire on normal activity
- the **attack** run writes fresh events that enabled rules pick up on their next run, within about 5 minutes

`--attack` never deletes anything. You can run it as often as you like to raise new alerts. If you enable the rules more than about 7 minutes after an attack run, the events will have aged out of the look-back window. Run `--attack` again.

---

## Installing the rules

### Kibana UI (recommended)

1. Go to **Security → Rules → Detection rules (SIEM)**.
2. Click **Add Elastic rules**.
3. Search for `User Account Creation`. Several rules have similar names, so check the rule IDs in the table at the top of this page.
4. Select both rules and click **Install and enable** (or install, then enable them from the rules list).

### Kibana Dev Tools

[`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt) has Console requests that check the data, install and enable the rules, check the alerts, and disable the rules afterwards.

---

## The scenario

Someone with access to `s.kowalski`'s workstation creates a backdoor account. They then sign in to the Linux web server with a stolen password and create the same account there.

| Offset | Host | Event | Rule triggered |
|---|---|---|---|
| +0 s | `wks-fin-02` | `explorer.exe` → `cmd.exe` | |
| +12 s | `wks-fin-02` | `cmd.exe` → `net.exe user support_admin LabOnly-2026! /add` | **User Account Creation** |
| +29 s | `wks-fin-02` | `cmd.exe` → `ssh.exe deploy@srv-web-01` | |
| +30 s | `srv-web-01` | `sshd: Accepted password for deploy from 10.10.20.22` | |
| +38 s | `srv-web-01` | `sudo: deploy : … COMMAND=/usr/sbin/useradd -m -s /bin/bash support_admin` | |
| +39 s | `srv-web-01` | `groupadd: new group: name=support_admin` | |
| +39 s | `srv-web-01` | `useradd: new user: name=support_admin, UID=1002, …` | **Linux User Account Creation** |

The live attack (`--attack`) starts 2 minutes before the run on `wks-fin-02`. The historic copy in the baseline starts two days ago at 14:12 UTC on `wks-hr-01`. Both copies end on `srv-web-01`.

### Expected alerts after `--attack`

| Rule | Alerts | Key fields |
|---|---|---|
| User Account Creation | 1 | `host.name: wks-fin-02`, `process.command_line: …net.exe user support_admin LabOnly-2026! /add` |
| Linux User Account Creation | 1 | `host.name: srv-web-01`, `user.name: support_admin`, `event.action: user-created` |

---

## Why the baseline is quiet

The baseline includes activity that looks similar to the attack but should not alert. It is useful for discussing false positives.

| Benign activity | Rule | Why the rule does not fire |
|---|---|---|
| IT admin runs `net.exe user a.patel /domain` | User Account Creation | Looks up an account. The rule needs `/add` |
| Day 2: `sudo groupadd webadmins` on `srv-web-01` | Linux User Account Creation | `event.type` is `[group, creation]`: a group, not a user |
| Day 4: `sudo passwd deploy` on `srv-web-01` | Linux User Account Creation | `event.type` is `[change]`: nothing was created |

---

## What gets created

### Data streams

| Data stream | Content |
|---|---|
| `logs-endpoint.events.process-ch15prebuilt` | Windows process start events (Elastic Defend format) |
| `logs-system.auth-ch15prebuilt` | Linux `/var/log/auth.log` events: SSH sign-ins, `sudo`, user and group management (System integration format) |

### Index templates

| Template | Purpose |
|---|---|
| `ch15prebuilt@custom` | Component template that pins the field types the rules depend on |
| `logs-endpoint.events-ch15prebuilt` | Index template for `logs-endpoint.events.*-ch15prebuilt` |
| `logs-system.auth-ch15prebuilt` | Index template for `logs-system.auth-ch15prebuilt` |

The index templates are built from the built-in `logs@mappings`, `logs@settings` and `ecs@mappings` component templates plus the custom one. They have priority 500 and only match this namespace, so existing Elastic Defend or System integrations are not affected.

### Hosts

| Host | OS | User | Role |
|---|---|---|---|
| `wks-fin-01` | Windows 11 | `a.patel` | Workstation |
| `wks-fin-02` | Windows 11 | `s.kowalski` | Workstation. **Where the live attack happens** |
| `wks-hr-01` | Windows 11 | `l.nguyen` | Workstation. **Where the historic attack happens** |
| `wks-it-01` | Windows 11 | `r.okafor` | IT admin: account lookups, and SSH sign-ins to `srv-web-01` |
| `srv-web-01` | Ubuntu 24.04 | `deploy` | Linux web server |

Business hours are 08:00–18:00 UTC, Monday to Friday.

---

## Exploring the data in Kibana

1. In **Discover**, create a data view for `logs-endpoint.events.*-ch15prebuilt,logs-system.auth-ch15prebuilt` and set the time range to the last 7 days.
2. Search for `process.name : "net.exe"` to compare the admin's account lookups with the attacker's `/add`.
3. Search for `event.category : "iam"` to compare the Linux account events.
4. Open each rule's details page and use **Manual run** over the last 3 days to raise alerts for the historic attack.
5. Run `python generate_prebuilt_rules_data.py --attack` and watch **Security → Alerts**.

---

## Notes

- **Timestamp override.** Both rules search on `event.ingested` instead of `@timestamp`. The script sets `event.ingested` to a few seconds after `@timestamp`, as an agent would.
- **`user.name` on Linux.** Linux User Account Creation requires `user.name`. Recent versions of the System integration put the new account's name in `user.target.name` instead, so on real data the rule may not match. The script fills in both fields. See [`rules/prebuilt_user_account_creation.md`](rules/prebuilt_user_account_creation.md) for how to check your own data and adjust the rule.
- **Other prebuilt rules.** If you enable more prebuilt rules, data from the other Chapter 15 generators may trigger them too. This is expected.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| No alerts after `--attack` | The rules must be enabled **before** the attack events age out (about 7 minutes). Run `--attack` again. |
| Rule shows a warning about missing indices | The rules also search other data sources (Sysmon, Windows Security logs, and so on). Warnings about those are normal in a lab. |
| Bulk errors during indexing | The first error is printed. Usually a permissions problem: the user needs `create_doc` on `logs-endpoint.events.*-ch15prebuilt` and `logs-system.auth-ch15prebuilt`. |
| Prebuilt rules not in the list | Make sure Elastic Security has been opened at least once so the prebuilt rules package is downloaded. Air-gapped clusters need the package installed manually. |

---

## Cleanup

From Kibana Dev Tools:

```
DELETE _data_stream/logs-endpoint.events.process-ch15prebuilt
DELETE _data_stream/logs-system.auth-ch15prebuilt
DELETE _index_template/logs-endpoint.events-ch15prebuilt
DELETE _index_template/logs-system.auth-ch15prebuilt
DELETE _component_template/ch15prebuilt@custom
```

Disable the two rules from **Security → Rules**, or with the last section of `rules/kibana_dev_tools_requests.txt`.
