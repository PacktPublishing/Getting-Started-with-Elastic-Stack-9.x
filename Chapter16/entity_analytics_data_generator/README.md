# Entity Analytics Data Generator

Generates synthetic, ECS-compliant Windows and Linux endpoint events, turns the suspicious part of that activity into alerts, and scores the risky hosts and users with Elastic's **entity risk scoring**. The data is used in the entity analytics exercises in **Chapter 16**.

The script writes a week of history, then keeps writing live activity while Kibana scores the hosts and users every hour. The lab has three stages; the script provides the data, and you make the changes in Kibana:

| Stage | What you do | What decides the risk score |
|---|---|---|
| 1. Base level | Run the script, then leave `--continuous` running | Alerts only |
| 2. Asset tagging | Assign asset criticality in Kibana | Alerts, adjusted by **asset criticality** |
| 3. Watchlists | Create watchlists in Kibana | Alerts, adjusted by asset criticality and **watchlist** membership |

The script never changes asset criticality, watchlists or risk scores. Kibana recalculates risk scores **every hour**, so each change shows at the next hourly run.

Events use the same shape as the **Elastic Defend** integration. You do **not** need Elastic Agent or Elastic Defend installed.

---

## Prerequisites

- Python 3.10 or later
- **Elastic Stack 9.4 or later** with Kibana and Elastic Security. Watchlists and the entity store APIs used here were introduced in 9.4.
- **Entity analytics turned on** in the Kibana space you use (see below)
- An API key or username/password that can create index templates, write to data streams, manage detection rules, and manage entity analytics

### Turning on entity analytics

1. In Kibana, go to **Stack Management → Entity Analytics** (in the Classic navigation: **Manage → Entity Analytics**).
2. Turn on the toggle. In 9.4 it turns on both **risk scoring** and the **entity store**.
3. Wait until the entity store is running.

From 9.4.6 (and 9.5.2) you must do this in every space, including the default space. Earlier 9.4 releases turn it on automatically in the default space.

Elastic recommends at least 8 GB of memory for the entity store and risk scoring, and advises against turning them on with less than 4 GB.

---

## Installation

```bash
pip install -r requirements.txt
```

---

## Configuration

Open `generate_entity_analytics_data.py` and edit the `CONFIG` block near the top of the file. Usually only the connection details need changing.

| Setting | Description | Default |
|---|---|---|
| `es_url` | Elasticsearch endpoint including scheme and port | `https://127.0.0.1:9200` |
| `kibana_url` | Kibana endpoint including scheme and port. Use `http://` if Kibana does not have TLS turned on | `https://127.0.0.1:5601` |
| `kibana_space` | Kibana space to work in. Entity analytics must be turned on in this space | `default` |
| `api_key` | Base64-encoded API key (recommended), used for Elasticsearch and Kibana | _(empty)_ |
| `username` | Username, used only when `api_key` is empty | `elastic` |
| `password` | Password, used only when `api_key` is empty | _(empty)_ |
| `verify_ssl` | Set to `True` if your cluster uses a trusted certificate | `False` |
| `days` | Days of activity to generate | `7` |
| `batch_size` | Documents per bulk request | `500` |
| `namespace` | Data stream namespace | `ch16entity` |
| `delete_existing` | Delete this script's data stream before generating new data | `True` |
| `alert_wait_minutes` | How long to wait for the lab rules to raise their first alerts | `6` |
| `live_interval_seconds` | How often `--continuous` writes a batch of live activity | `60` |
| `random_seed` | Seed for reproducible data | `16` |
| `dry_run` | Print sample documents without indexing | `False` |

### Getting an API key

In Kibana, go to **Stack Management → API Keys → Create API key**. Copy the Base64-encoded value and paste it into the `api_key` field.

---

## Usage

```bash
# Optional: preview sample documents, the alerts and the expected base scores (writes nothing)
python generate_entity_analytics_data.py --dry-run

# Step 1: a week of history, six lab rules and their alerts
python generate_entity_analytics_data.py

# Step 2: live activity; leave it running for the rest of the lab (Ctrl+C to stop)
python generate_entity_analytics_data.py --continuous
```

| Command | What it does |
|---|---|
| _(no flags)_ | Generates the week of history, creates the rules and waits for their alerts. Running it again starts the lab from the beginning |
| `--continuous` | Writes live activity every minute until you press Ctrl+C. Prints each new risk calculation from Kibana |
| `--report` | Prints the current risk scores. Changes nothing |
| `--cleanup` | Removes the data and rules the script created |

### What happens in step 1

1. Writes a week of activity to `logs-endpoint.events.process-ch16entity`.
2. Creates six lab detection rules. Their first run looks back over the whole week (`from: now-8d`), so they raise an alert for every suspicious event at once.
3. Sets the rules to the normal 9-minute look-back. They stay enabled, so the live activity from `--continuous` becomes alerts within about 5 minutes.

### What happens in step 2

Every minute, `--continuous` writes one normal event for each host, so every host and user stays active in the entity store. It also writes suspicious events at a steady rate, so the risky entities keep raising alerts:

| Host | Average per hour | Rule |
|---|---|---|
| `wks-eng-01` | 2 | Tunnelling Tool Executed |
| `wks-fin-02` | 1 | Encoded PowerShell Command |
| `wks-hr-01` | 1 | Files Added to Archive from Command Line |
| `wks-it-01` | 0.5 | Encoded PowerShell Command |
| `srv-db-01` | 0.5 | Interactive Root Shell via Sudo |
| `srv-scan-01` | 0.25 | Network Scanning Tool Executed |

The terminal shows one line per batch, naming any suspicious events. When Kibana's hourly risk calculation runs, the script prints the new scores with the change since the previous calculation.

### When scores change

Kibana calculates risk scores **every hour**. Each calculation reads all open alerts from the last 30 days and applies the asset criticality and watchlists the entities have **at that moment**. So:

- The **first scores** (the base level) appear at the first hourly run after step 1, up to an hour later.
- A change in Kibana (asset criticality or a watchlist) shows at the **next** hourly run.
- Each calculation also includes the alerts from the live activity, so scores drift up slowly between calculations. The change in a score after you assign criticality or a watchlist is mostly that setting; the live alerts add a little.

To see exactly when the last calculation ran, check the "Last calculated by Kibana" line printed by `--continuous` or `--report`.

---

## How risk scores are calculated

Elastic calculates a risk score from 0 to 100 for every host and user that has alerts. In 9.4 the inputs are:

| Input | Where it comes from | Effect |
|---|---|---|
| **Alerts** | Open and acknowledged alerts from the last 30 days | Each alert's `kibana.alert.risk_score` (the rule's risk score) is added up, highest first, with each extra alert counting for less. This is the base score |
| **Asset criticality** | `asset.criticality` on the entity in the entity store | Multiplier: low 0.5, medium 1, high 1.5, extreme 2 |
| **Watchlists** | `entity.attributes.watchlists` on the entity in the entity store | Multiplier: the watchlist's risk score weighting (between 0 and 2) |

The multipliers are combined and applied with a **Bayesian update**, not a straight multiplication. The score is turned into odds (`score / (100 - score)`), the odds are multiplied, and the result is turned back into a score. This keeps scores below 100 and means a multiplier moves a mid-range score more than a very low or very high one.

For example, `srv-db-01` has a base score of 28.0. Its odds are 28.0 / 72.0 = 0.39. Extreme criticality doubles the odds to 0.78, which is a score of 100 × 0.78 / 1.78 = 43.8.

Two consequences to point out:

- **Criticality and watchlists never create a score on their own.** An entity with no alerts has no score, whatever its criticality.
- **Each multiplier applies only to the entity it is assigned to.** Marking the host `srv-db-01` as extreme impact does not change the score of its user `k.osei`.

---

## The scenario

| Entity | Activity | Rule | Alerts |
|---|---|---|---|
| `s.kowalski` on `wks-fin-02` | Opens a malicious invoice. Word starts encoded PowerShell, which dumps LSASS memory and compresses finance files. **The real incident** | Encoded PowerShell, LSASS Memory Dump, Files Added to Archive | 4 |
| `l.nguyen` on `wks-hr-01` | Is leaving the company. Compresses HR exports into a personal OneDrive folder on four days | Files Added to Archive | 4 |
| `r.okafor` on `wks-it-01` | The IT admin. Runs one encoded PowerShell script (an Active Directory export) | Encoded PowerShell | 1 |
| `j.mensah` on `wks-eng-01` | A developer. Runs ngrok to share a test site and nmap against the developer subnet | Tunnelling Tool, Network Scanning Tool | 14 |
| `k.osei` on `srv-db-01` | The database admin. Opens root shells with `sudo -i` late at night on the payroll database server | Interactive Root Shell via Sudo | 3 |
| `svc_vulnscan` on `srv-scan-01` | The authorised vulnerability scanner. Runs nmap from cron every 4 hours | Network Scanning Tool | about 42 |
| `a.patel` on `wks-fin-01`, `deploy` on `srv-web-01` | Normal activity only | | 0 |

While `--continuous` runs, the same entities keep doing the same things (an encoded PowerShell beacon on `wks-fin-02` instead of the full attack), at the rates in [What happens in step 2](#what-happens-in-step-2).

The baseline also contains activity that looks like the suspicious activity but does not alert: `7z.exe x` (extract, not add), interactive PowerShell without an encoded command, and `sudo systemctl …` (sudo without a root shell).

### The lab rules

| Rule | Severity | Risk score |
|---|---|---|
| Chapter 16 - LSASS Memory Dump via Comsvcs | Critical | 99 |
| Chapter 16 - Encoded PowerShell Command | High | 73 |
| Chapter 16 - Files Added to Archive from Command Line | Medium | 47 |
| Chapter 16 - Tunnelling Tool Executed | Medium | 47 |
| Chapter 16 - Network Scanning Tool Executed | Medium | 47 |
| Chapter 16 - Interactive Root Shell via Sudo | Medium | 47 |

All six are custom query rules on `logs-endpoint.events.process-ch16entity`, tagged `Chapter 16` and `Entity Analytics Lab`. They run every 5 minutes.

---

## Stage 1: base risk scores

These are the scores from the week of history, at the first hourly calculation. They are approximate: the scanner's alert count depends on the time of day you run the script, the live activity adds alerts (and a little score) every hour, and Elastic may tune its scoring between releases. Run `--dry-run` to see the expected scores calculated by the script. Risk levels: Unknown < 20, Low 20–40, Moderate 40–70, High 70–90, Critical > 90.

| Host | Score | Level | Alerts |
|---|---|---|---|
| `wks-fin-02` | 55.8 | Moderate | 4 |
| `srv-scan-01` | 41.8 | Moderate | 42 |
| `wks-eng-01` | 37.8 | Low | 14 |
| `wks-hr-01` | 30.3 | Low | 4 |
| `wks-it-01` | 28.2 | Low | 1 |
| `srv-db-01` | 28.0 | Low | 3 |

Users have the same scores as their hosts at this stage, because every alert has both a host and a user.

Things to discuss:

- The real incident is at the top. One critical alert (99) counts for more than 42 medium ones.
- The authorised scanner and the developer's test machine come next, only because they are noisy.
- The payroll database server is last, even though root shells on it at night are worrying.

---

## Stage 2: asset criticality (in Kibana)

### Suggested settings

| Host | Criticality | Why |
|---|---|---|
| `srv-db-01` | Extreme impact | Payroll database |
| `srv-web-01` | High impact | Public web server |
| `wks-fin-02` | Medium impact | Finance workstation |
| `wks-eng-01` | Low impact | Developer test machine |

### Assigning asset criticality

1. Go to **Security → Dashboards → Entity Analytics** (or **Security → Alerts**) and click the host name to open its details flyout.
2. In the **Asset Criticality** section, click **Change**, choose the level, and save.
3. Repeat for each host. The new scores appear at the next hourly calculation, printed by `--continuous`.

To assign them with the API instead, use section 4 of [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt).

### Expected results

| Host | Criticality | Score | Change |
|---|---|---|---|
| `srv-db-01` | Extreme impact (× 2) | 43.8 Moderate | +15.8 |
| `wks-fin-02` | Medium impact (× 1) | 55.8 Moderate | 0 |
| `wks-eng-01` | Low impact (× 0.5) | 23.3 Low | −14.5 |
| `srv-web-01` | High impact (× 1.5) | No score | |

`srv-db-01` moves from last to second. Medium impact is neutral, and `srv-web-01` still has no score because it has no alerts. User scores do not change.

---

## Stage 3: watchlists (in Kibana)

### Suggested watchlists

| Watchlist | Risk score weighting | Members |
|---|---|---|
| Departing Employees | 1.8 | User `l.nguyen` |
| Domain Admins | 1.5 | User `r.okafor` |
| Authorised Scanners | 0.5 | Host `srv-scan-01` and user `svc_vulnscan` |

### Creating a watchlist

1. Go to **Stack Management → Entity Analytics** and open the **Watchlists** tab.
2. Click **Create watchlist**, enter a name and description, and set the **Risk Score Weighting** with the slider.
3. Under **Rule Based Data Sources**, add an **Entity Store** source with a KQL filter that matches the members, for example `user.name : "l.nguyen"`, or for the scanners `host.name : "srv-scan-01" or user.name : "svc_vulnscan"`.
4. Save. The new scores appear at the next hourly calculation, printed by `--continuous`.

Rule-based sources sync every 10 minutes. If you create a watchlist less than 10 minutes before an hourly calculation, its members may not be included until the calculation after. Check the **Watchlists** column in the script's output. To add members straight away with the API, use section 5 of [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt).

### Expected results

| Entity | Score | Change |
|---|---|---|
| `l.nguyen` | 43.9 Moderate | +13.6 |
| `r.okafor` | 37.0 Low | +8.8 |
| `srv-scan-01` and `svc_vulnscan` | 26.4 Low | −15.4 |

After both stages, the hosts that matter most (`wks-fin-02`, `srv-db-01`) and the users that matter most (`s.kowalski`, `l.nguyen`) are at the top, and the scanner has dropped down the list. Watchlists can lower scores as well as raise them. An allow list like Authorised Scanners is a good way to quieten known noisy entities without turning off the rule.

Elastic also provides a prebuilt **Privileged Users** watchlist (risk weighting 1.5), which fills itself from the Active Directory and Okta entity analytics integrations. The Domain Admins watchlist does the same job by hand.

---

## Exploring the results in Kibana

1. **Security → Dashboards → Entity Analytics**: the riskiest hosts and users, with their levels. Filter the entities list by watchlist after stage 3.
2. Click an entity to open its details flyout. It shows the risk score, the alerts that contributed most, the asset criticality and the watchlists.
3. **Stack Management → Entity Analytics**: the risk scoring settings and the **Watchlists** tab.
4. **Security → Alerts**: filter on the `Entity Analytics Lab` tag to see the alerts behind the scores.

[`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt) has Dev Tools requests that show the data, the entity store records and the risk score documents.

---

## Entity identifiers

Elastic 9.4 identifies each entity with an **Entity Unique Identifier (EUID)**. Hosts use `host.id`. Users seen by an endpoint agent are local to the host they were seen on, so their EUID includes the host:

| Entity | EUID |
|---|---|
| Host `srv-db-01` | `host:3f6c2a1e-15a1-4c1d-9b11-000000000108` |
| User `k.osei` on `srv-db-01` | `user:k.osei@3f6c2a1e-15a1-4c1d-9b11-000000000108@local` |

Run `--dry-run` to list the EUIDs of every lab entity. The asset criticality and watchlist APIs use EUIDs, and the risk score indices store the EUID in `host.name` or `user.name`.

The entity store does not create user entities for common service account names such as `deploy`, `root` and `postgres`, so `srv-web-01` has a host entity but no user entity.

---

## What gets created

| Item | Name |
|---|---|
| Data stream | `logs-endpoint.events.process-ch16entity` (Windows and Linux process start events) |
| Component template | `ch16entity@custom` |
| Index template | `logs-endpoint.events-ch16entity` (priority 500, matches only this namespace) |
| Detection rules | Six enabled rules with IDs starting `c16-` |
| Alerts | One per suspicious event, in `.alerts-security.alerts-<space>` |
| Entities | Eight hosts and seven users in the entity store |

### Hosts

| Host | OS | User | Role |
|---|---|---|---|
| `wks-fin-01` | Windows 11 | `a.patel` | Finance workstation |
| `wks-fin-02` | Windows 11 | `s.kowalski` | Finance workstation. **The incident** |
| `wks-hr-01` | Windows 11 | `l.nguyen` | HR workstation |
| `wks-it-01` | Windows 11 | `r.okafor` | IT admin workstation |
| `wks-eng-01` | Windows 11 | `j.mensah` | Developer test machine |
| `srv-web-01` | Ubuntu 24.04 | `deploy` | Public web server |
| `srv-db-01` | Ubuntu 24.04 | `k.osei` | Payroll database server |
| `srv-scan-01` | Ubuntu 24.04 | `svc_vulnscan` | Vulnerability scanner |

The first four workstations and `srv-web-01` have the same names and `host.id` values as in Chapter 15, so they are the same entities. Business hours are 08:00–18:00 UTC, Monday to Friday.

---

## Notes

- **Alerts from other chapters count too.** Risk scoring uses every open alert for an entity. If Chapter 15 alerts on these hosts are still open, or if you have enabled prebuilt rules that match this data, the scores will be higher than the ones above. The script prints a note when it finds open alerts from other rules on the lab hosts. Close them in **Security → Alerts** to match the README.
- **Re-running stage 1 keeps your Kibana settings.** Asset criticality and watchlists belong to the entities, not the data, so they still apply after the script regenerates the data. Remove them in Kibana first if you want to see the base scores again.
- **The Security data view.** The entity store reads the indices in the Security default data view. The data stream matches the default `logs-*` pattern. If you have removed `logs-*` from the data view, add `logs-endpoint.events.process-ch16entity` back.
- **sudo and the user name.** The lab records the person who ran `sudo` in `user.name`, so the root shell alerts count towards `k.osei`.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| `Entity analytics is not turned on in this Kibana space` | Turn it on (see [Prerequisites](#turning-on-entity-analytics)) in the space set in `kibana_space` |
| `No risk scores yet` | Kibana calculates risk scores every hour. Leave `--continuous` running; it prints the scores when they appear |
| A setting made no difference | Check the **Criticality** and **Watchlists** columns. If they are empty, the setting has not reached the entity yet: wait for the next hourly calculation, and rule-based watchlists also sync only every 10 minutes |
| No new alerts while `--continuous` runs | The lab rules must be enabled. Check **Security → Rules**, or run the script with no flags to recreate them |
| Some lab entities are missing from the entity store | Check that the Security data view includes `logs-*`. The entity store also picks up entities from the alerts, so entities with alerts usually appear within a minute or two |
| Scores higher than expected | Open alerts from other rules on the same hosts also count, and so do the live alerts from `--continuous`. See [Notes](#notes) |
| Bulk errors during indexing | The first error is printed. Usually a permissions problem: the user needs `create_doc` on `logs-endpoint.events.*-ch16entity` |

---

## Cleanup

```bash
python generate_entity_analytics_data.py --cleanup
```

This closes the lab alerts, deletes the six rules, and deletes the data stream and templates. The hosts and users stay in the entity store. Their risk scores drop to zero at the next hourly risk scoring run, because their alerts are closed.

Asset criticality and watchlists are not changed. Remove them in Kibana if you no longer need them.
