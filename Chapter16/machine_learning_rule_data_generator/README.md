# Machine Learning Rule Data Generator

Generates synthetic, ECS-compliant Windows logon events that trigger Elastic's prebuilt **machine learning** rule for unusual logon addresses. The data is used in the machine learning rule exercises in **Chapter 16**.

| Rule | In plain English | Rule ID |
|---|---|---|
| **Unusual Source IP for a User to Logon from** | Someone logged on as a user from a computer that user does not normally use | `d4b73fa0-9d43-465e-b8bf-50230da6718b` |

The rule alerts on the results of the machine learning job **`auth_rare_source_ip_for_a_user_ea`**, from Elastic's **Security: Authentication** module. A full explanation of the job and the rule is in [`rules/prebuilt_unusual_source_ip_for_a_user.md`](rules/prebuilt_unusual_source_ip_for_a_user.md).

The events use the same shape as the Windows Security log collected by the **System** integration. You do **not** need Elastic Agent or the integration installed.

---

## How a machine learning rule works

The rule has no query of its own. It depends on an anomaly detection job:

1. The **datafeed** reads successful logons from the data stream.
2. The **job** builds a separate model for every user (`user.name`) of the source addresses (`source.ip`) they log on from. It works in 15-minute **buckets**.
3. When a user logs on from an address that is **rare** for that user, the job writes an **anomaly** with a score from 0 to 100.
4. The **rule** runs every 15 minutes, and creates an alert for every anomaly from the last 30 minutes that scores **75 or more**.

So the job needs a history to learn from, and it must be **running in real time** when the attack happens.

---

## Prerequisites

- Python 3.10 or later
- An Elasticsearch 9.4 cluster with Kibana and Elastic Security
- A **Platinum** or **Enterprise** licence, or a trial, for machine learning (**Stack Management → License management → Start a 30-day trial**)
- At least one machine learning node (Elastic Cloud: enable machine learning in the deployment)
- An API key or username/password that can create index templates, write to data streams, and manage machine learning jobs and detection rules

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

Open `generate_machine_learning_rule_data.py` and edit the `CONFIG` block near the top of the file. Usually only the connection details need changing.

| Setting | Description | Default |
|---|---|---|
| `es_url` | Elasticsearch endpoint including scheme and port | `https://127.0.0.1:9200` |
| `api_key` | Base64-encoded API key (recommended) | _(empty)_ |
| `username` | Username, used only when `api_key` is empty | `elastic` |
| `password` | Password, used only when `api_key` is empty | _(empty)_ |
| `verify_ssl` | Set to `True` if your cluster uses a trusted certificate | `False` |
| `days` | Days of benign baseline activity to generate. A shorter baseline lowers the attack's score: see [How the score is decided](#how-the-score-is-decided) | `60` |
| `batch_size` | Documents per bulk request | `500` |
| `namespace` | Data stream namespace | `ch16ml` |
| `ml_job_id` | The job the rule uses. The script only reads its status and results | `auth_rare_source_ip_for_a_user_ea` |
| `live_interval_seconds` | How often `--continuous` writes a batch of normal logons | `60` |
| `historic_attack` | Add one copy of the attack to the baseline | `True` |
| `historic_attack_days_ago` | How far back the historic attack is placed | `2` |
| `delete_existing` | Delete this script's data stream before generating the baseline | `True` |
| `random_seed` | Seed for reproducible baseline data | `16` |
| `dry_run` | Print sample documents without indexing | `False` |

### Getting an API key

In Kibana, go to **Stack Management → API Keys → Create API key**. Copy the Base64-encoded value and paste it into the `api_key` field.

---

## Usage

```bash
# Optional: preview sample documents and the attack timeline (writes nothing)
python generate_machine_learning_rule_data.py --dry-run

# Step 1: 60 days of normal logons plus one historic attack
python generate_machine_learning_rule_data.py

# Step 2: create and start the machine learning job (see below)
#         and wait until it has read the baseline

# Step 3: install and enable the prebuilt rule (see below)

# Step 4: live logons; leave it running (Ctrl+C to stop)
python generate_machine_learning_rule_data.py --continuous
#         ...press Enter to inject the attack, then watch for the anomaly and alert
```

| Command | What it does |
|---|---|
| _(no flags)_ | Generates 60 days of normal logons plus the historic attack. Running it again starts the lab from the beginning (reset the job too) |
| `--continuous` | Writes normal logons every minute until you press Ctrl+C. **Press Enter** to inject the attack. Prints each new anomaly and alert as it appears |
| `--attack` | Writes the attack once and exits. Use it instead of `--continuous`, or from a second terminal |
| `--dry-run` | Prints sample documents and the attack timeline. Writes nothing |

### Why there are separate modes

- The **baseline** run gives the job 60 days of history to learn each user's normal addresses. The historic attack in it gives you an anomaly to explore straight away.
- The **continuous** run keeps writing normal logons while the job runs in real time, as a live System integration would. The job keeps learning, and you can see it scoring normal logons as nothing unusual. When you press Enter, it writes the attack. The job scores it, and the rule turns the anomaly into an alert. Because this takes 20–35 minutes, `--continuous` prints each anomaly and alert when it appears, so you know when to look in Kibana.

The live attack is timestamped **within the last minute**, not a few minutes ago as in the other labs. A running datafeed searches up to about one to two minutes before *now* (its *query delay*) and never goes back. An event with an older timestamp than the point the datafeed has reached is never read. The live normal logons are timestamped a few seconds ago for the same reason.

`--continuous` and `--attack` never delete anything. They check the job's datafeed first and warn you if it is not running.

---

## Creating the machine learning job

The job must exist, have read the baseline, and still be running **before** you start `--continuous` or run `--attack`.

### Kibana Dev Tools (recommended)

Run sections 2 and 3 of [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt). They create the job with exactly the same settings as Elastic's module, with two differences:

- the datafeed reads only `logs-system.security-ch16ml`, so data from the other labs does not affect the results
- the datafeed starts at the **beginning** of the data, so the job learns from the whole baseline

Reading the baseline usually takes a minute or two. When the job's `latest_record_timestamp` is close to the time you ran the generator, it has caught up and is running in real time.

### From the Security app

Alternatively, go to **Security → Rules → Detection rules (SIEM) → ML job settings**, find **Unusual Source IP for a User to Logon from** (group *authentication*), and turn it on. This installs the module's version of the job, which reads every `logs-*`, `auditbeat-*`, `filebeat-*` and `winlogbeat-*` index, so logons from the other labs are included too. The Security app may also start the datafeed from a recent point rather than the start of the data. Check in **Machine Learning → Anomaly Detection → Jobs** that the job's earliest timestamp covers the baseline. If it does not, delete the job and use Dev Tools.

Either way, the job ID is `auth_rare_source_ip_for_a_user_ea`: this is what the rule looks for. On Elastic Stack versions before 9.4 the job is called `auth_rare_source_ip_for_a_user` (without `_ea`), so change the ID in the Dev Tools requests and in `CONFIG` to match.

---

## Installing the rule

### Kibana UI (recommended)

1. Go to **Security → Rules → Detection rules (SIEM)**.
2. Click **Add Elastic rules**.
3. Search for `Unusual Source IP`, and check the rule ID matches the table at the top of this page.
4. Install the rule, then enable it from the rules list. The rule's **Definition** shows the job and whether it is running.

### Kibana Dev Tools

Section 4 of [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt) installs and enables the rule.

---

## The scenario

An attacker has stolen `a.patel`'s password. They use it to open the finance file share on `srv-file-01`.

Everyone in the lab maps drives and opens documents on `srv-file-01` all day. The file server records a **network logon** (Windows event 4624, logon type 3) each time, with the address the user connected from. For 60 days, each user logs on from only two addresses: a workstation in business hours, and a personal virtual desktop that stays connected day and night and reconnects its drives at least once every 15 minutes:

| User | Workstation (business hours) | Virtual desktop (around the clock) |
|---|---|---|
| `a.patel` | `10.10.20.21` (`wks-fin-01`) | `10.10.70.21` (`vdi-fin-01`) |
| `s.kowalski` | `10.10.20.22` (`wks-fin-02`) | `10.10.70.22` (`vdi-fin-02`) |
| `l.nguyen` | `10.10.30.31` (`wks-hr-01`) | `10.10.70.31` (`vdi-hr-01`) |

The attacker uses `s.kowalski`'s workstation, `wks-fin-02`, which is already compromised in the other labs:

| Offset | Event | Job |
|---|---|---|
| +0 s | **4625** failed logon, `a.patel` from `10.10.20.22`, NTLM, bad password | Not read: failed logons are filtered out |
| +15 s | **4624** logon, `a.patel` from `10.10.20.22`, NTLM | **Rare `source.ip` for `a.patel`** |
| +30 s | **4624** logon, `a.patel` from `10.10.20.22`, NTLM | Same bucket, same anomaly |

The live attack (Enter in `--continuous`, or `--attack`) starts 40 seconds before you trigger it. The historic copy in the baseline is two days ago at 14:12 UTC, from a laptop plugged into a meeting room network port (`10.10.60.77`, workstation name `DESKTOP-4T7KQ2M`). It uses a different address so that the live attack is still new to the job.

If you inject the attack again, the script picks the next address that `a.patel` has not used: `10.10.30.31`, `10.10.40.41`, `10.10.50.51`, then random addresses on the meeting room network. An address the job has already seen for `a.patel` would score lower.

Normal logons use **Kerberos**. The attacker's logons use **NTLM**, and include the computer name in `source.domain`. The job does not look at this, but it is a useful clue when you investigate the alert.

### Expected results

| When | Where | What you see |
|---|---|---|
| After step 2 | **Machine Learning → Anomaly Explorer**, job `auth_rare_source_ip_for_a_user_ea` | A high-scoring anomaly two days ago at about 14:00 UTC: `user.name` `a.patel`, `source.ip` `10.10.60.77` |
| While `--continuous` runs, before the attack | Its output | Normal logons only: no `ANOMALY` lines |
| 15–20 minutes after the attack | Anomaly Explorer, and an `ANOMALY` line in the `--continuous` output | A critical anomaly (75 or more) for `a.patel` from `10.10.20.22` |
| 20–35 minutes after the attack | **Security → Alerts**, and an `ALERT` line in the `--continuous` output | One alert from **Unusual Source IP for a User to Logon from** for `a.patel`. If the logons fall either side of a 15-minute boundary, you may see two |

For example, the `--continuous` output looks like this (times and scores will differ):

```
14:31:05  2 normal logons (a.patel, l.nguyen)

Attack on a.patel's account:
  2026-11-08 14:31:25  4625 failed  a.patel from 10.10.20.22 (WKS-FIN-02) to srv-file-01
  2026-11-08 14:31:40  4624 logon  a.patel from 10.10.20.22 (WKS-FIN-02) to srv-file-01
                       -> anomaly: rare source.ip for user.name a.patel
  2026-11-08 14:31:55  4624 logon  a.patel from 10.10.20.22 (WKS-FIN-02) to srv-file-01
                       -> anomaly: rare source.ip for user.name a.patel

Attack written.  Its bucket closes at 14:45 UTC; the anomaly follows a minute or two later.

14:32:06  1 normal logons (s.kowalski)
...
14:47:12  2 normal logons (a.patel, s.kowalski)
  ANOMALY  bucket 14:30  a.patel from 10.10.20.22  score 94  (the rule will alert)
...
14:58:20  1 normal logons (l.nguyen)
  ALERT    Unusual Source IP for a User to Logon from  user a.patel
```

The historic anomaly does not create an alert, because the rule only looks at the last 30 minutes. You can also see anomalies in **Security → Explore → Users → Anomalies**.

The job's first days of data may also contain a few low-scoring anomalies while it is still learning. This is normal.

---

## Why the baseline is quiet

| Benign activity | Why no alert |
|---|---|
| `s.kowalski` logs on from `10.10.20.22` hundreds of times | The job models each user separately. The address is normal for `s.kowalski` and rare for `a.patel`: the same address is normal or unusual depending on who uses it |
| `l.nguyen` mistypes the password a couple of times a week (event 4625) | The datafeed only reads `event.outcome: success`, so failed logons never reach the job |
| No logons at night or at weekends | The job looks at *which* address is used, not *when* |

---

## How the score is decided

The rule only alerts on a score of 75 or more, so it matters what drives the score. For the `rare` function:

- **Events do not count, buckets do.** The job records whether an address appeared in a 15-minute bucket, not how many times. Ten logons from a new address in one bucket score the same as one.
- **The score follows the address's share of the user's history.** A new address that has appeared in one bucket, for a user with 5,000 occupied bucket-address pairs in their history, has a share of about 1 in 5,000.
- **A score of 75 needs a share of about 1 in 2,000 or less.** Elastic's scoring limits the score of any result according to its probability, whatever else is in the job.
- **The job gradually forgets old data.** With 15-minute buckets, its memory levels off at about 4,000 buckets for each address that is always present, so a baseline much longer than 60 days adds little.

This is why the baseline is 60 days long, and why a virtual desktop logs on in every bucket. With business-hours logons alone, three weeks of history gives only a few hundred occupied buckets per user, and the score of a new address stays around 50, below the rule's threshold. These figures are estimates from Elastic's open-source `ml-cpp` code, so your scores will differ a little.

On real data this is good news: the rule stays quiet until a user has a long, stable history.

---

## What gets created

### Data streams

| Data stream | Content |
|---|---|
| `logs-system.security-ch16ml` | Windows Security log from `srv-file-01`: logons (4624) and failed logons (4625) (System integration format) |

### Index templates

| Template | Purpose |
|---|---|
| `ch16ml@custom` | Component template that pins the field types the job depends on |
| `logs-system.security-ch16ml` | Index template for the data stream |

The index template is built from the built-in `logs@mappings`, `logs@settings` and `ecs@mappings` component templates plus the custom one. It has priority 500 and only matches this namespace, so an existing System integration is not affected.

### Created by you (Dev Tools section 2)

| Object | Name |
|---|---|
| Anomaly detection job | `auth_rare_source_ip_for_a_user_ea` |
| Datafeed | `datafeed-auth_rare_source_ip_for_a_user_ea` |

### Hosts and users

| Name | Address | Role |
|---|---|---|
| `srv-file-01` | `10.10.0.30` | Windows Server 2022 file server. Its Security log is the data source |
| `wks-fin-01` | `10.10.20.21` | `a.patel`'s workstation |
| `wks-fin-02` | `10.10.20.22` | `s.kowalski`'s workstation. **The attacker uses `a.patel`'s password from here** |
| `vdi-fin-01`, `vdi-fin-02`, `vdi-hr-01` | `10.10.70.21`, `.22`, `.31` | The users' virtual desktops |
| `wks-hr-01` | `10.10.30.31` | `l.nguyen`'s workstation |
| `DESKTOP-4T7KQ2M` | `10.10.60.77` | Unmanaged laptop in a meeting room. **The historic attack** |

The workstations and users have the same names, addresses and SIDs as in Chapter 15 and the other Chapter 16 labs. Business hours are 08:00–18:00 UTC, Monday to Friday, with the odd early start, late finish and day off.

---

## Notes

- **The job keeps learning.** After the attack, `10.10.20.22` is no longer completely new for `a.patel`, so each new attack uses a different address. To start again from a clean model, follow section 6 of the Dev Tools requests.
- **Real data.** On a real cluster, the module's job reads every `logs-*` index, including logons from Elastic Defend and Linux `auth.log`. Users who log on from many addresses (VPN pools, DHCP, Wi-Fi) teach the job that new addresses are normal for them, so alerts for those users are less likely.
- **Other prebuilt rules.** If you have enabled other rules, these failed and NTLM logons may trigger some of them. This is expected.
- **Entity analytics.** The alert counts towards `a.patel`'s risk score. If you run the entity analytics lab afterwards, close it first to match that lab's README.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| `datafeed missing` warning | The job has not been created yet, or has a different ID. Run Dev Tools section 2, or set `ml_job_id` to match your job. |
| `datafeed stopped` warning | Start it with the `_start` request in Dev Tools section 2. If the job was closed, `_open` it first. |
| No anomalies at all after step 2 | Check the job's `processed_record_count` (Dev Tools section 3). If it is 0, check the datafeed preview returns documents and the job is not missing the `ml` node or licence. |
| No anomaly after the attack | The datafeed must have been **started** before you injected the attack. Wait for the bucket to close plus two minutes (`--continuous` prints the time), then check the records request in Dev Tools section 5. If there is still nothing, inject the attack again. |
| No `ANOMALY` or `ALERT` lines, but Kibana shows them | The user in `CONFIG` cannot read the job's results or `.alerts-security.alerts-*`. The script skips these checks silently; use Kibana or an `elastic` superuser. |
| Pressing Enter does nothing | Run `--continuous` in an interactive terminal (not with its input redirected), or use `--attack` from a second terminal. |
| Anomaly scores below 75 | The job has not read enough history. Check `days` is at least 60 and that the job's `processed_record_count` covers the whole baseline, then reset the job (Dev Tools section 6), regenerate the baseline and start again. |
| Anomaly but no alert | The rule must be enabled, and the anomaly must be less than 30 minutes old when the rule runs. In the rule's details, check **Execution results** for errors. |
| Bulk errors during indexing | The first error is printed. Usually a permissions problem: the user needs `create_doc` on `logs-system.security-ch16ml`. |
| `Permission denied` from `pip install` | The `.venv` folder was created with `sudo`. Remove it with `sudo rm -rf .venv`, then recreate it without `sudo`. |

---

## Cleanup

Run section 7 of [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt) to disable the rule and delete the job, then:

```
DELETE _data_stream/logs-system.security-ch16ml
DELETE _index_template/logs-system.security-ch16ml
DELETE _component_template/ch16ml@custom
```
