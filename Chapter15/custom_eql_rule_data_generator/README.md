# Custom EQL Rule Data Generator

Generates synthetic, ECS-compliant Windows endpoint events that trigger a custom **EQL sequence** rule. The data is used in the custom EQL rule exercises in **Chapter 15**.

| Rule | In plain English |
|---|---|
| **Chapter 15 - Office Application Spawns Shell That Connects Externally** | A Word or Excel file started PowerShell, and that PowerShell then connected to the internet |

Events use the same shape as the **Elastic Defend** integration. You do **not** need Elastic Agent or Elastic Defend installed.

---

## The rule

```eql
sequence by host.id with maxspan=1m
  [process where host.os.type == "windows" and event.type == "start" and
     process.parent.name : ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe") and
     process.name : ("powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe")
  ] by process.entity_id
  [network where host.os.type == "windows" and event.action == "connection_attempted" and
     not cidrmatch(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
  ] by process.entity_id
```

| Part | Meaning |
|---|---|
| `sequence by host.id with maxspan=1m` | Look for events that happen in order on the same computer, no more than one minute apart |
| First `[process where …]` | An Office application starts a shell or script host |
| Second `[network where …]` | A program connects to an address that is not private (`cidrmatch` lists the private ranges to exclude) |
| `by process.entity_id` | Both events must belong to the **same** process: the shell that Office started is the one that connects out |

The full rule definition, with investigation guide and MITRE ATT&CK mapping, is in [`rules/custom_eql_office_shell_external_connection.json`](rules/custom_eql_office_shell_external_connection.json).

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

Open `generate_custom_eql_rule_data.py` and edit the `CONFIG` block near the top of the file. Usually only the connection details need changing.

| Setting | Description | Default |
|---|---|---|
| `es_url` | Elasticsearch endpoint including scheme and port | `https://127.0.0.1:9200` |
| `api_key` | Base64-encoded API key (recommended) | _(empty)_ |
| `username` | Username, used only when `api_key` is empty | `elastic` |
| `password` | Password, used only when `api_key` is empty | _(empty)_ |
| `verify_ssl` | Set to `True` if your cluster uses a trusted certificate | `False` |
| `days` | Days of benign baseline activity to generate | `7` |
| `batch_size` | Documents per bulk request | `500` |
| `namespace` | Data stream namespace | `ch15eql` |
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
python generate_custom_eql_rule_data.py --dry-run

# Step 1: a week of benign activity plus one historic attack
python generate_custom_eql_rule_data.py

# Step 2: create the rule, preview it, and enable it (see below)

# Step 3: the attack, timestamped in the last two minutes
python generate_custom_eql_rule_data.py --attack
```

### Why there are two modes

A detection rule runs on a schedule and only searches a short window of recent data. This rule runs **every 5 minutes** and looks back **9 minutes** (`from: now-9m`). This is why:

- the **baseline** run gives you a week of history to explore in Discover, to test the query in **Rule preview**, and to show that the rule does not fire on normal activity
- the **attack** run writes fresh events that the enabled rule picks up on its next run, within about 5 minutes

`--attack` never deletes anything. You can run it as often as you like to raise a new alert. If you enable the rule more than about 7 minutes after an attack run, the events will have aged out of the look-back window. Run `--attack` again.

---

## Creating the rule

Choose one of the following:

- **Create it by hand** (recommended for learning): in **Security → Rules → Detection rules (SIEM)**, click **Create new rule** and choose **Event Correlation**. Set the index patterns to `logs-endpoint.events.process-*` and `logs-endpoint.events.network-*`, paste the query above, and copy the name, severity (High, 73) and schedule (every 5 minutes, 4 minutes additional look-back) from the JSON file.
- **Import it**: click **Import rules** and select [`rules/custom_eql_office_shell_external_connection.ndjson`](rules/custom_eql_office_shell_external_connection.ndjson).
- **Use the API**: run the requests in [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt) from Dev Tools. That file also lets you try the query with the EQL search API before creating the rule.

Before enabling the rule, open **Rule preview**, select **Last week**, and confirm that the only hit is the historic attack on `wks-hr-01`.

---

## The scenario

`s.kowalski` opens a Word document from the Downloads folder. The document starts a hidden PowerShell window, which connects to an external server.

| Offset | Event | Rule |
|---|---|---|
| +0 s | `explorer.exe` → `WINWORD.EXE /n …\Downloads\Invoice_INV-20931.docm` | |
| +18 s | `WINWORD.EXE` → `powershell.exe -NoP -W Hidden -Enc …` | First event of the sequence |
| +20 s | `powershell.exe` connects to `203.0.113.66:443` | Second event: **alert** |
| +50 s | `powershell.exe` connects to `203.0.113.66:443` again | |
| +110 s | `powershell.exe` connects to `203.0.113.66:443` again | |

The live attack (`--attack`) starts 2 minutes before the run on `wks-fin-02`. The historic copy in the baseline is two days ago at 14:12 UTC on `wks-hr-01`.

The encoded command is a harmless placeholder that decodes to `Write-Output 'Chapter 15 lab simulation'`. The rule only checks which program started PowerShell and where PowerShell connected, not what it ran.

### Expected alert after `--attack`

One alert on `wks-fin-02`. Open it to see the two events that make up the sequence, and use **Analyzer** to see the process tree from `explorer.exe` to `WINWORD.EXE` to `powershell.exe`.

If you have also enabled the prebuilt **Suspicious MS Office Child Process** rule, it fires too. This is a useful talking point: the prebuilt rule sees only the first event, while this custom rule adds context by requiring the outbound connection.

---

## Why the baseline is quiet

The baseline includes activity that looks similar to the attack but should not alert. Each look-alike fails a different part of the rule:

| Benign activity | Which part of the rule it fails |
|---|---|
| `WINWORD.EXE` starts `splwow64.exe` when printing | First event: `splwow64.exe` is not a shell or script host |
| IT admin's `powershell.exe` connects to `198.51.100.200` (PowerShell Gallery) | First event: PowerShell's parent is `explorer.exe`, not an Office application |
| IT admin's `powershell.exe` connects to `10.10.0.20:5985` (WinRM) | Second event: a private address, excluded by `cidrmatch` |
| Chrome, Edge, Outlook and Teams connect to the internet all day | First event: started by `explorer.exe`, and not shells |

---

## What gets created

### Data streams

| Data stream | Content |
|---|---|
| `logs-endpoint.events.process-ch15eql` | Process start events (`event.category: process`) |
| `logs-endpoint.events.network-ch15eql` | Outbound connection events (`event.category: network`) |

### Index templates

| Template | Purpose |
|---|---|
| `ch15eql@custom` | Component template that pins the field types the rule depends on (`process.entity_id`, `destination.ip`, …) |
| `logs-endpoint.events-ch15eql` | Index template for `logs-endpoint.events.*-ch15eql` |

The index template is built from the built-in `logs@mappings`, `logs@settings` and `ecs@mappings` component templates plus the custom one. It has priority 500 and only matches this namespace, so an existing Elastic Defend deployment is not affected.

### Hosts

| Host | User | Role |
|---|---|---|
| `wks-fin-01` | `a.patel` | Workstation |
| `wks-fin-02` | `s.kowalski` | Workstation. **Where the live attack happens** |
| `wks-hr-01` | `l.nguyen` | Workstation. **Where the historic attack happens** |
| `wks-it-01` | `r.okafor` | IT admin: interactive PowerShell with internal and external connections |

All hosts run Windows 11. Business hours are 08:00–18:00 UTC, Monday to Friday. External IP addresses come from the IANA documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), so the data never contains a real public address.

---

## Notes

- **Case sensitivity.** Elastic Defend reports Office binaries in upper case (`WINWORD.EXE`). The EQL `:` operator is case-insensitive, so `process.parent.name : "winword.exe"` still matches.
- **Why `process.entity_id`?** Process IDs (`process.pid`) are reused by Windows. `process.entity_id` is unique for the life of the process, so it is the reliable way to join a process start to that process's later activity.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| No alert after `--attack` | The rule must be enabled **before** the attack events age out (about 7 minutes). Run `--attack` again. |
| Rule preview shows nothing | Check the preview time range covers two days ago, and that the baseline run completed. |
| Bulk errors during indexing | The first error is printed. Usually a permissions problem: the user needs `create_doc` on `logs-endpoint.events.*-ch15eql`. |

---

## Cleanup

From Kibana Dev Tools:

```
DELETE _data_stream/logs-endpoint.events.*-ch15eql
DELETE _index_template/logs-endpoint.events-ch15eql
DELETE _component_template/ch15eql@custom
DELETE kbn:/api/detection_engine/rules?rule_id=c15-eql-office-shell-external-connection
```
