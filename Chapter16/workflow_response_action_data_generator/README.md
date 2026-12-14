# Workflow Response Action Data Generator

Generates synthetic, ECS-compliant Elastic Defend events in which a Windows workstation looks up a **known malicious domain**. The lookup triggers a custom query rule, and the rule's alert is the starting point for a **workflow** that enriches a case with the domain's reputation from **VirusTotal**. The data is used in the workflow exercises in **Chapter 16**.

| Item | In plain English |
|---|---|
| Rule **Chapter 16 - DNS Lookup of Known Malicious Domain** | A host looked up a domain on the known malicious domain list |
| Workflow **Chapter 16 - VirusTotal Domain Enrichment** | Ask VirusTotal about the domain, open a case with the alert and the domain attached, and add the VirusTotal report to the case |

The events use the same shape as **Elastic Defend**. You do **not** need Elastic Agent or Elastic Defend installed. You **do** need a free VirusTotal account for the API key, because the workflow makes a real lookup.

---

## The workflow as a response action

A workflow is a sequence of steps, written in YAML, that Kibana runs for you. This workflow has two triggers, so the same steps serve both kinds of response:

| Response | Trigger | How it starts |
|---|---|---|
| **Automated** | `type: alert` | The workflow is attached to the rule under **Actions → Workflows**. It runs every time the rule creates an alert, with no analyst involved. |
| **Manual** | `type: manual` | An analyst opens an alert and selects **Take action → Run workflow**. In the Alerts table it is under **More actions (…) → Run workflow**, and you can select several alerts and run it on all of them. |

Declaring `type: alert` in the YAML is not enough on its own. The rule only runs the workflow if the workflow is attached to it as an action.

Both ways pass the alert to the workflow in `event.alerts`. The workflow reads the domain from `dns.question.name`, so it works with any alert that has that field, not only alerts from this rule.

### What the workflow does

| Step | Type | What it does |
|---|---|---|
| `read_alert` | `data.set` | Reads the domain, host, user, process and rule from the alert |
| `check_domain` | `if` | Stops if there is no domain to look up |
| `get_domain_report` | `http` | `GET https://www.virustotal.com/api/v3/domains/<domain>`. Retries on failure, then carries on |
| `read_report`, `summarise_report`, `assess`, `set_case_severity` | `data.set` | Counts the engine results and turns them into a verdict and a case severity |
| `create_case` | `cases.createCase` | Opens a Security case with a summary of the alert |
| `attach_alert` | `cases.addAlerts` | Attaches the alert to the case |
| `attach_domain` | `cases.addObservables` | Adds the domain to the case as an observable |
| `add_virustotal_report` | `cases.addComment` | Adds the VirusTotal report to the case as a comment |
| `log_result` | `console` | Writes the verdict and a link to the case to the execution log |

The verdict depends on how many of VirusTotal's engines flag the domain as malicious:

| Malicious engines | Verdict | Case severity |
|---|---|---|
| `malicious_threshold` (3) or more | `malicious` | High |
| 1 or 2, or any suspicious | `suspicious` | Medium |
| 0 | `clean` | Low |
| Lookup failed | `unknown` | Medium |

The full workflow is in [`workflows/chapter16_virustotal_domain_enrichment.yaml`](workflows/chapter16_virustotal_domain_enrichment.yaml). Every step is commented.

---

## Human approval (approval gate)

[`workflows/chapter16_virustotal_domain_enrichment_with_approval.yaml`](workflows/chapter16_virustotal_domain_enrichment_with_approval.yaml) is the same workflow with a human in the loop. After the case is filled in, it pauses and asks an analyst whether to block the domain. Nothing is blocked unless the analyst approves.

| Step | Type | What it does |
|---|---|---|
| `approval_gate` | `waitForInput` | Pauses the workflow and shows a form: a **Block this domain** tick box and a reason |
| `apply_decision` | `if` | Continues down the approved or the not-approved path |
| `add_to_blocklist` | `elasticsearch.index` | Approved only: writes the domain to the `ch16-domain-blocklist` index |
| `record_approval`, `record_rejection` | `cases.addComment` | Records the decision and the reason on the case |

To try it:

1. Create a workflow from the file above, and add your VirusTotal API key. Attach only **one** of the two workflows to the rule, or each alert opens two cases.
2. Run `--attack`, or click **Run** in the editor and enter `malware.wicar.org` as the domain.
3. Open **Workflows → Chapter 16 - VirusTotal Domain Enrichment with Approval → Executions**. The run has the status `WAITING_FOR_INPUT`.
4. Open the run, and complete the form on the `approval_gate` step. The workflow resumes.

| Decision | Case comment | `ch16-domain-blocklist` |
|---|---|---|
| Tick **Block this domain** | **Approved:** and the reason | One document for the domain |
| Leave it clear | **Not approved:** and the reason | Nothing is written |

The blocklist is an ordinary index, so that the lab has a safe action to approve. In production, this is where you would call your firewall or DNS filtering API, or isolate the host.

In 9.4, the step waits until someone responds. The answer holds only the fields on the form, so the workflow does not record who approved.

---

## The rule

| Setting | Value | Meaning |
|---|---|---|
| Type | Custom query | |
| Index patterns | `logs-endpoint.events.network-*` | Elastic Defend network events |
| Custom query | `event.category : "network" and event.action : "lookup_result" and dns.question.name : "malware.wicar.org"` | A DNS lookup that got an answer, for the known malicious domain |
| Severity | Medium (47) | The workflow sets the case severity from the VirusTotal verdict |
| Schedule | Every 5 minutes, 4 minutes additional look-back | |

Elastic Defend writes two events for every lookup: `lookup_requested` when the process asks for the name, and `lookup_result` with the answer. The query only matches `lookup_result`, so each lookup raises one alert, and the workflow runs once.

The full rule definition, with investigation guide and MITRE ATT&CK mapping (Initial Access, T1566.002 Spearphishing Link), is in [`rules/dns_known_malicious_domain.json`](rules/dns_known_malicious_domain.json).

### About the domain

`malware.wicar.org` belongs to WICAR, a long-standing test site for checking that security products block malicious websites. Security vendors deliberately flag it, so VirusTotal has a report with real detections, which suits a book. It is a safe domain to use, but you do not need to visit it.

The script never contacts the domain. Every event is synthetic, and the address in the events (`203.0.113.45`) is from the IANA documentation range. The only real request is the workflow's lookup to VirusTotal, which sends the domain name only.

VirusTotal results change over time. Before you start, open [the VirusTotal report](https://www.virustotal.com/gui/domain/malware.wicar.org) and check how many engines flag the domain. To use a different domain, change `malicious_domain` in the script **and** the domain in the rule query.

---

## Prerequisites

- Python 3.8 or later
- An Elasticsearch and Kibana **9.4** cluster or later, with Elastic Security. Workflows are generally available from 9.4, and running a workflow from an alert needs 9.4.
- An API key or username/password that can create index templates, write to data streams and manage detection rules
- **All** privileges for **Analytics → Workflows**, and **All** for **Security → Cases**
- A VirusTotal API key. Sign up at [virustotal.com](https://www.virustotal.com/), then copy the key from [your API key page](https://www.virustotal.com/gui/user/apikey). The free public API allows 4 lookups a minute and 500 a day, which is plenty for this lab.

You can check the key works before using it in the workflow:

```bash
curl -s -H "x-apikey: <your-api-key>" \
  https://www.virustotal.com/api/v3/domains/malware.wicar.org | head -c 600
```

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

Open `generate_workflow_response_action_data.py` and edit the `CONFIG` block near the top of the file. Usually only the connection details need changing.

| Setting | Description | Default |
|---|---|---|
| `es_url` | Elasticsearch endpoint including scheme and port | `https://127.0.0.1:9200` |
| `api_key` | Base64-encoded API key (recommended) | _(empty)_ |
| `username` | Username, used only when `api_key` is empty | `elastic` |
| `password` | Password, used only when `api_key` is empty | _(empty)_ |
| `verify_ssl` | Set to `True` if your cluster uses a trusted certificate | `False` |
| `days` | Days of benign baseline activity to generate | `7` |
| `batch_size` | Documents per bulk request | `500` |
| `namespace` | Data stream namespace | `ch16workflow` |
| `malicious_domain` | The domain the attack looks up. Change the rule query to match | `malware.wicar.org` |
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
python generate_workflow_response_action_data.py --dry-run

# Step 1: a week of benign activity, and one historic attack
python generate_workflow_response_action_data.py

# Step 2: create the rule and the workflow, and attach the workflow to the rule (see below)

# Step 3: the attack, timestamped in the last two minutes
python generate_workflow_response_action_data.py --attack
```

### Why there are two modes

A detection rule runs on a schedule and only searches a short window of recent data. This rule runs **every 5 minutes** and looks back **9 minutes** (`from: now-9m`). This is why:

- the **baseline** run gives you a week of history to explore in Discover, to test the rule in **Rule preview**, and to show that the rule does not fire on normal activity
- the **attack** run writes fresh events that the enabled rule picks up on its next run, within about 5 minutes. The rule's actions only run on real alerts, so this is the run that starts the automated workflow

**Rule preview** does not run rule actions, so previewing the historic attack never starts the workflow.

`--attack` never deletes anything. You can run it as often as you like. Each run raises one new alert, and with the workflow attached, opens one new case. If you enable the rule more than about 7 minutes after an attack run, the events will have aged out of the look-back window. Run `--attack` again.

---

## Setting it up

### 1. Create the rule

Choose one of the following:

- **Create it by hand** (recommended for learning): in **Security → Rules → Detection rules (SIEM)**, click **Create new rule** and choose **Custom query**. Set the index pattern and query from [The rule](#the-rule). Copy the name, severity (Medium, 47) and schedule (every 5 minutes, 4 minutes additional look-back) from the JSON file.
- **Import it**: click **Import rules** and select [`rules/dns_known_malicious_domain.ndjson`](rules/dns_known_malicious_domain.ndjson).
- **Use the API**: run the requests in [`rules/kibana_dev_tools_requests.txt`](rules/kibana_dev_tools_requests.txt) from Dev Tools.

Before enabling the rule, open **Rule preview**, select **Last week**, and confirm that the only hit is the historic lookup from `wks-fin-02` two days ago at about 10:47 UTC.

### 2. Create the workflow

1. Go to **Workflows** (in the navigation menu, or search for it in the global search field).
2. Click **Create a new workflow**, and replace the example in the editor with the contents of [`workflows/chapter16_virustotal_domain_enrichment.yaml`](workflows/chapter16_virustotal_domain_enrichment.yaml).
3. In `consts`, replace `PASTE-YOUR-VIRUSTOTAL-API-KEY` with your VirusTotal API key.
4. Save the workflow. Check it is **enabled**: only enabled workflows can be attached to a rule or run from an alert.

Test it before attaching it. Click **Run**, type `malware.wicar.org` into the **domain** input and run it. Open the execution to see the output of each step, then open **Security → Cases**. The new case has the domain observable and the VirusTotal comment, but no alert, because this run had none.

### 3. Attach the workflow to the rule (automated response)

1. Open the rule and click **Edit rule settings**, then select the **Actions** tab.
2. Select **Workflows**, and choose **Chapter 16 - VirusTotal Domain Enrichment**.
3. Under **Action frequency**, choose to run the workflow **for each alert**.
4. Save the rule, and enable it if it is not enabled already.

Now run `python generate_workflow_response_action_data.py --attack`. Within about 5 minutes the alert appears, and a few seconds later the case.

The workflow runs with the privileges of the user who last saved the rule. If the case is not created, check that user has **All** for **Security → Cases**.

### 4. Run the workflow from an alert (manual response)

To see the manual response, remove the workflow action from the rule (or leave it attached and create a second case):

1. Run `--attack` again and wait for the alert.
2. In **Security → Alerts**, open the alert.
3. Select **Take action → Run workflow**, choose **Chapter 16 - VirusTotal Domain Enrichment**, and click **Run workflow**.

The case description says whether the run was `automatic (rule action)` or `manual`.

---

## The scenario

The HR user `l.nguyen` on `wks-hr-01` receives a phishing email about an unpaid invoice, and clicks the link. Outlook opens the link in Microsoft Edge, and Edge looks up `malware.wicar.org`, a domain on the company's known malicious domain list.

| Offset | Event | Rule |
|---|---|---|
| +0 s | `OUTLOOK.EXE` starts `msedge.exe https://malware.wicar.org/invoice/INV-20931` | |
| +1 s | `msedge.exe` looks up `malware.wicar.org` → `203.0.113.45` (`lookup_requested`, then `lookup_result`) | **alert** |
| +2 s | `msedge.exe` connects to `203.0.113.45:443` | |

The live attack (`--attack`) starts 2 minutes before the run. The historic copy in the baseline is on `wks-fin-02` (`s.kowalski`), two days ago at 10:47 UTC.

### Expected results after `--attack`

**One alert** on `wks-hr-01` with `user.name: l.nguyen`, `process.name: msedge.exe` and `dns.question.name: malware.wicar.org`.

**One case**, titled **Known malicious domain malware.wicar.org looked up on wks-hr-01**, with:

| Tab | Content |
|---|---|
| Description | Host, user, process, resolved address, rule and the VirusTotal verdict |
| Alerts | The alert |
| Observables | `malware.wicar.org` (Domain) |
| Activity | The VirusTotal report: engine counts, reputation, community votes, last analysis date, registrar, creation date, tags and a link to the full report |

The severity is **High** if 3 or more engines flag the domain as malicious. The exact numbers depend on VirusTotal on the day you run it.

**One workflow execution** in **Workflows → Chapter 16 - VirusTotal Domain Enrichment → Executions**. Open it to see the input and output of every step, including the raw VirusTotal response.

---

## Why the baseline is quiet

None of the normal lookups are for the domain in the rule query:

| Benign activity | Domains | Matches the rule? |
|---|---|---|
| Chrome, Edge, Outlook and Teams on all four workstations (business hours) | `www.google.com`, `outlook.office365.com`, `teams.microsoft.com`, `corp-my.sharepoint.com` and others | No |
| Windows services (around the clock) | `settings-win.data.microsoft.com`, `ctldl.windowsupdate.com`, `wdcp.microsoft.com` | No |
| IT admin (`wks-it-01`) checks domains by hand on VirusTotal | `www.virustotal.com` | No |

The last row is a useful lesson. Looking a domain up on VirusTotal is not the same as visiting it. The rule matches the domain the host resolved, not domains mentioned anywhere else.

---

## What gets created

### Data streams

| Data stream | Content |
|---|---|
| `logs-endpoint.events.process-ch16workflow` | Process starts from four Windows workstations (Elastic Defend format) |
| `logs-endpoint.events.network-ch16workflow` | DNS lookups (`lookup_requested`, `lookup_result`) and outbound connections (`connection_attempted`) |

### Index templates

| Template | Purpose |
|---|---|
| `ch16workflow@custom` | Component template that pins the field types the rule and workflow depend on |
| `logs-endpoint.events-ch16workflow` | Index template for both data streams (`logs-endpoint.events.*-ch16workflow`) |

The index template is built from the built-in `logs@mappings`, `logs@settings` and `ecs@mappings` component templates plus the custom one. It has priority 500 and only matches this namespace, so an existing Elastic Defend integration is not affected.

### Created in Kibana by you and the workflow

| Object | Created by |
|---|---|
| Rule **Chapter 16 - DNS Lookup of Known Malicious Domain** | You |
| Workflow **Chapter 16 - VirusTotal Domain Enrichment** | You |
| Cases tagged `Chapter 16`, `workflow`, `virustotal` and `virustotal:<verdict>` | The workflow, one per run |

### Hosts and users

| Name | Address | User | Role |
|---|---|---|---|
| `wks-fin-01` | `10.10.20.21` | `a.patel` | Finance workstation |
| `wks-fin-02` | `10.10.20.22` | `s.kowalski` | Finance workstation. **Historic attack** |
| `wks-hr-01` | `10.10.30.31` | `l.nguyen` | HR workstation. **Live attack** |
| `wks-it-01` | `10.10.40.41` | `r.okafor` | IT admin workstation |
| Internet services | `192.0.2.0/24`, `198.51.100.0/24` | | Microsoft 365, Google, VirusTotal and other normal destinations |
| `malware.wicar.org` (fictional address) | `203.0.113.45` | | The known malicious domain |

The workstations have the same names, users and `host.id` values as in Chapter 15 and the other Chapter 16 labs. Business hours are 08:00–18:00 UTC, Monday to Friday. Internet addresses come from the IANA documentation ranges, so the data never contains a real public address.

---

## Notes

- **Keep the API key out of the YAML.** The lab stores the key in `consts` to keep the YAML short, but anyone who can read the workflow can read the key. For production, create an **HTTP** connector (**Stack Management → Connectors**) with the base URL `https://www.virustotal.com/api/v3` and an encrypted `x-apikey` header. Then replace `url` in the `get_domain_report` step with `connector-id: <your-connector-id>` (at step level) and `path: "/domains/{{ variables.domain }}"`. The key is then encrypted, and you can change it without editing the workflow.
- **The VirusTotal connector.** Kibana also has a built-in **VirusTotal** connector with ready-made workflow steps such as `virustotal.scanFileHash` and `virustotal.getIpReport`. Domain lookups were added to it after the first release. Check which steps your version offers by typing `virustotal.` in a step's `type` in the workflow editor. This lab uses the plain `http` step because it works the same way in every version, and it shows how to call any API.
- **One case per alert.** The workflow opens a new case on every run. If you run it from an alert that already has a case, you get a second case. A good follow-on exercise is to add a `cases.getCasesByAlertId` step first, and add the comment to the existing case if there is one.
- **Rate limits.** The free VirusTotal API allows 4 lookups a minute. If you select many alerts and run the workflow on all of them, some lookups will be rate limited. The step retries with a growing delay, and if it still fails the case is opened with the verdict `unknown` and the error in the comment.
- **Entity analytics.** These alerts count towards the risk score of `wks-hr-01` and `l.nguyen`. If you run the entity analytics lab afterwards, close these alerts first to match its README.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| No alert after `--attack` | The rule must be enabled **before** the attack events age out (about 7 minutes). Run `--attack` again. |
| Alert, but no case | The workflow is not attached to the rule (**Actions → Workflows**), or it is disabled. Check **Workflows → Executions**: if there is no execution, the rule did not start it. |
| Execution failed at `create_case` | The user who last saved the rule needs **All** for **Security → Cases**. Save the rule again as a user who has it. |
| Case verdict is `unknown` | The VirusTotal lookup failed. The comment shows the error. A `401` means the API key is wrong or still the placeholder; a `429` means the rate limit was reached; a `404` means VirusTotal has no report for the domain. |
| Case verdict is `clean` | VirusTotal has no malicious detections for the domain today. Check the report on the VirusTotal website, or lower `malicious_threshold`. |
| **Run workflow** is missing from **Take action** | Workflows need Kibana 9.4 or later and **Analytics → Workflows** privileges. Only enabled workflows are listed. |
| Rule preview shows nothing | Check the index pattern is `logs-endpoint.events.network-*` and the preview time range covers two days ago. If you changed `malicious_domain`, change the rule query to match. |
| Bulk errors during indexing | The first error is printed. Usually a permissions problem: the user needs `create_doc` on `logs-endpoint.events.process-ch16workflow` and `logs-endpoint.events.network-ch16workflow`. |
| `Permission denied` from `pip install` | The `.venv` folder was created with `sudo`. Remove it with `sudo rm -rf .venv`, then recreate it without `sudo`. |

---

## Cleanup

From Kibana Dev Tools:

```
DELETE _data_stream/logs-endpoint.events.process-ch16workflow
DELETE _data_stream/logs-endpoint.events.network-ch16workflow
DELETE _index_template/logs-endpoint.events-ch16workflow
DELETE _component_template/ch16workflow@custom
DELETE ch16-domain-blocklist
DELETE kbn:/api/detection_engine/rules?rule_id=c16-query-known-malicious-domain
```

Then delete the cases from **Security → Cases** (filter on the `virustotal` tag), and the workflow from the **Workflows** page.
