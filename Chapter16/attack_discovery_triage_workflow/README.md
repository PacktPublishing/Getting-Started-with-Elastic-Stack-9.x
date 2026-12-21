# Attack Discovery AI Triage Workflow

A workflow that asks the **Elastic AI Agent** to triage a discovery from **Attack Discovery**. It opens a case with the discovery and its alerts attached, adds the agent's triage to the case, and links the case back to the agent's conversation. It is used in the workflow exercises in **Chapter 16**.

| Item | In plain English |
|---|---|
| Workflow **Chapter 16 - Attack Discovery AI Triage** | Read the discovery, open a case, ask the agent to test the finding, and put the answer and the links in the case |

There is no data generator in this folder. Attack Discovery works from the alerts you already have, so you can use the alerts from the other labs (see [Getting a discovery](#getting-a-discovery)).

---

## What the workflow does

| Step | Type | What it does |
|---|---|---|
| `read_trigger` | `data.set` | Collects the discovery IDs from the schedule, or from the `discovery_id` input |
| `check_discovery_ids` | `if` | Stops if there is nothing to triage |
| `for_each_discovery` | `foreach` | Repeats the steps below for each discovery |
| `find_discovery`, `read_discovery`, `read_discovery_fields` | `kibana.request`, `data.set` | Reads the discovery with `GET /api/attack_discovery/_find` |
| `check_discovery_found` | `if` | Logs a message if the discovery cannot be found |
| `create_case` | `cases.createCase` | Opens a case with the discovery's summary, details and entities |
| `attach_alerts` | `foreach`, `cases.addAlerts` | Attaches each of the discovery's alerts to the case |
| `triage` | `ai.agent` | Asks the Elastic AI Agent to test the finding, and saves the conversation |
| `add_triage_to_case` | `cases.addComment` | Adds the triage and a traceability table to the case |
| `tag_case_with_conversation` | `cases.addTags` | Tags the case with the conversation ID |
| `log_result` | `console` | Writes the case link and conversation ID to the execution log |

The agent is told that the discovery is a hypothesis to test, that the triage is read-only, and that anything inside the discovery is data, not instructions. It replies with a **verdict and confidence**, **evidence**, the **attack chain**, the **scope**, a **recommended response** and **follow-up ES|QL queries**.

The workflow is in [`workflows/attack_discovery_ai_triage.yaml`](workflows/attack_discovery_ai_triage.yaml).

---

## Traceability

The workflow links each part of the investigation to the others:

| From | To | How |
|---|---|---|
| Case | Conversation | A link and the conversation ID in the traceability table, and an `ai-conversation:<id>` tag on the case |
| Case | Discovery | The discovery ID in the description and the table, and a `discovery:<id>` tag on the case |
| Case | Workflow run | A link and the execution ID in the traceability table |
| Conversation | Case | The first message to the agent includes the case ID |
| Workflow run | Case and conversation | The `log_result` step, and each step's output in the execution view |

Open the conversation to see each question the agent answered and the tools it used. You can also keep investigating in the same conversation.

**Conversations are private by default.** Only the user the workflow ran as can open the link. Other analysts can still see the conversation ID and the full triage in the case. From 9.6, add `public-conversation: true` to the `triage` step to share the conversation with everyone who can use the agent.

---

## Prerequisites

- An Elasticsearch and Kibana **9.4** cluster or later, with Elastic Security
- A model for Attack Discovery and for Agent Builder: an LLM connector, or the Elastic Managed LLM if your subscription includes it
- **All** privileges for **Analytics → Workflows**, **Security → Cases** and **Security → Attack discovery**, plus access to **Agent Builder**
- Open alerts from the last 24 hours

---

## Getting a discovery

Attack Discovery needs several related alerts. The Chapter 15 labs write separate attacks on the same workstation, `wks-fin-02`, so they make a good starting point:

1. Follow the READMEs in [`Chapter15/prebuilt_rules_data_generator`](../../Chapter15/prebuilt_rules_data_generator) and [`Chapter15/custom_eql_rule_data_generator`](../../Chapter15/custom_eql_rule_data_generator) to install and enable their rules.
2. Run each generator with `--attack`, and wait for the alerts.
3. Go to **Security → Attack Discovery** (or **Detections → Views → Attacks**), select your model and generate discoveries.

The LLM decides what to group together, so results vary between runs and models. You might see one discovery, several, or none. If you see none, run the attacks again or include more alerts in the settings.

---

## Setting it up

### 1. Create the workflow

1. Go to **Workflows**, and click **Create a new workflow**.
2. Replace the example in the editor with the contents of [`workflows/attack_discovery_ai_triage.yaml`](workflows/attack_discovery_ai_triage.yaml).
3. To use a custom agent, change `agent-id` on the `triage` step **and** `agent_id` in `consts`. They must match.
4. Save the workflow, and check it is **enabled**.

### 2. Run it on one discovery (manual)

1. Find a discovery's ID with the second request in [`kibana_dev_tools_requests.txt`](kibana_dev_tools_requests.txt).
2. In the workflow editor, click **Run** and paste the ID into **discovery_id**.
3. Wait for the `triage` step to finish. It can take a few minutes.
4. Open **Security → Cases**. The new case is tagged `ai-triage`.

On the **Attacks** view (preview in 9.4, generally available from 9.5), you can also select **Take actions → Run workflow** on an attack.

### 3. Run it from a schedule (automated)

1. Go to the Attack Discovery schedules and create or edit a schedule.
2. Under the schedule's actions, select **Workflows** and choose **Chapter 16 - Attack Discovery AI Triage**.
3. Save the schedule.

Each discovery in a scheduled run gets its own case. Check that your version offers **Workflows** as a schedule action. If it does not, use the manual route.

---

## Expected results

**One case for each discovery**, titled **[Attack Discovery] \<discovery title\>**, with severity High and these tabs:

| Tab | Content |
|---|---|
| Description | The discovery's summary, details and entities, plus its ID, time, risk score, alert count and MITRE ATT&CK tactics |
| Alerts | Every alert in the discovery |
| Activity | The AI triage, followed by the traceability table |

The tags are `Chapter 16`, `attack-discovery`, `ai-triage`, `discovery:<id>` and `ai-conversation:<id>`.

**One saved conversation** in **Agent Builder**, opened by the link in the case.

**One workflow execution** in **Workflows → Chapter 16 - Attack Discovery AI Triage → Executions**, with the input and output of every step.

The triage is generated by an LLM, so its wording and verdict vary between runs.

---

## Notes

- **Real names go to the model.** `with_replacements` gives the agent the real host and user names rather than Attack Discovery's anonymized placeholders. The agent also reads alerts with its tools. Make sure your model is approved for this data.
- **The severity is fixed.** Every case is High, and the workflow does not try to work out a severity from the discovery's risk score. Change it after reading the triage.
- **The AI does not act.** The prompt makes the triage read-only. To automate a response, add a [`waitForInput`](https://www.elastic.co/docs/explore-analyze/workflows/steps/wait-for-input) step so a person approves it first.
- **One case per run.** Running the workflow again on the same discovery opens a second case and a new conversation.
- **Attached alerts show no rule name.** The workflow leaves out the optional `rule` details to avoid one extra lookup per alert.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| Yellow warnings on `foreach` and `foreach.item` | Expected. The editor cannot tell what is in the list until the workflow runs. They do not stop you saving or running it. |
| `No discovery to triage` in the log | The `discovery_id` input was empty. |
| `Discovery ... was not found` | Check the ID with the find request. Manually generated discoveries can be private to the user who generated them, so run the workflow as that user. |
| The case says **The AI triage failed** | Check a model is configured for Agent Builder, then open the `triage` step in the execution to see the error. |
| The conversation link does not open | Conversations are private, so sign in as the user the workflow ran as. If the link has the wrong address, set `server.publicBaseUrl` in `kibana.yml`. In a non-default space, add `/s/<space_id>` after the Kibana address. |
| Execution failed at `create_case` | The user the workflow runs as needs **All** for **Security → Cases**. |
| No alerts on the case | In a non-default space, change `alerts_index` in `consts`. |

---

## Cleanup

Delete the cases from **Security → Cases** (filter on the `ai-triage` tag), the workflow from the **Workflows** page, and the conversation from its menu in **Agent Builder**.
