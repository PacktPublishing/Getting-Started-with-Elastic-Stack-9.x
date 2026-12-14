# Prebuilt rule: Unusual Source IP for a User to Logon from

This is a **machine learning** rule. Most rules run a query and alert on every match. This rule has no query of its own. Instead it reads the results of a machine learning **anomaly detection job**, and alerts when the job scores something as unusual.

You do not create this rule: you install it from the **Add Elastic rules** page and then enable it. The details below are for reference. Kibana is the source of truth, and Elastic updates the rules and jobs from time to time.

## What it detects, in plain English

> Someone logged on as a user from a computer that user does not normally log on from.

People are creatures of habit. Most staff log on from the same one or two computers every day. If an attacker steals a password, they use it from their own computer, so the logon comes from an address the real user has never used. A query cannot catch this, because it does not know what is normal for each user. The machine learning job learns that for every user automatically.

The rule is **Low** severity (risk score 21) because there are innocent reasons for a new address: a new laptop, a hot desk, or someone travelling. On its own an alert means "take a look". It becomes serious when it appears with other alerts for the same user or host.

---

## The machine learning job

| Property | Value |
|---|---|
| Job ID | `auth_rare_source_ip_for_a_user_ea` |
| Module | Security: Authentication (`security_auth`) |
| Function | `rare` |
| By field | `source.ip` |
| Partition field | `user.name` |
| Bucket span | 15 minutes |
| Influencers | `source.ip`, `host.name`, `user.name`, `user.id`, `host.id`, `event.module` |
| Datafeed index pattern (module default) | `auditbeat-*,logs-*,filebeat-*,winlogbeat-*` |
| Source | [elastic/kibana: security_auth module](https://github.com/elastic/kibana/tree/main/x-pack/platform/plugins/shared/ml/server/models/data_recognizer/modules/security_auth) |

### Reading the job

| Setting | Meaning |
|---|---|
| `partition_field_name: user.name` | Build a **separate model for every user**. What is normal for one user says nothing about another |
| `by_field_name: source.ip` | Within each user's model, keep track of every source address |
| `function: rare` | Score an address highly when it has hardly ever been seen for that user |
| `bucket_span: 15m` | Process the data in 15-minute blocks. A result is only written when a block has finished |
| Influencers | Fields saved with each result, to help you see what contributed to it |

### The datafeed

The datafeed decides which documents the job reads:

```json
"filter": [
  { "term": { "event.category": "authentication" } },
  { "term": { "event.outcome": "success" } }
],
"must_not": { "terms": { "process.name": ["elastic-agent.exe", "filebeat.exe", "..."] } }
```

| Clause | Meaning |
|---|---|
| `event.category: authentication` | Only logon events |
| `event.outcome: success` | Only logons that worked. Failed logons are a different job |
| `must_not … process.name` | Ignore logons made by Elastic's own agents |

---

## Rule details

| Property | Value |
|---|---|
| Name | Unusual Source IP for a User to Logon from |
| Rule ID | `d4b73fa0-9d43-465e-b8bf-50230da6718b` |
| Type | Machine Learning |
| Machine learning job | `auth_rare_source_ip_for_a_user_ea` |
| Anomaly score threshold | 75 |
| Severity / risk score | Low / 21 |
| Runs every | 15 minutes |
| Look-back | 30 minutes (`from: now-30m`) |
| MITRE ATT&CK | Initial Access (TA0001), Valid Accounts (T1078); Remote Services (T1021) |
| Source | [elastic/detection-rules](https://github.com/elastic/detection-rules/blob/main/rules/ml/initial_access_ml_auth_rare_source_ip_for_a_user.toml) |

Every 15 minutes the rule looks for anomaly results from the job, from the last 30 minutes, with a score of **75 or more**. It creates one alert for each one.

### The anomaly score

The job gives each result a **record score** from 0 to 100. The score is relative: the job compares each result with everything else it has seen, so the most unusual results score highest. Results are shown in the Anomaly Explorer with these colours:

| Score | Colour | Meaning |
|---|---|---|
| 0–24 | Blue | Warning |
| 25–49 | Yellow | Minor |
| 50–74 | Orange | Major |
| 75–100 | Red | Critical: **the rule alerts** |

---

## How the generator triggers it

For 60 days, `a.patel` logs on to the file server `srv-file-01` only from `10.10.20.21` (`wks-fin-01`, in business hours) and `10.10.70.21` (a virtual desktop, around the clock). The job's model for `a.patel` therefore holds two addresses.

The attacker then logs on to `srv-file-01` as `a.patel` from `10.10.20.22` (`wks-fin-02`). In `a.patel`'s model that address has never been seen, so the job scores it as rare.

### Why the baseline does not trigger it

| Benign activity | Why no anomaly |
|---|---|
| `s.kowalski` logs on from `10.10.20.22` every day | The address is common **in `s.kowalski`'s model**. Each user has a separate model, so this does not make the address normal for `a.patel` |
| `l.nguyen` mistypes the password a couple of times a week | Failed logons are removed by the datafeed (`event.outcome: success`), so the job never sees them |
| No logons at night or at weekends | The `rare` function looks at *which* address is used, not *when*. Quiet periods are not unusual (a different job, **Unusual Hour for a User to Logon**, looks at time of day) |

---

## Machine learning rules and time

A query rule can be tested on old data. A machine learning rule cannot easily, because:

1. **The job must learn first.** With no history, everything is new and nothing is unusual. The baseline gives the job 60 days of history. It has to be this long because a new address is scored by its share of the user's occupied buckets, and a score of 75 needs a share of about 1 in 2,000 or less.
2. **The job reads data in order, once.** It moves forwards through time and does not go back. If you regenerate the baseline, you must reset the job.
3. **Results arrive late.** A result is written only after its 15-minute bucket has finished, plus the datafeed's delay of a minute or two. The rule then runs every 15 minutes. Allow up to about 35 minutes between an event and its alert.
4. **The datafeed has a query delay.** In real time the datafeed searches up to *now minus 60–120 seconds*, to give data time to arrive. An event that arrives with an older timestamp than the point the datafeed has already reached is skipped. This is why the generator's live attack is timestamped within the last minute.
