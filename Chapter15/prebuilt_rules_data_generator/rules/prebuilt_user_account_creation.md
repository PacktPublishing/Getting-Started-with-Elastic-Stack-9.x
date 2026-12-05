# Prebuilt rules: User Account Creation (Windows and Linux)

Elastic ships two prebuilt rules that detect the same thing on different operating systems:

| Rule | Operating system | Data it reads |
|---|---|---|
| **User Account Creation** | Windows | Process start events (Elastic Defend, Sysmon, Windows Security logs…) |
| **Linux User Account Creation** | Linux | `/var/log/auth.log` events (System integration) |

You do not create these rules: you install them from the **Add Elastic rules** page and then enable them. The details below are for reference. Kibana is the source of truth, and Elastic updates the rules from time to time.

## What they detect, in plain English

> Someone created a new user account.

Attackers who break into a computer often create their own user account. If the original way in is discovered and closed (for example, the malicious email is deleted or the stolen password is reset), they can still sign in with the account they created. This is called a **backdoor account**.

In this chapter's attack, the attacker creates a backdoor account called `support_admin` on the Windows workstation. They then sign in to the Linux web server and create an account with the same name there. Each rule catches the attacker on its own operating system.

Both rules are **Low** severity (risk score 21) because administrators create accounts as part of their normal job. On its own an alert means "take a look". It becomes serious when it appears next to other alerts on the same host, which is what happens in this chapter's attack.

---

## Windows: User Account Creation

On Windows the quickest way to create an account is the `net` command:

```
net user support_admin Winter2026! /add
```

This reads as: *"net user, create the user `support_admin` with the password `Winter2026!`."* The rule looks for exactly this command.

### Rule details

| Property | Value |
|---|---|
| Name | User Account Creation |
| Rule ID | `1aa9181a-492b-4c01-8b16-fa0735786b2b` |
| Type | Event Correlation (EQL) |
| Severity / risk score | Low / 21 |
| Runs every | 5 minutes |
| Additional look-back | 4 minutes (`from: now-9m`) |
| Timestamp override | `event.ingested` |
| MITRE ATT&CK | Persistence (TA0003), Create Account (T1136) |
| Source | [elastic/detection-rules](https://github.com/elastic/detection-rules/blob/main/rules/windows/persistence_user_account_creation.toml) |

### Index patterns

The rule searches several data sources. The generator writes to the one marked ★.

```
endgame-*
logs-crowdstrike.fdr*
logs-endpoint.events.process-*          ★ logs-endpoint.events.process-ch15prebuilt
logs-m365_defender.event-*
logs-sentinel_one_cloud_funnel.*
logs-system.security*
logs-windows.forwarded*
logs-windows.sysmon_operational-*
winlogbeat-*
```

### Query

```eql
process where host.os.type == "windows" and event.type == "start" and
  (process.name : ("net.exe", "net1.exe") and not process.parent.name : "net.exe") and
  (process.args : "user" and process.args : ("/ad", "/add"))
```

### Reading the query

| Clause | Meaning |
|---|---|
| `process where` | Only look at events about programs (processes) |
| `host.os.type == "windows"` | Only Windows computers |
| `event.type == "start"` | Only when a program starts |
| `process.name : ("net.exe", "net1.exe")` | The program is `net` (Windows sometimes runs it as `net1`). The `:` operator ignores upper/lower case |
| `not process.parent.name : "net.exe"` | `net.exe` starts `net1.exe` behind the scenes. This line stops the rule alerting twice for the same command |
| `process.args : "user"` | The command includes the word `user` |
| `process.args : ("/ad", "/add")` | …and the switch `/add` (or its short form `/ad`) |

### How the generator triggers it

`generate_prebuilt_rules_data.py` opens a command prompt (`cmd.exe`) on `wks-fin-02` and runs:

```
"C:\Windows\System32\net.exe" user support_admin Winter2026! /add
```

`process.args` is `["C:\Windows\System32\net.exe", "user", "support_admin", "Winter2026!", "/add"]`. It contains both `user` and `/add`, so the rule matches.

### Why the baseline does not trigger it

The IT admin on `wks-it-01` regularly looks up colleagues' accounts:

```
"C:\Windows\System32\net.exe" user a.patel /domain
```

This is the same program and includes `user`, but there is no `/add`. The admin is reading account details, not creating an account, so no alert is raised.

---

## Linux: Linux User Account Creation

On Linux, accounts are created with the `useradd` command, usually run with `sudo`:

```
sudo useradd -m -s /bin/bash support_admin
```

`useradd` writes a line to the system's authentication log, `/var/log/auth.log`:

```
useradd[48211]: new user: name=support_admin, UID=1002, GID=1002, home=/home/support_admin, shell=/bin/bash
```

Elastic's **System** integration reads this log and labels the line as an identity-management event (`event.category: iam`) of type *user* and *creation*. The rule looks for exactly those labels.

### Rule details

| Property | Value |
|---|---|
| Name | Linux User Account Creation |
| Rule ID | `edfd5ca9-9d6c-44d9-b615-1e56b920219c` |
| Type | Event Correlation (EQL) |
| Severity / risk score | Low / 21 |
| Runs every | 5 minutes |
| Additional look-back | 4 minutes (`from: now-9m`) |
| Timestamp override | `event.ingested` |
| MITRE ATT&CK | Persistence (TA0003), Create Account (T1136) |
| Source | [elastic/detection-rules](https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_linux_user_account_creation.toml) |

### Index patterns

```
filebeat-*
logs-system.auth-*                      ★ logs-system.auth-ch15prebuilt
```

### Query

```eql
iam where host.os.type == "linux" and event.type == "user" and event.type == "creation" and event.outcome == "success"
and user.name != null
```

### Reading the query

| Clause | Meaning |
|---|---|
| `iam where` | Only look at identity and access management events: accounts, groups, passwords |
| `host.os.type == "linux"` | Only Linux computers |
| `event.type == "user"` | The event is about a *user* account… |
| `event.type == "creation"` | …and something was *created*. `event.type` holds a list (`["user", "creation"]`), and each check matches if the value is anywhere in the list |
| `event.outcome == "success"` | The account was actually created, not just attempted |
| `user.name != null` | The event names an account |

### How the generator triggers it

After creating the Windows account, the same command prompt runs `ssh.exe` and signs in to `srv-web-01` as `deploy`, using a stolen password. The generator writes four events to `logs-system.auth-ch15prebuilt`:

| Event | `event.category` | `event.type` | Matches? |
|---|---|---|---|
| `Accepted password for deploy from 10.10.20.22` | authentication, session | info | No |
| `deploy : … COMMAND=/usr/sbin/useradd -m -s /bin/bash support_admin` | process | start | No |
| `new group: name=support_admin, GID=1002` | iam | group, creation | No: a *group*, not a user |
| `new user: name=support_admin, UID=1002, …` | iam | **user, creation** | **Yes** |

### Why the baseline does not trigger it

The IT admin signs in to `srv-web-01` most working days and runs `sudo` commands. Two one-off events in the week look like account creation but are not:

| Day | Event | `event.type` | Why no alert |
|---|---|---|---|
| 2 | `sudo groupadd webadmins` → `new group: name=webadmins` | group, creation | Something was created, but it is a group, not a user |
| 4 | `sudo passwd deploy` → `password changed for deploy` | change | It is about a user, but it is a change, not a creation |

This shows readers why the rule checks for **both** `user` and `creation`.

### A note on `user.name` and the System integration

The rule requires `user.name`. Older versions of the System integration stored the new account's name in `user.name`. Current versions store it in `user.target.name` instead, which follows ECS more closely because the new account is the *target* of the action. The generator fills in **both fields** so the rule fires.

On a real cluster with a recent System integration, check what your data contains before relying on this rule. You can do this in Discover with `event.action : "user-created"`. If `user.name` is empty, the rule will not match. Duplicating the rule and changing the last line to `user.target.name != null` fixes it, and makes a good exercise in customising a prebuilt rule.

---

## Other prebuilt rules the chapter data may trigger

If you install and enable more prebuilt rules than these two, data from the other Chapter 15 scripts can raise additional alerts. For example, `generate_custom_eql_rule_data.py` (`WINWORD.EXE` starting `powershell.exe`) also triggers **Suspicious MS Office Child Process**. This is expected, and is a useful talking point about overlapping coverage.
