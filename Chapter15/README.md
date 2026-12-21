# Chapter 15: Security Threat Detection and Response using the Elastic Stack

Sample data generators for testing detection rules. Each needs Python 3.10 or later and has its own README with setup steps. Each `rules` folder holds the rule definition and the Kibana Dev Tools requests to create it.

| Folder | Description |
| ------ | ----------- |
| [`prebuilt_rules_data_generator`](prebuilt_rules_data_generator) | Triggers the prebuilt **User Account Creation** and **Linux User Account Creation** rules |
| [`custom_query_rule_data_generator`](custom_query_rule_data_generator) | Triggers a custom query (KQL) rule for SSH logins as root |
| [`custom_esql_rule_data_generator`](custom_esql_rule_data_generator) | Triggers a custom ES\|QL rule for a burst of discovery commands on a host |
| [`custom_eql_rule_data_generator`](custom_eql_rule_data_generator) | Triggers a custom EQL sequence rule for an Office application that spawns a shell which connects externally |
