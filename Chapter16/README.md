# Chapter 16: Advanced Detections and Agentic SOC Operations

Sample data generators and Elastic Workflows for the chapter's exercises. Each generator needs Python 3.10 or later and has its own README with setup steps. Each `rules` folder holds the rule definition and the Kibana Dev Tools requests to create it.

| Folder | Description |
| ------ | ----------- |
| [`indicator_match_rule_data_generator`](indicator_match_rule_data_generator) | Triggers an indicator match rule that compares TLS JA3 fingerprints with abuse.ch threat intelligence |
| [`machine_learning_rule_data_generator`](machine_learning_rule_data_generator) | Triggers the prebuilt machine learning rule **Unusual Source IP for a User to Logon from** |
| [`workflow_response_action_data_generator`](workflow_response_action_data_generator) | Triggers a custom query rule for a lookup of a known malicious domain, with workflows that enrich the alert from VirusTotal, with and without a human approval step |
| [`entity_analytics_data_generator`](entity_analytics_data_generator) | Generates the activity and alerts for entity risk scoring and Attack Discovery |
| [`attack_discovery_triage_workflow`](attack_discovery_triage_workflow) | A workflow that triages an attack discovery with an AI agent and opens a case |

The VirusTotal workflows hold the API key as a workflow constant to keep the lab simple. Anyone who can open the workflow can read the key, so don't use this approach in production.
