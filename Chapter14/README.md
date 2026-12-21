# Chapter 14: Accelerate Root Cause Analysis using Generative AI, AIOps and Machine Learning

The data generators need Python 3.10 or later. Each has its own README with setup steps.

| Folder | Description |
| ------ | ----------- |
| [`anomaly_detection_data_generator`](anomaly_detection_data_generator) | `generate_metrics.py` generates 30 days of system metrics with embedded anomalies for the machine learning exercises; `live_metrics_feeder.py` sends live metrics that trigger a CPU anomaly |
| [`log_rate_analysis_data_generator`](log_rate_analysis_data_generator) | `generate_logs.py` generates 14 days of Nginx access logs for the Log Rate Analysis exercises |
| `workflows` | `ml-alert-analysis.yaml`, the workflow that creates a case when related ML anomalies fire on the same host |
| `ai_sre_agent` | `ml-alert-analysis-ai-agent.yaml`, the same workflow extended with an AI agent triage step, and `high_cpu_issue.json`, a known-issue document |

Before you use either workflow, set `kibana_url` under `consts` to your Kibana address, so that the link in the case opens your Anomaly Explorer.

To load the known-issue document, run this in Dev Tools, pasting the contents of `high_cpu_issue.json` as the body:

```
POST known_issues/_doc
```
