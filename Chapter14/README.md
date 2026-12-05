# Chapter 14: Accelerate Root Cause Analysis using Generative AI, AIOps and Machine Learning

The data generators need Python 3.8 or later. Each has its own README with setup steps.

| Folder | Description |
| ------ | ----------- |
| [`anomaly_detection_data_generator`](anomaly_detection_data_generator) | Generates two weeks of system metrics with embedded anomalies for the machine learning exercises, plus a live feeder |
| [`log_rate_analysis_data_generator`](log_rate_analysis_data_generator) | Generates two weeks of Nginx access logs for the Log Rate Analysis exercises |
| `workflows` | `ml-alert-analysis.yaml`, a workflow that creates a case when related ML anomalies fire on the same host |
| `ai_sre_agent` | `ml-alert-analysis-ai-agent.yaml`, the same workflow extended with an AI agent triage step, and `high_cpu_issue.json`, a known-issue document for the `known_issues` index |
