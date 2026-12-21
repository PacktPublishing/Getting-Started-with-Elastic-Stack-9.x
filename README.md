# Getting Started with Elastic Stack 9.x, Second Edition

This is the code repository for *Getting Started with Elastic Stack 9.x, Second Edition*, published by Packt.

## What is this book about?

Elasticsearch has been at the heart of search experiences for over a decade. As the platform has grown, Observability and Security solutions have been built on the same core, and the built-in vector database and AI capabilities now power context-rich experiences with Large Language Models (LLMs).

This book gives you the confidence to use the Elastic Stack to solve your own data challenges. The early chapters cover the fundamentals for those who are new to the platform. The later chapters cover the defining capabilities of the 9.x series, Agent Builder and Workflows, and how AI-driven features apply across Search, Observability, and Security. Hands-on lab exercises throughout the book build on a single lab environment that you create in Chapter 2.

This book covers the following topics:
* Deploying, configuring, and securing an Elastic cluster
* Exploring, analyzing, and administering data in Kibana
* Structuring indices and managing data over time with data tiers and lifecycle policies
* Alerting, automation with Elastic Workflows, and machine learning
* Ingesting and transforming data with Elastic Agent, Beats, Logstash, Streams, and ingest pipelines
* Building lexical, semantic, and hybrid search experiences, search interfaces, and AI agents
* Observing applications and infrastructure with OpenTelemetry, and accelerating root cause analysis with AIOps
* Detecting and responding to security threats with SIEM, detection rules, and agentic SOC workflows
* Architecting the Elastic Stack for production

## Instructions and navigation

The code is organized into one folder per chapter, for example, [`Chapter09`](Chapter09). Links to the old `Chapters/Chapter N` folders still work: [`Chapters`](Chapters) points you to the new location. Only chapters with companion files have a folder. Each chapter folder has a README that describes its files.

Many files contain placeholders such as `<elasticsearch_host>`, `<your_api_key>`, or `<your_enrollment_token>`. Replace these with the values from your own lab environment before you use them. Never commit real credentials to a repository.

The code is licensed under the MIT License. A few files come from third parties and keep their own license or terms: see [NOTICES.md](NOTICES.md).

| Chapter | Title | Companion files |
| ------- | ----- | --------------- |
| 1 | Introduction to the Elastic Platform | — |
| 2 | Installing, Deploying, and Configuring Your Elastic Cluster | [Chapter02](Chapter02) |
| 3 | Protecting Your Data: Implementing Security in the Elastic Stack | [Chapter03](Chapter03) |
| 4 | Kibana Essentials: Data Exploration, Analytics and Administration | [Chapter04](Chapter04) |
| 5 | Structuring and Organizing Your Elasticsearch Indices | [Chapter05](Chapter05) |
| 6 | Cost and Resilience: Managing Data Over Time | [Chapter06](Chapter06) |
| 7 | Manipulating and Alerting on Data with Elasticsearch | [Chapter07](Chapter07) |
| 8 | Running Machine Learning Jobs on Elasticsearch | [Chapter08](Chapter08) |
| 9 | Unlocking Data Sources: A Guide to Elastic's Ingestion Tools | [Chapter09](Chapter09) |
| 10 | Processing, Transforming and Normalizing Data with Elastic | [Chapter10](Chapter10) |
| 11 | Building Search Experiences | [Chapter11](Chapter11) |
| 12 | Building Search Interfaces and AI Agents | [Chapter12](Chapter12) |
| 13 | Observing Applications and Infrastructure | [Chapter13](Chapter13) |
| 14 | Accelerate Root Cause Analysis using Generative AI, AIOps and Machine Learning | [Chapter14](Chapter14) |
| 15 | Security Threat Detection and Response using the Elastic Stack | [Chapter15](Chapter15) |
| 16 | Advanced Detections and Agentic SOC Operations | [Chapter16](Chapter16) |
| 17 | Architecting the Elastic Stack | — |

## Following is what you need for this book

This book is for people with little to no experience with the Elastic Stack. Developers, engineers, and analysts can learn how to implement Search, Observability, and Security use cases. Architects and technical leads can learn how the platform's components work and where they fit in their environment.

You should be comfortable with the Linux command line and basic system administration, and understand JSON structures.

## Software and hardware list

The examples were tested on Elastic Stack 9.4.2. Later 9.x releases should work for most examples, but some UI elements, feature names, and output may differ.

| Software required | Chapters | OS required |
| ----------------- | -------- | ----------- |
| Elastic Stack 9.4.x (Elasticsearch, Kibana, Elastic Agent, Logstash) | 2–17 | Linux (Ubuntu 22.04 or 24.04 recommended) |
| Python 3.10+ | 9, 10, 14, 15, 16 | Linux, macOS, or Windows |
| Node.js 22+ | 12 | Linux, macOS, or Windows |
| An LLM connector (for example, OpenAI, Azure OpenAI, or Amazon Bedrock) | 12, 14, 16 | — |
| Azure subscription (optional, for the CSPM example) | 15 | — |
| Docker (optional: Docker lab, Eland, connectors, Open Crawler) | 2, 6, 8, 9 | Linux, macOS, or Windows |
| Terraform or OpenTofu (optional, IaC examples) | 2 | Linux, macOS, or Windows |

Many features in the book need a paid subscription. A 30-day trial, started from within Kibana, enables the Enterprise tier with all features. Each chapter calls out the subscription tier you need for its lab exercises.

## Errata

Report errata at [packt.com/submit-errata](http://www.packt.com/submit-errata). Corrections will be listed here.
