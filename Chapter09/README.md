# Chapter 9: Unlocking Data Sources: A Guide to Elastic's Ingestion Tools

| Folder | Description |
| ------ | ----------- |
| [`sample-app`](sample-app) | A small inventory store (Nginx, Flask, and MySQL) that you deploy on the chapter's Ubuntu VM and collect data from. Chapters 10, 13, and 14 reuse it. Its README covers setup, architecture, service management, and the MySQL connector settings. |
| [`streams`](streams) | `generate_postgres_logs.py`, which generates PostgreSQL log events for the Streams exercise. See its README. |
| `connector` | `config.yml` for the MySQL connector, as Kibana generates it, with `verify_certs: false` added for the lab |
| `open-crawler` | `crawl-config.yml` for crawling www.elastic.co with the Open Crawler |

Replace placeholders such as `<elasticsearch_host>` and `<connector_api_key>` with values from your own lab.
