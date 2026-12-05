# Chapter 9: Unlocking Data Sources: A Guide to Elastic's Ingestion Tools

| Folder | Description |
| ------ | ----------- |
| [`sample-app`](sample-app) | A small inventory store (Nginx, Flask, and MySQL) that you deploy on a Linux VM and collect data from. Chapters 10, 13, and 14 reuse it. See its README for setup steps. |
| [`streams`](streams) | `generate_postgres_logs.py` generates PostgreSQL log events for the Streams exercise. Set `es_url` and `api_key` in the `CONFIG` block, install the requirements with `pip install -r requirements.txt`, and run the script. |
