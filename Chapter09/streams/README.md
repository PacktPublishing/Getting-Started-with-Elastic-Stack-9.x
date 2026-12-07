# Streams log generator

`generate_postgres_logs.py` generates synthetic PostgreSQL log events in ECS format and sends them to the `logs.ecs` stream, for the Streams exercise in Chapter 9.

1. Edit the `CONFIG` block at the top of the script: set `es_url` (line 34) to your Elasticsearch address and `api_key` (line 38) to an API key from **Stack Management ➜ API keys**.

2. Install the requirements in a virtual environment. On Ubuntu 24.04, `pip install` outside a virtual environment is blocked, and the `python` command only exists inside one.

   ```bash
   sudo apt-get install -y python3-venv
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

3. Run the script:

   ```bash
   python generate_postgres_logs.py
   ```

   It sends events continuously. Press Ctrl+C to stop.
