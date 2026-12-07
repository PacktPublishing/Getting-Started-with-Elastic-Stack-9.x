# Chapter 10: Processing, Transforming and Normalizing Data with Elastic

Logstash pipelines, Elasticsearch ingest pipelines, and sample data for the chapter's exercises.

Run a Logstash pipeline from your Logstash folder with `bin/logstash -f <your_path_to>/<pipeline>.conf`, feeding sample data on standard input where the chapter does (for example, `< linux-system.log`). Replace `<your_path_to>` in the pipelines with the absolute path to this folder on your Logstash host. The pipelines that send to Elasticsearch need your cluster address, the `elastic` password in the `ELASTIC_PASSWORD` environment variable (Logstash reads `${ELASTIC_PASSWORD}`), and the cluster's CA certificate (`/etc/elasticsearch/certs/http_ca.crt` on an Elasticsearch node).

The ingest pipeline `.json` files are Dev Tools requests: the first line shows the request to type, and the rest is the body to paste below it.

| Folder | Description |
| ------ | ----------- |
| `first-pipeline` | `helloworld-pipeline.conf`, a minimal pipeline that reads from standard input |
| `processing-csv` | `logstash-taxi.conf`, which loads `chicago-taxi-data.csv` (1,000 rows of the public Chicago taxi trips dataset) into Elasticsearch |
| `processing-syslog` | `logstash-syslog.conf`, which parses the Linux syslog messages in `linux-system.log` |
| `event-enrichment` | `logstash-firewall-enrichment.conf`, which enriches the firewall events in `firewall.log` with GeoIP and user details from `user-lookup.json` |
| `elasticsearch-ingest-pipeline` | The `nginx-log-processing` ingest pipeline, and the Dev Tools requests to create an index that uses it and send it events |
| `language-client` | `search_songs.py`, the Python client example, which searches the `songs` index from Chapter 5 |
| `lab-exercises` | Example solutions for labs 2 and 3: a Logstash pipeline for HAProxy logs and an ingest pipeline for Windows IIS logs |
