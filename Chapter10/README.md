# Chapter 10: Processing, Transforming and Normalizing Data with Elastic

Logstash pipelines, Elasticsearch ingest pipelines, and sample data for the chapter's exercises. Logstash `.conf` files are run with `bin/logstash -f <file>`. The `.json` files are requests to paste into Kibana Dev Tools; the first line shows the request to use.

| Folder | Description |
| ------ | ----------- |
| `first-pipeline` | `hello-world.conf`, a minimal Logstash pipeline that reads from standard input |
| `processing-syslog` | A Logstash pipeline that parses Linux syslog messages, with sample `linux-system.log` |
| `processing-csv` | A Logstash pipeline that loads `chicago-taxi-data.csv` (a sample of the public Chicago taxi trips dataset) |
| `event-enrichment` | A Logstash pipeline that enriches firewall events with GeoIP and user details from `user-lookup.json`. Set the path to `user-lookup.json` in the `translate` filter. |
| `elasticsearch-ingest-pipeline` | An ingest pipeline that parses Nginx access logs and adds GeoIP data |
| `lab-exercises` | Example solutions for the end-of-chapter labs: a Logstash pipeline for HAProxy logs and an ingest pipeline for Windows IIS logs |
