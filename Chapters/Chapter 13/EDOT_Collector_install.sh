# Chapter 13 – EDOT Collector example (tested with 9.4.2)
#
# Kibana generates these commands for you: Observability > Add data > Host >
# OpenTelemetry: Logs & Metrics. Kibana's version fills in your Elasticsearch
# endpoint and an API key, and may offer a newer 9.4.x patch version.
# Replace <your_api_key> below with the key Kibana shows, and <elasticsearch_host> with
# the IP address of your Elasticsearch node (the Docker host's IP address if
# you run the cluster in Docker).
#
# TLS: copy the cluster's CA certificate (/etc/elasticsearch/certs/http_ca.crt,
# or in Docker: docker cp es01:/usr/share/elasticsearch/config/certs/http_ca.crt .)
# to this host and set ca_file to its path. The Collector then verifies the
# cluster's certificate. Don't use insecure or insecure_skip_verify. In Docker,
# Elasticsearch's certificate doesn't include the Docker host's IP address, so
# also set server_name_override: localhost.

arch=$(if [[ $(uname -m) == "arm" || $(uname -m) == "aarch64" ]]; then echo "arm64"; else echo $(uname -m); fi)

curl --output elastic-distro-9.4.2-linux-$arch.tar.gz --url https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.4.2-linux-$arch.tar.gz --proto '=https' --tlsv1.2 -fL && mkdir -p elastic-distro-9.4.2-linux-$arch && tar -xvf elastic-distro-9.4.2-linux-$arch.tar.gz -C "elastic-distro-9.4.2-linux-$arch" --strip-components=1 && cd elastic-distro-9.4.2-linux-$arch

rm ./otel.yml && cp ./otel_samples/platformlogs_hostmetrics.yml ./otel.yml && mkdir -p ./data/otelcol && sed -i 's#\${env:STORAGE_DIR}#'"$PWD"/data/otelcol'#g' ./otel.yml && sed -i 's#\${env:ELASTIC_ENDPOINT}#https://<elasticsearch_host>:9200#g' ./otel.yml && sed -i 's/\${env:ELASTIC_API_KEY}/<your_api_key>/g' ./otel.yml

# Then replace the exporters section of otel.yml with the following:
#
# exporters:
#   # Exporter to send logs and metrics to Elasticsearch
#   elasticsearch/ecs:
#     endpoints: ["https://<elasticsearch_host>:9200"]
#     api_key: <your_api_key>
#     mapping:
#       mode: ecs
#     tls:
#       ca_file: "/path/to/elastic-ca.crt"
#       # Cluster in Docker? Also add: server_name_override: localhost
#   elasticsearch/otel:
#     endpoints: [ "https://<elasticsearch_host>:9200" ]
#     api_key: <your_api_key>
#     mapping:
#       mode: otel
#     tls:
#       ca_file: "/path/to/elastic-ca.crt"
#       # Cluster in Docker? Also add: server_name_override: localhost
#
# Start the Collector:
#   sudo ./otelcol --config otel.yml
