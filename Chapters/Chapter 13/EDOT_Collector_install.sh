arch=$(if [[ $(uname -m) == "arm" || $(uname -m) == "aarch64" ]]; then echo "arm64"; else echo $(uname -m); fi)

curl --output elastic-distro-9.1.3-linux-$arch.tar.gz --url https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.1.3-linux-$arch.tar.gz --proto '=https' --tlsv1.2 -fL && mkdir -p elastic-distro-9.1.3-linux-$arch && tar -xvf elastic-distro-9.1.3-linux-$arch.tar.gz -C "elastic-distro-9.1.3-linux-$arch" --strip-components=1 && cd elastic-distro-9.1.3-linux-$arch

rm ./otel.yml && cp ./otel_samples/platformlogs_hostmetrics.yml ./otel.yml && mkdir -p ./data/otelcol && sed -i 's#\${env:STORAGE_DIR}#'"$PWD"/data/otelcol'#g' ./otel.yml && sed -i 's#\${env:ELASTIC_ENDPOINT}#https://172.16.0.4:9200#g' ./otel.yml && sed -i 's/\${env:ELASTIC_API_KEY}/TTNqd3o1NEJlM1pocXlMSjZxR1Y6WGxLR3VGcDFFb1QzTEQycWJLaHVwdw==/g' ./otel.yml


exporters:
  # Exporter to send logs and metrics to Elasticsearch
  elasticsearch/ecs:
    endpoints: ["https://172.16.0.4:9200"]
    api_key: TTNqd3o1NEJlM1pocXlMSjZxR1Y6WGxLR3VGcDFFb1QzTEQycWJLaHVwdw==
    mapping:
      mode: ecs
    tls:
      insecure: true
      insecure_skip_verify: true
  elasticsearch/otel:
    endpoints: [ "https://172.16.0.4:9200" ]
    api_key: TTNqd3o1NEJlM1pocXlMSjZxR1Y6WGxLR3VGcDFFb1QzTEQycWJLaHVwdw==
    mapping:
      mode: otel
    tls:
      insecure: true
      insecure_skip_verify: true