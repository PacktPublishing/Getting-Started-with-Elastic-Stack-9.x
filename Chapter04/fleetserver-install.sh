curl -L -O https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.2.0-linux-x86_64.tar.gz
tar xzvf elastic-agent-9.2.0-linux-x86_64.tar.gz
cd elastic-agent-9.2.0-linux-x86_64
sudo ./elastic-agent install --fleet-server-es=https://<elasticsearch_host>:9200 --fleet-server-service-token=<your_service_token>  --fleet-server-policy=fleet-server-policy --fleet-server-es-ca-trusted-fingerprint=<ca_fingerprint>  --fleet-server-port=8220 --install-servers
