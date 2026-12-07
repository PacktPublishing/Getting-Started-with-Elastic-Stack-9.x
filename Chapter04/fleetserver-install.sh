# Chapter 4 – Installing Elastic Agent as a Fleet Server (tested with 9.4.2)
#
# Kibana generates this command for you under Fleet > Add Fleet Server
# (Linux x86_64 archive option). Set the service token Kibana shows as a
# variable first:
#   export FLEET_SERVER_SERVICE_TOKEN='<fleet_server_service_token>'
# Replace 172.16.0.4 with your Elasticsearch host, and the fingerprint with
# your cluster's CA fingerprint (Kibana fills both in).
# --insecure is for this lab only, because it uses self-signed certificates.
curl -L -O https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.4.2-linux-x86_64.tar.gz
tar xzvf elastic-agent-9.4.2-linux-x86_64.tar.gz
cd elastic-agent-9.4.2-linux-x86_64
sudo ./elastic-agent install \
  --fleet-server-es=https://172.16.0.4:9200 \
  --fleet-server-service-token="$FLEET_SERVER_SERVICE_TOKEN" \
  --fleet-server-policy=fleet-server-policy \
  --fleet-server-es-ca-trusted-fingerprint=8dfcdf12af090d5551ead2e2901a8692c25ea27bdcfc4717b17eadf094d35e2b \
  --fleet-server-port=8220 \
  --install-servers \
  --insecure
