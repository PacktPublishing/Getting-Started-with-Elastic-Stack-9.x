# Chapter 4 – Installing Elastic Agent on each Elasticsearch host for Stack Monitoring (tested with 9.4.2)
#
# Kibana generates this command for you under Fleet > your policy >
# Actions > Add Agent. Set the enrollment token as a variable first:
#   export FLEET_ENROLLMENT_TOKEN='<fleet_enrollment_token>'
# Replace 172.16.0.8 with your Fleet Server host.
# --insecure is for this lab only, because it uses self-signed certificates.
curl -L -O https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.4.2-linux-x86_64.tar.gz
tar xzvf elastic-agent-9.4.2-linux-x86_64.tar.gz
cd elastic-agent-9.4.2-linux-x86_64
sudo ./elastic-agent install --url=https://172.16.0.8:8220 --enrollment-token="$FLEET_ENROLLMENT_TOKEN" --insecure
