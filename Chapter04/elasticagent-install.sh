curl -L -O https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.2.1-linux-x86_64.tar.gz 
tar xzvf elastic-agent-9.2.1-linux-x86_64.tar.gz
cd elastic-agent-9.2.1-linux-x86_64
sudo ./elastic-agent install --url=https://<fleet_server_host>:8220 --enrollment-token=<your_enrollment_token> --insecure
