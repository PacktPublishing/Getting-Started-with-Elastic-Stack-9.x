curl -L -O https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.2.0-linux-x86_64.tar.gz
tar xzvf elastic-agent-9.2.0-linux-x86_64.tar.gz
cd elastic-agent-9.2.0-linux-x86_64
sudo ./elastic-agent install --fleet-server-es=https://172.16.0.4:9200 --fleet-server-service-token=AAEAAWVsYXN0aWMvZmxlZXQtc2VydmVyL3Rva2VuLTE3NjMyODE3NjM1MTc6VnZ1ZWNlU0tTV1NJZ1Y0NXJzbklGZw  --fleet-server-policy=fleet-server-policy --fleet-server-es-ca-trusted-fingerprint=8dfcdf12af090d5551ead2e2901a8692c25ea27bdcfc4717b17eadf094d35e2b  --fleet-server-port=8220 --install-servers
