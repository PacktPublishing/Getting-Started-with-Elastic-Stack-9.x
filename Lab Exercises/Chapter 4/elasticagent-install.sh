curl -L -O https://artifacts.elastic.co/downloads/beats/elastic-agent/elastic-agent-9.2.1-linux-x86_64.tar.gz 
tar xzvf elastic-agent-9.2.1-linux-x86_64.tar.gz
cd elastic-agent-9.2.1-linux-x86_64
sudo ./elastic-agent install --url=https://172.16.0.8:8220 --enrollment-token=V3RiVGk1b0JxaWIyRjhKdnhTQVk6QW4ybTNrTVctYzFzMHUyQjlCdDh4dw== --insecure
