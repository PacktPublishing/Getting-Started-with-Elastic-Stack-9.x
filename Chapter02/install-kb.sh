# Chapter 2 – Installing Kibana on a Debian/Ubuntu VM (tested with 9.4.2)
#
# Commands from "Using the Debian package repository" and "Running
# Elasticsearch and Kibana". Run them step by step.

# 1. Import the Elasticsearch PGP key and add the Elastic repository
#    (skip if Kibana shares a host with Elasticsearch).
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg
sudo apt-get update
echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/9.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-9.x.list

# 2. Install Kibana, pinned to the version used in the book.
sudo apt-get update && sudo apt-get install kibana=9.4.2

# 3. Let browsers on other machines connect: set the following in
#    /etc/kibana/kibana.yml (see kibana.yml in this folder for an example):
#      server.host: "0.0.0.0"

# 4. Enable and start Kibana.
sudo systemctl daemon-reload
sudo systemctl enable kibana.service
sudo systemctl start kibana.service

# 5. On an Elasticsearch node, create a Kibana enrollment token.
sudo /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s kibana

# 6. On the Kibana host, enroll Kibana with the token and restart it.
#    (kibana-setup ends by suggesting bin/kibana; with systemd, ignore this.)
sudo /usr/share/kibana/bin/kibana-setup --enrollment-token '<kibana_enrollment_token>'
sudo systemctl restart kibana.service

# Alternatively, find Kibana's one-time setup link and paste the token in a browser:
#   sudo journalctl -u kibana | grep code=

# 7. Open http://<kibana_host>:5601 and log in as the elastic user.
