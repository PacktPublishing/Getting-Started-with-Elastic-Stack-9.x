# Chapter 2 – Installing Elasticsearch on Debian/Ubuntu VMs (tested with 9.4.2)
#
# These are the commands from "Using the Debian package repository",
# "Running Elasticsearch and Kibana", and "Adding nodes to the cluster".
# Run them step by step rather than as one script: some steps run on the
# first node only, some on each new node. For RPM or archive installs, see
# the chapter.

# ── On every Elasticsearch node ────────────────────────────────────────────

# 1. Import the Elasticsearch PGP key.
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg

# 2. Update the package lists. On releases older than Ubuntu 18.04 or
#    Debian 10, also run: sudo apt-get install apt-transport-https
sudo apt-get update

# 3. Add the Elastic repository definition.
echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/9.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-9.x.list

# 4. Install Elasticsearch, pinned to the version used in the book.
#    Copy the elastic user password from the installation output.
sudo apt-get update && sudo apt-get install elasticsearch=9.4.2

# ── On the first node ──────────────────────────────────────────────────────

# 5. Add the lab's node roles to /etc/elasticsearch/elasticsearch.yml
#    (see elasticsearch.yml in this folder for an example):
#      node.roles: ["master", "data_content", "data_hot", "ingest", "transform", "remote_cluster_client"]

# 6. Enable and start Elasticsearch.
sudo systemctl daemon-reload
sudo systemctl enable elasticsearch.service
sudo systemctl start elasticsearch.service

# 7. Allow transport connections from other nodes: in
#    /etc/elasticsearch/elasticsearch.yml, uncomment the following line, then restart:
#      transport.host: 0.0.0.0
sudo systemctl restart elasticsearch.service

# 8. Generate a node enrollment token (valid for 30 minutes; generate a
#    fresh one for each node you add).
sudo /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s node

# ── On each new node (nodes 2 and 3), before its first start ──────────────

# 9. Reconfigure the node with the token. Answer y when asked to continue.
sudo /usr/share/elasticsearch/bin/elasticsearch-reconfigure-node --enrollment-token '<node_enrollment_token>'

# 10. Add the same node.roles line as in step 5, then enable and start Elasticsearch.
sudo systemctl daemon-reload
sudo systemctl enable elasticsearch.service
sudo systemctl start elasticsearch.service

# ── Back on the first node ─────────────────────────────────────────────────

# 11. Check that all three nodes have joined. The node marked * is the
#     elected master. Passing a password with -u leaves it in your shell
#     history, so do not do this outside of a lab environment.
sudo curl --cacert /etc/elasticsearch/certs/http_ca.crt -u 'elastic:<elastic_password>' 'https://localhost:9200/_cat/nodes?v'

# 12. Comment out or remove cluster.initial_master_nodes in
#     /etc/elasticsearch/elasticsearch.yml, then restart.
sudo systemctl restart elasticsearch.service
