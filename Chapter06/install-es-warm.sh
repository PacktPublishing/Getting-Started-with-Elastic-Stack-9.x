# Chapter 6 – Adding a warm-tier node, and later converting it to frozen (tested with 9.4.2)
# Commands from "Understanding data tiers" and "Optimizing storage using
# downsampling and searchable snapshots". Pick the section for your lab.

# ── VM ─────────────────────────────────────────────────────────────────────
# Install Elasticsearch on a fourth machine and enroll it as in Chapter 2
# (see ../Chapter02/install-es.sh, steps 1–4 and 8–10). Before you start it,
# add this line to its /etc/elasticsearch/elasticsearch.yml:
#   node.roles: ["data_warm"]
sudo /usr/share/elasticsearch/bin/elasticsearch-reconfigure-node --enrollment-token '<node_enrollment_token>'
sudo systemctl daemon-reload
sudo systemctl enable elasticsearch.service
sudo systemctl start elasticsearch.service

# Later, to make it a frozen node: in elasticsearch.yml, replace data_warm
# with data_frozen and add the following line, then restart. (A dedicated
# frozen node otherwise sizes its cache at about 90% of its disk and won't
# start without that much free space.)
#   node.roles: ["data_frozen"]
#   xpack.searchable.snapshot.shared_cache.size: 2gb
sudo systemctl restart elasticsearch.service

# ── Docker ─────────────────────────────────────────────────────────────────
# Create es04 with a new enrollment token and two named volumes.
export ENROLLMENT_TOKEN="$(docker exec es01 /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s node)"
docker run -d --name es04 --net elastic -v es04-config:/usr/share/elasticsearch/config -v es04-data:/usr/share/elasticsearch/data -e ENROLLMENT_TOKEN="$ENROLLMENT_TOKEN" -e node.roles=data_warm -it -m 2GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2

# Once GET _cat/nodes?v lists four nodes, recreate es04 without the token.
docker stop es04 && docker rm es04
docker run -d --name es04 --net elastic -v es04-config:/usr/share/elasticsearch/config -v es04-data:/usr/share/elasticsearch/data -e node.roles=data_warm -it -m 2GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2

# Later, to make it a frozen node:
docker stop es04 && docker rm es04
docker run -d --name es04 --net elastic -v es04-config:/usr/share/elasticsearch/config -v es04-data:/usr/share/elasticsearch/data -e node.roles=data_frozen -e xpack.searchable.snapshot.shared_cache.size=2gb -it -m 2GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2

# ── ECK ────────────────────────────────────────────────────────────────────
# See eck-warm-nodeset.yaml: add the warm nodeSet to the cluster1 manifest
# from Chapter 2 and apply it again.

# ── Azure snapshot repository credentials (all VM nodes) ─────────────────
# On Docker: docker exec -it es01 bin/elasticsearch-keystore add azure.client.default.account (and so on, for each container).
# Then run POST _nodes/reload_secure_settings in Dev Tools.
sudo /usr/share/elasticsearch/bin/elasticsearch-keystore add azure.client.default.account
sudo /usr/share/elasticsearch/bin/elasticsearch-keystore add azure.client.default.key
