# Chapter 8 – Shell commands for the Docker lab (tested with 9.4.2)
#
# Run these on the Docker host from Chapter 2. They are not a script to run
# in one go: follow the chapter for when to run each step.

# ── Adding an ML node to a cluster ────────────────────────────────────────

# 1. Create a node enrollment token on es01 and start ml01 with it.
export ENROLLMENT_TOKEN="$(docker exec es01 /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s node)"
docker run -d --name ml01 --net elastic \
  -v ml01-config:/usr/share/elasticsearch/config \
  -v ml01-data:/usr/share/elasticsearch/data \
  -e ENROLLMENT_TOKEN="$ENROLLMENT_TOKEN" \
  -e node.roles=ml,remote_cluster_client \
  -e ES_JAVA_OPTS="-Xms2g -Xmx2g" \
  -m 8GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2

# 2. Once ml01 has joined, recreate it without the token so it restarts
#    cleanly. Its volumes keep the configuration and data.
docker stop ml01 && docker rm ml01
docker run -d --name ml01 --net elastic \
  -v ml01-config:/usr/share/elasticsearch/config \
  -v ml01-data:/usr/share/elasticsearch/data \
  -e node.roles=ml,remote_cluster_client \
  -e ES_JAVA_OPTS="-Xms2g -Xmx2g" \
  -m 8GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2

# ── Importing a model with Eland ──────────────────────────────────────────

# Set ELASTIC_PASSWORD to the elastic user's password first.
docker run --rm --net elastic docker.elastic.co/eland/eland:9.2.0 \
  eland_import_hub_model \
  --url https://es01:9200 \
  -u elastic -p "$ELASTIC_PASSWORD" \
  --insecure \
  --hub-model-id elastic/distilbert-base-uncased-finetuned-conll03-english \
  --task-type ner \
  --start
