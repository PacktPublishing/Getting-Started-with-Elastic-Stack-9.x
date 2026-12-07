# Chapter 2 – Deploying Elastic using Docker (tested with 9.4.2)
# Commands from "Deploying Elastic using Docker". Run them step by step.

# 1. Create a Docker network for the Elastic nodes.
docker network create elastic

# 2. Pull the Elasticsearch image (or the hardened Wolfi image:
#    docker.elastic.co/elasticsearch/elasticsearch-wolfi:9.4.2).
docker pull docker.elastic.co/elasticsearch/elasticsearch:9.4.2

# 3. Start the first node, then follow its logs until cluster health is
#    yellow or green (Ctrl+C stops following).
docker run -d --name es01 --net elastic -p 9200:9200 -e 'cluster.name=docker-cluster' -e node.roles=master,data_content,data_hot,ingest,transform,remote_cluster_client -it -m 2GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2
docker logs -f es01

# 4. Generate a new password for the elastic user and note it.
docker exec es01 /usr/share/elasticsearch/bin/elasticsearch-reset-password -s -b -u elastic

# 5. Generate a Kibana enrollment token (valid for 30 minutes).
docker exec es01 /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s kibana

# 6. Pull and start Kibana, then open the URL in its logs (replace 0.0.0.0
#    with localhost) and paste the enrollment token.
docker pull docker.elastic.co/kibana/kibana:9.4.2
docker run -d --name kib01 --net elastic -p 5601:5601 docker.elastic.co/kibana/kibana:9.4.2
docker logs -f kib01

# 7. Capture a node enrollment token. Check that echo "$ENROLLMENT_TOKEN"
#    prints a long string before continuing.
export ENROLLMENT_TOKEN="$(docker exec es01 /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s node)"

# 8. Start two more nodes with the token.
docker run -d --name es02 --net elastic -p 9201:9200 -v es02-config:/usr/share/elasticsearch/config -v es02-data:/usr/share/elasticsearch/data -e ENROLLMENT_TOKEN="$ENROLLMENT_TOKEN" -e node.roles=master,data_content,data_hot,ingest,transform,remote_cluster_client -it -m 2GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2
docker run -d --name es03 --net elastic -p 9202:9200 -v es03-config:/usr/share/elasticsearch/config -v es03-data:/usr/share/elasticsearch/data -e ENROLLMENT_TOKEN="$ENROLLMENT_TOKEN" -e node.roles=master,data_content,data_hot,ingest,transform,remote_cluster_client -it -m 2GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2

# 9. Once both have joined (GET _cat/nodes?v in Dev Tools), recreate them
#    without the token so they restart cleanly. Their volumes keep the data.
docker stop es02 es03 && docker rm es02 es03
docker run -d --name es02 --net elastic -p 9201:9200 -v es02-config:/usr/share/elasticsearch/config -v es02-data:/usr/share/elasticsearch/data -e node.roles=master,data_content,data_hot,ingest,transform,remote_cluster_client -it -m 2GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2
docker run -d --name es03 --net elastic -p 9202:9200 -v es03-config:/usr/share/elasticsearch/config -v es03-data:/usr/share/elasticsearch/data -e node.roles=master,data_content,data_hot,ingest,transform,remote_cluster_client -it -m 2GB docker.elastic.co/elasticsearch/elasticsearch:9.4.2
