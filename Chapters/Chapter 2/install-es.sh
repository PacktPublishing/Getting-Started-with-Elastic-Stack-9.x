#Installation Steps to run on each VM to install Elastic. 
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg

sudo apt-get install apt-transport-https

echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/9.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-9.x.list

sudo apt-get update && sudo apt-get install elasticsearch=9.1.3

#Enable systemctl for running Elastic 
sudo /bin/systemctl daemon-reload
sudo /bin/systemctl enable elasticsearch.service

#Install Elastic onto two other nodes and enable systemctl 

# On Node 1, edit Elasticsearch.yml with cluster configuration. 
sudo vi /etc/elasticsearch/elasticsearch.yml

#Restart Elastic Node 1

#Use curl to confirm running successfully 
#Use the credentials that were output from the installation script. 
curl -u "elastic:6L+LWU7xBAvkshZaJz9+" https://localhost:9200 -k


#Example output from curl comand 
{
  "name" : "es-1",
  "cluster_name" : "my-lab-cluster",
  "cluster_uuid" : "2t5hvQkjTEeipCQ_2vPjQw",
  "version" : {
    "number" : "9.2.0",
    "build_flavor" : "default",
    "build_type" : "deb",
    "build_hash" : "25d88452371273dd27356c98598287b669a03eae",
    "build_date" : "2025-10-21T10:06:21.288851013Z",
    "build_snapshot" : false,
    "lucene_version" : "10.3.1",
    "minimum_wire_compatibility_version" : "8.19.0",
    "minimum_index_compatibility_version" : "8.0.0"
  },
  "tagline" : "You Know, for Search"
}



#Generate enrolment token from original node to enrol hosts into cluster. 
sudo /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s node

#Example enrolment token generated
#eyJ2ZXIiOiI4LjE0LjAiLCJhZHIiOlsiMTcyLjE2LjAuNDo5MjAwIl0sImZnciI6IjhkZmNkZjEyYWYwOTBkNTU1MWVhZDJlMjkwMWE4NjkyYzI1ZWEyN2JkY2ZjNDcxN2IxN2VhZGYwOTRkMzVlMmIiLCJrZXkiOiIwZkkzUHBvQmo4c28zVXZsZ0VuSDpQYWxKOHhjcGMwQmxTQXF5aWRXZnJ3In0=

#On Node 2 and 3, reconfigure the node to be part of the Cluster Node 1 by using the enrolment key. 
sudo /usr/share/elasticsearch/bin/elasticsearch-reconfigure-node --enrollment-token eyJ2ZXIiOiI4LjE0LjAiLCJhZHIiOlsiMTcyLjE2LjAuNDo5MjAwIl0sImZnciI6IjhkZmNkZjEyYWYwOTBkNTU1MWVhZDJlMjkwMWE4NjkyYzI1ZWEyN2JkY2ZjNDcxN2IxN2VhZGYwOTRkMzVlMmIiLCJrZXkiOiIwZkkzUHBvQmo4c28zVXZsZ0VuSDpQYWxKOHhjcGMwQmxTQXF5aWRXZnJ3In0=

#Update elasticsearch.yml on Node 2 and 3 with same changes made on node 1, with the excception of the Discovery seed hosts setting (this is populated by the enrolment step). Use es-2 and es-3 for the node name respectively. 

#Finally, you can call the /_cat/nodes API Endpoint in Elastic to view the nodes in the cluster which we have just created. 
#Note that the node with the '*' is the elected Master Node. 
curl -u "elastic:6L+LWU7xBAvkshZaJz9+" https://localhost:9200/_cat/nodes -k

