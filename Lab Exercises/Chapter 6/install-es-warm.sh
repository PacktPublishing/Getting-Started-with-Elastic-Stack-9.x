#Installation Steps to run on each VM to install Elastic. 
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg

sudo apt-get install apt-transport-https

echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/9.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-9.x.list

sudo apt-get update && sudo apt-get install elasticsearch

#Generate enrolment token from original node to enrol hosts into cluster. 
sudo /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s node

#Example enrolment token generated
#eyJ2ZXIiOiI4LjE0LjAiLCJhZHIiOlsiMTcyLjE2LjAuNDo5MjAwIl0sImZnciI6IjIzY2VhMDQ5N2U5MjQ5NGRmZjcyYzJmMDBkNDdjYWU4YWY1OWEwNmJiNTM3Yzg0NmI0ZjQzNjQ1YmEwMWI1OWYiLCJrZXkiOiJDYnl2U3BzQmIyZEh5ZFdKVnRqZDprX1lXRDEzLWhoUWlTOFJVdG5pRnJ3In0=

#Rreconfigure the node to be part of the Cluster Node 1 by using the enrolment key. 
sudo /usr/share/elasticsearch/bin/elasticsearch-reconfigure-node --enrollment-token eyJ2ZXIiOiI4LjE0LjAiLCJhZHIiOlsiMTcyLjE2LjAuNDo5MjAwIl0sImZnciI6IjIzY2VhMDQ5N2U5MjQ5NGRmZjcyYzJmMDBkNDdjYWU4YWY1OWEwNmJiNTM3Yzg0NmI0ZjQzNjQ1YmEwMWI1OWYiLCJrZXkiOiJDYnl2U3BzQmIyZEh5ZFdKVnRqZDprX1lXRDEzLWhoUWlTOFJVdG5pRnJ3In0=

#Update elasticsearch.yml with settings as we did in Chapter 2 (e.g. node.name, network.host, cluster.name etc.) to configure the base node settings. 

#Add in the node.roles setting for the warm tier. 
node.roles: [data_warm]  


#Enable systemctl for running Elastic 
sudo /bin/systemctl daemon-reload
sudo /bin/systemctl enable elasticsearch.service

#Start the new node. Navigate to DevTools in Kibana to execute the _cat/nodes command to view the new node in the cluster.
