#Installation Steps to run to install Kibana. 
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg

sudo apt-get install apt-transport-https

echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/9.x/apt stable main" | sudo tee /etc/apt/sources.list.d/elastic-9.x.list

sudo apt-get update && sudo apt-get install kibana

#Enable systemctl for running Elastic 
sudo /bin/systemctl daemon-reload
sudo /bin/systemctl enable kibana.service

#Edit kibana.yml with relevant configuration. In particular, server.host: 0.0.0.0 for external access. 
sudo vi /etc/kibana/kibana.yml

#Create an enrolment token on the ES1 Node. 
#Example token output: eyJ2ZXIiOiI4LjE0LjAiLCJhZHIiOlsiMTcyLjE2LjAuNDo5MjAwIl0sImZnciI6IjhkZmNkZjEyYWYwOTBkNTU1MWVhZDJlMjkwMWE4NjkyYzI1ZWEyN2JkY2ZjNDcxN2IxN2VhZGYwOTRkMzVlMmIiLCJrZXkiOiIwX0tqUHBvQmo4c28zVXZsbDBuRjpELWZ3RmFtU0hXZ0p2cVNpLVRQLXNBIn0=

sudo /usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s kibana

#Start Kibana 
sudo systemctl start kibana

#RUn the systemctl status command to get details of the Kibana service. Kibana will be accesible in a browser at http://localhost:5601
sudo systemctl status kibana

#Access the UI in a browser. Note, you may need to use an IP address instead of localhost depending on deployment method. 
#Paste in the enrolment token and clist 'Configure Elastic'. 
#If prompted, provide the 6 digit verification code. 
#When complete, you will be presented with the login page. Use the 'elastic' user credentials provided for the Elasticsearch install to access Kibana. 




