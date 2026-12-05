
#For the purposes of this lab, we will create a self-signed certificate for Kibana using the Elasticsearch-certutil.

sudo /usr/share/elasticsearch/bin/elasticsearch-certutil cert -name kibana-server -dns <kibana_host_or_ip> --self-signed --pem

#Copy the generated certifiates to the Kibana configuration location /etc/kibana. You should have the following files in the folder. 
kibana-server.crt
kibana-server.key 

#update the kibana.yml file to set the following: 

server.ssl.enabled: true
server.ssl.certificate: /etc/kibana/kibana-server.crt
server.ssl.key: /etc/kibana/kibana-server.key

#Restart Kibana.
