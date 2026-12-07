# Deploying the lab with ECK

1. Install the custom resource definitions and the operator:

   ```bash
   kubectl create -f https://download.elastic.co/downloads/eck/3.4.1/crds.yaml
   kubectl apply -f https://download.elastic.co/downloads/eck/3.4.1/operator.yaml
   kubectl get -n elastic-system pods
   ```

2. Deploy Elasticsearch and Kibana:

   ```bash
   kubectl apply -f elasticsearch.yaml
   kubectl apply -f kibana.yaml
   ```

3. Get the `elastic` user's password and forward the Kibana port:

   ```bash
   kubectl get secret cluster1-es-elastic-user -o=jsonpath='{.data.elastic}' | base64 --decode; echo
   kubectl port-forward service/cluster1-kb-http 5601
   ```

4. Open https://localhost:5601 and log in as `elastic`.
