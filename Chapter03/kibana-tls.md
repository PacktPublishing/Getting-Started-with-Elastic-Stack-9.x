# Enabling HTTPS for Kibana with a self-signed certificate

These steps follow *Encrypting data in Elasticsearch* in Chapter 3. Replace `<kibana_host>` with the host name or IP address you use to reach Kibana.

1. On an Elasticsearch node, generate a self-signed certificate bundle in PEM format. The `--dns` value must match the address you use to access Kibana.

   ```bash
   sudo /usr/share/elasticsearch/bin/elasticsearch-certutil cert --name kibana-server --dns <kibana_host> --self-signed --pem
   ```

2. Extract the certificate and key from the zip file and move them to the Kibana configuration directory (`/etc/kibana` by default):

   ```
   kibana-server.crt
   kibana-server.key
   ```

3. Add the following settings to `kibana.yml`:

   ```yaml
   server.ssl.enabled: true
   server.ssl.certificate: /etc/kibana/kibana-server.crt
   server.ssl.key: /etc/kibana/kibana-server.key
   ```

4. Restart Kibana and open `https://<kibana_host>:5601/`. Your browser will warn about the self-signed certificate.
