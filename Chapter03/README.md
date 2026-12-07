# Chapter 3: Protecting Your Data: Implementing Security in the Elastic Stack

Configuration examples for securing the lab cluster. These are the Chapter 2 files with this chapter's settings added. Replace placeholders such as `<auth0_tenant>` and the example addresses with values from your own environment. SAML requires a Platinum subscription or higher (or a trial); audit logging requires Gold or higher.

| File | Description |
| ---- | ----------- |
| `kibana-tls.md` | Steps to create a self-signed certificate for Kibana and enable HTTPS |
| `elasticsearch.yml` | Elasticsearch configuration with an example SAML realm and audit logging. Apply to every node. |
| `kibana.yml` | Kibana configuration with HTTPS, the SAML login option, and audit logging |
| `dev-tools-requests.txt` | Dev Tools requests to create a native user and an API key |
