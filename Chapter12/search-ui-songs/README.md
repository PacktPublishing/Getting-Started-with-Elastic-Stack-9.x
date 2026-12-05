# Chapter 12 sample: search-ui-songs

A minimal Search UI project for the `songs_semantic` index from Chapter 11. It has two parts:

- **Front end** (`index.html`, `src/`): a React app built with Vite and the Search UI components. It sends every request to `/api` on its own origin through `ApiProxyConnector`, so the browser never sees your Elasticsearch URL or API key.
- **Backend proxy** (`server.js`): a small Express server that receives those requests and forwards them to Elasticsearch with `ElasticsearchAPIConnector`, using `ES_URL` and `ES_API_KEY` from the environment.

While you develop, Vite (port 3000) forwards `/api` requests to the proxy (port 3001), as configured in `vite.config.js`.

Tested with Search UI 1.24.2 on Node.js 22 and 26, against Elasticsearch 9.4.2.

## Before you start

You need the `songs_semantic` index from Chapter 11 (run [`ch11_setup.txt`](../../Chapter11/sample/ch11_setup.txt) if you no longer have it).

1. In Kibana Dev Tools Console, create an API key that can only read `songs_semantic`:

   ```
   POST _security/api_key
   {
     "name": "search-ui-songs",
     "role_descriptors": {
       "songs_read": {
         "indices": [
           {
             "names": ["songs_semantic"],
             "privileges": ["read"]
           }
         ]
       }
     }
   }
   ```

   Copy the `encoded` value from the response.

2. Copy the CA certificate that signed the cluster's HTTP certificate into this folder as `http_ca.crt`, so that Node.js trusts the cluster:

   - Docker lab from Chapter 2:

     ```
     docker cp es01:/usr/share/elasticsearch/config/certs/http_ca.crt .
     ```

   - VM installation: copy `/etc/elasticsearch/certs/http_ca.crt` from an Elasticsearch node.
   - ECK: use the `ca.crt` value from the `<cluster_name>-es-http-certs-public` secret:

     ```
     kubectl get secret <cluster_name>-es-http-certs-public -o go-template='{{index .data "ca.crt" | base64decode}}' > http_ca.crt
     ```

   - Elastic Cloud Hosted: skip this step and leave out the `NODE_EXTRA_CA_CERTS` line below. The cluster uses a publicly trusted certificate.

   If you can't get the CA certificate, replace `export NODE_EXTRA_CA_CERTS=http_ca.crt` below with `export NODE_TLS_REJECT_UNAUTHORIZED=0`. That turns off certificate checks in Node.js, so use it on a lab cluster only.

## Run it

In a terminal in this folder, set `ES_URL` to your cluster's address (`https://localhost:9200` on the Docker lab) and start the backend:

```
npm install
export ES_URL='https://localhost:9200'
export ES_API_KEY='<encoded_api_key>'
export NODE_EXTRA_CA_CERTS=http_ca.crt
npm run server
```

In a second terminal in this folder:

```
npm run dev
```

Open http://localhost:3000. You should see all 500 songs, with a search box, a sort menu, and Genre and Released filters. Type a few letters of a title to see autocomplete suggestions.

## Troubleshooting

- **`self-signed certificate in certificate chain` (or `UNABLE_TO_VERIFY_LEAF_SIGNATURE`) in the server terminal**: Node.js doesn't trust the cluster's certificate. Check that `http_ca.crt` is in this folder and that `NODE_EXTRA_CA_CERTS` is set in the terminal running `npm run server`.
- **`security_exception` or 401/403 errors**: check `ES_API_KEY`, and that the key has `read` on `songs_semantic`.
- **The page loads but shows no results**: check that `npm run server` is still running; the browser's requests to `/api` fail without it.
