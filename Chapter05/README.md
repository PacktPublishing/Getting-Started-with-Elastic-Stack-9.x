# Chapter 5: Structuring and Organizing Your Elasticsearch Indices

## Sample data: songs

`bulk_songs.ndjson` holds 500 songs (`title`, `artist`, `album`, `year`, `genre`) in Elasticsearch bulk format. The search and filtering examples in Chapter 5 query an index named `songs`.

The action lines don't name an index, so the index comes from the request path (`POST songs/_bulk`).

Don't create the `songs` index before loading. The examples rely on dynamic mapping, which maps `artist` as `text` with an `artist.keyword` subfield.

### Load with Kibana Dev Tools Console

1. Open **Dev Tools ➜ Console**.
2. Type `POST songs/_bulk` on the first line.
3. Paste the full contents of `bulk_songs.ndjson` on the lines below it, and run the request.

### Load with curl

Run this from this folder, with `http_ca.crt` from your lab cluster in the same folder:

```sh
curl --cacert http_ca.crt -u 'elastic:<elastic_password>' \
  -H 'Content-Type: application/x-ndjson' \
  -X POST 'https://localhost:9200/songs/_bulk' \
  --data-binary @bulk_songs.ndjson
```

Use `--data-binary`, not `-d`. `-d` strips the newlines that the bulk format depends on.

### Check the load

```
GET songs/_count
```

The response shows `"count": 500`.

## Dev Tools requests

[`dev-tools-requests.txt`](dev-tools-requests.txt) has every request from the chapter, in order, so you can paste them into Kibana Dev Tools instead of retyping them. Example responses are left out.
