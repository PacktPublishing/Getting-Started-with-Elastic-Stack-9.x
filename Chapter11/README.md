# Chapter 11: Building Search Experiences

| File | Description |
| ---- | ----------- |
| [`sample/ch11_setup.txt`](sample/ch11_setup.txt) | Requests to run in order in Kibana Dev Tools Console before you start. They create the E5 inference endpoint and the `songs_semantic`, `songs_lexical`, and `songs` indices, and load the songs. Step 3 is a `curl` command to run from a terminal in the `sample` folder. |
| [`sample/bulk_songs_semantic.ndjson`](sample/bulk_songs_semantic.ndjson) | 500 songs (`title`, `artist`, `album`, `year`, `genre`) in Elasticsearch bulk format, for the `songs_semantic` index. |

The E5 inference endpoint needs a trial or Enterprise subscription and an ML node. Loading the songs generates an embedding for each title, so it takes longer than a plain bulk load.

Chapter 12 uses the `songs_semantic` index too. If you no longer have it, run `ch11_setup.txt` again.
