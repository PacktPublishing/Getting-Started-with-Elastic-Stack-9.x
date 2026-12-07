"""Chapter 10 – searching Elasticsearch with the Python language client.

Searches the songs index from Chapter 5 for songs by Queen.

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    export ES_URL="https://<elasticsearch_host>:9200"
    export ES_API_KEY="<your_api_key>"
    python search_songs.py

For a lab cluster with a self-signed certificate, also pass
ca_certs="<your_path_to>/http_ca.crt" to Elasticsearch().
"""
import os
from elasticsearch import Elasticsearch


def main():
    client = Elasticsearch(
        hosts=[os.getenv("ES_URL")],
        api_key=os.getenv("ES_API_KEY"),
    )
    resp = client.search(
        index="songs",
        size=20,
        query={
            "term": {
                # artist is a text field; exact matches use its keyword subfield
                "artist.keyword": "Queen"
            }
        },
    )
    print(resp)


if __name__ == "__main__":
    main()
