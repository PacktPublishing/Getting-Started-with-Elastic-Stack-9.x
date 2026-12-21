# Chapter 12: Building Search Interfaces and AI Agents

You need the `songs_semantic` index from Chapter 11. If you no longer have it, run [`ch11_setup.txt`](../Chapter11/sample/ch11_setup.txt) to create it and load the songs.

| Folder | Description |
| ------ | ----------- |
| [`search-ui-songs`](search-ui-songs) | A minimal Search UI project (React and Vite, with an Express backend proxy) that searches `songs_semantic`. The lab exercises build on it. See its README for setup steps. |
| [`musicbrainz-mcp`](musicbrainz-mcp) | A fallback MCP server for the *Attaching an external MCP tool* example, if the public MusicBrainz MCP server is unavailable. See its README for setup steps. |
| [`dev-tools-requests.txt`](dev-tools-requests.txt) | The Kibana Dev Tools requests from the chapter: the restricted API key for Search UI and the `playlist_picks` index. |
| [`agent-builder.md`](agent-builder.md) | The tool descriptions, agent instructions, `songs-like-this` skill and `find_similar_songs` ES\|QL query, ready to paste into Agent Builder. |
| [`add-song-to-playlist.yaml`](add-song-to-playlist.yaml) | The *Add song to playlist* workflow. |
| [`lab`](lab) | `genres_by_decade.md`, tested descriptions for the ES\|QL tool in lab exercise 2. Write your own first, then compare. |
