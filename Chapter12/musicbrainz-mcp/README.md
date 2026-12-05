# Chapter 12 sample: musicbrainz-mcp

A fallback for the *Attaching an external MCP tool* example in Chapter 12. The chapter uses a public MusicBrainz MCP server at `https://musicbrainz.caseyjhand.com/mcp`. That server is community-run, so if it is unavailable, run this one instead.

This is a minimal MCP server, over Streamable HTTP, with a single tool:

- `artist_info`: looks up an artist in MusicBrainz (https://musicbrainz.org) and returns where they are from, when they were active, and their tags, which are mostly genres.

It calls the public MusicBrainz API, which is free and needs no key. MusicBrainz allows about one request per second and sometimes answers `503` when it is busy, so the server spaces its requests out and retries a `503` a few times. A lookup can still fail at busy times; ask again a little later.

Tested with Node.js 22 and 26, `@modelcontextprotocol/sdk` 1.32.2, and Kibana 9.4.2. It uses about 90 MB of memory.

## Run it

MusicBrainz asks every client to identify itself, so set `MB_CONTACT` to an email address or a URL where you can be contacted:

```
npm install
export MB_CONTACT='<your_email_or_url>'
npm start
```

The server listens on `http://localhost:3002/mcp`. Set `PORT` to use a different port.

## Connect Kibana to it

Follow the steps in the chapter, but set the MCP connector's **Server URL** to an address that Kibana can reach:

- Kibana in Docker on the same computer, as on the Docker lab: `http://host.docker.internal:3002/mcp` (Docker Desktop).
- Kibana in Docker on Linux, with Docker Engine rather than Docker Desktop: Docker Engine doesn't define `host.docker.internal` by default. Use this computer's IP address in its place, or recreate the Kibana container with the `--add-host=host.docker.internal:host-gateway` option.
- Kibana on another machine, such as a VM: `http://<this_computer's_address>:3002/mcp`. Make sure the port is reachable from the Kibana host.

Import the `artist_info` tool, with the namespace `musicbrainz`, and enable `musicbrainz.artist_info` on the agent in place of the two tools from the public server. The instruction line in the chapter refers to "the MusicBrainz tools", so it works unchanged.

## Troubleshooting

- **The connector can't reach the server**: check that `npm start` is still running, and that the Server URL uses an address Kibana can reach, not `localhost`.
- **`MusicBrainz returned HTTP 503`**: MusicBrainz is busy. Wait a minute and try again.
