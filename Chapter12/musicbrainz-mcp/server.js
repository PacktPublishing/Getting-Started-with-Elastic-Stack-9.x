// A minimal MCP server, over Streamable HTTP, that exposes a MusicBrainz artist lookup as a tool.
// MusicBrainz asks every client to identify itself, so set MB_CONTACT to an email address or URL.
import http from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const PORT = Number(process.env.PORT || 3002);
const CONTACT = process.env.MB_CONTACT;
if (!CONTACT) {
  console.error("Set MB_CONTACT to an email address or URL that MusicBrainz can use to contact you.");
  process.exit(1);
}
const USER_AGENT = `elastic-book-musicbrainz-mcp/1.0 ( ${CONTACT} )`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// MusicBrainz allows about one request per second, and answers 503 when it is busy,
// so space requests out and retry a 503 a few times.
let last = 0;
async function mb(path, params) {
  const url = `https://musicbrainz.org/ws/2/${path}?${new URLSearchParams({ ...params, fmt: "json" })}`;
  for (let attempt = 1; ; attempt++) {
    const wait = last + 1100 - Date.now();
    if (wait > 0) await sleep(wait);
    last = Date.now();
    const res = await fetch(url, { headers: { "User-Agent": USER_AGENT, Accept: "application/json" } });
    if (res.ok) return res.json();
    if (res.status !== 503 || attempt === 5) throw new Error(`MusicBrainz returned HTTP ${res.status}`);
    await sleep(1500 * attempt);
  }
}

function buildServer() {
  const server = new McpServer({ name: "musicbrainz", version: "1.0.0" });
  server.registerTool(
    "artist_info",
    {
      description:
        "Looks up a music artist in MusicBrainz, the open music encyclopedia. Returns where the artist is from, when they were active, and the tags, mostly genres, that MusicBrainz users have given them.",
      inputSchema: { artist: z.string().describe("The artist's name, for example David Bowie") },
    },
    async ({ artist }) => {
      const query = `artist:"${artist.replace(/["\\]/g, "\\$&")}"`;
      const a = (await mb("artist", { query, limit: "1" })).artists?.[0];
      const result = a
        ? {
            name: a.name,
            type: a.type,
            country: a.country,
            area: a.area?.name,
            active_from: a["life-span"]?.begin,
            active_to: a["life-span"]?.end ?? null,
            tags: (a.tags || []).sort((x, y) => y.count - x.count).slice(0, 8).map((t) => t.name),
            musicbrainz_url: `https://musicbrainz.org/artist/${a.id}`,
          }
        : { found: false, artist };
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    }
  );
  return server;
}

// Stateless Streamable HTTP: a new server and transport for each POST to /mcp.
http
  .createServer(async (req, res) => {
    if (req.url !== "/mcp") return res.writeHead(404).end();
    if (req.method !== "POST") return res.writeHead(405, { Allow: "POST" }).end();
    let body = "";
    for await (const chunk of req) body += chunk;
    try {
      const server = buildServer();
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      res.on("close", () => { transport.close(); server.close(); });
      await server.connect(transport);
      await transport.handleRequest(req, res, JSON.parse(body));
    } catch (err) {
      console.error(err);
      if (!res.headersSent) res.writeHead(500).end();
    }
  })
  .listen(PORT, () => console.log(`MusicBrainz MCP server listening on http://localhost:${PORT}/mcp`));
