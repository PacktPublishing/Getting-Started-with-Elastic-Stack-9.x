// Backend proxy for Search UI. The browser never sees ES_URL or ES_API_KEY.
import express from "express";
import ElasticsearchAPIConnector from "@elastic/search-ui-elasticsearch-connector";

const connector = new ElasticsearchAPIConnector({
  host: process.env.ES_URL,
  index: "songs_semantic",
  apiKey: process.env.ES_API_KEY
});

const app = express();
app.use(express.json());

// Express 4 doesn't catch errors thrown by async handlers, so a failed request to
// Elasticsearch would stop the server. Report the error and keep running instead.
function handle(method) {
  return async (req, res) => {
    try {
      const { state, queryConfig } = req.body;
      res.json(await connector[method](state, queryConfig));
    } catch (err) {
      console.error(`${method} failed:`, err.cause?.message || err.message);
      res.status(502).json({ error: "Search request to Elasticsearch failed" });
    }
  };
}

app.post("/api/search", handle("onSearch"));
app.post("/api/autocomplete", handle("onAutocomplete"));

app.listen(3001, () => console.log("Search UI proxy listening on http://localhost:3001"));
