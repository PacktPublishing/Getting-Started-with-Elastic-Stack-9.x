import { ApiProxyConnector } from "@elastic/search-ui-elasticsearch-connector/api-proxy";
import {
  SearchProvider, SearchBox, Results, PagingInfo, ResultsPerPage,
  Paging, Sorting, Facet, ErrorBoundary
} from "@elastic/react-search-ui";
import { Layout } from "@elastic/react-search-ui-views";
import "@elastic/react-search-ui-views/lib/styles/styles.css";

// The browser sends every request to /api on its own origin; server.js does the rest.
const connector = new ApiProxyConnector({ basePath: "/api" });

const config = {
  apiConnector: connector,
  alwaysSearchOnInitialLoad: true,
  searchQuery: {
    search_fields: { title: { weight: 3 }, artist: {}, album: {} },
    result_fields: {
      title: { snippet: {} },
      artist: { raw: {} },
      album: { raw: {} },
      genre: { raw: {} },
      year: { raw: {} }
    },
    facets: {
      genre: { type: "value", size: 20 },
      year: {
        type: "range",
        ranges: [
          { from: 1950, to: 1970, name: "1950s and 1960s" },
          { from: 1970, to: 1980, name: "1970s" },
          { from: 1980, to: 1990, name: "1980s" },
          { from: 1990, to: 2000, name: "1990s" },
          { from: 2000, name: "2000 and later" }
        ]
      }
    },
    disjunctiveFacets: ["genre"]
  },
  autocompleteQuery: {
    results: {
      resultsPerPage: 5,
      search_fields: { title: {} },
      result_fields: { title: { snippet: { size: 100, fallback: true } } }
    }
  }
};

const sortOptions = [
  { name: "Relevance", value: [] },
  { name: "Title (A-Z)", value: [{ field: "title.keyword", direction: "asc" }] },
  { name: "Newest first", value: [{ field: "year", direction: "desc" }] }
];

export default function App() {
  return (
    <SearchProvider config={config}>
      <ErrorBoundary>
        <Layout
          header={<SearchBox autocompleteResults={{ titleField: "title" }} />}
          sideContent={
            <div>
              <Sorting label="Sort by" sortOptions={sortOptions} />
              <Facet field="genre" label="Genre" filterType="any" isFilterable={true} />
              <Facet field="year" label="Released" />
            </div>
          }
          bodyContent={<Results titleField="title" />}
          bodyHeader={
            <>
              <PagingInfo />
              <ResultsPerPage />
            </>
          }
          bodyFooter={<Paging />}
        />
      </ErrorBoundary>
    </SearchProvider>
  );
}
