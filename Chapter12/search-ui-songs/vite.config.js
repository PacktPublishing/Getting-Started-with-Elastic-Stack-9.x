import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Forward /api requests from the browser to the proxy in server.js.
export default defineConfig({
  plugins: [react()],
  server: { port: 3000, proxy: { "/api": "http://localhost:3001" } }
});
