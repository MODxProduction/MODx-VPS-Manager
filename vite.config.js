import { defineConfig } from "vite";
export default defineConfig({
  root: ".",
  build: { outDir: "dist", emptyOutDir: true },
  server: {
    host: "0.0.0.0",
    proxy: { "/api": "http://127.0.0.1:5000", "/auth": "http://127.0.0.1:5000", "/backup": "http://127.0.0.1:5000" }
  }
});