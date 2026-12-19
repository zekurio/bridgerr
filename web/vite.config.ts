import { fileURLToPath } from "node:url";
import solid from "@solidjs/vite-plugin";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

const backend = process.env.BRIDGERR_DEV_BACKEND || "http://127.0.0.1:8080";
const proxied = ["/api", "/auth", "/scim", "/healthz"];

export default defineConfig({
  base: "/",
  plugins: [solid(), tailwindcss()],
  // @ui-sdk/core must not be pre-bundled apart from the copy @ui-sdk/solid loads.
  optimizeDeps: { exclude: ["@ui-sdk/core"] },
  server: {
    proxy: Object.fromEntries(
      proxied.map((path) => [path, { target: backend, changeOrigin: false }]),
    ),
  },
  preview: {
    proxy: Object.fromEntries(
      proxied.map((path) => [path, { target: backend, changeOrigin: false }]),
    ),
  },
  build: {
    outDir: fileURLToPath(new URL("../internal/webui/dist", import.meta.url)),
    emptyOutDir: true,
    target: "es2022",
    sourcemap: false,
  },
});
