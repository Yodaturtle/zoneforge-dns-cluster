import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { fileURLToPath, URL } from "node:url";

// The output goes to web/dist and is copied to internal/ui/dist during the
// image build, where Go embeds it. No build artefact lives in the repository.
export default defineConfig({
  plugins: [svelte()],
  resolve: {
    alias: {
      $lib: fileURLToPath(new URL("./src/lib", import.meta.url)),
      $features: fileURLToPath(new URL("./src/features", import.meta.url)),
      // The language pack is shared with the Go server and lives at the root.
      $locales: fileURLToPath(new URL("../locales", import.meta.url)),
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    // One bundle: the application is small enough that a single file is
    // faster than several round trips.
    chunkSizeWarningLimit: 900,
  },
  server: {
    fs: { allow: [".."] },
    proxy: {
      "/api": "http://127.0.0.1:8080",
    },
  },
});
