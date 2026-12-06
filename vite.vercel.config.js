import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: path.resolve(rootDir, "src", "web"),
  base: "/",
  plugins: [react()],
  resolve: {
    alias: {
      "@panel-helpers": path.resolve(rootDir, "ui", "panel-helpers.js"),
      "@panel": path.resolve(rootDir, "src", "panel")
    }
  },
  build: {
    outDir: path.resolve(rootDir, "dist", "vercel"),
    emptyOutDir: true,
    sourcemap: false
  }
});

