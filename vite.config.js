import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const extensionOutDir = path.resolve(rootDir, "dist", "extension");
const uiOutDir = path.resolve(extensionOutDir, "ui");

function copyExtensionRuntimeAssets() {
  return {
    name: "tokentrace-copy-mv3-runtime",
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        if (req.url === "/" || req.url === "/index.html") {
          req.url = "/panel.html";
        }
        next();
      });
    },
    closeBundle() {
      const filesToCopy = [
        ["manifest.json", "manifest.json"],
        ["background/service-worker.js", "background/service-worker.js"],
        ["content/scanner.js", "content/scanner.js"],
        ["lib/core.js", "lib/core.js"],
        ["lib/events.js", "lib/events.js"],
        ["lib/outbox.js", "lib/outbox.js"],
        ["lib/uploader.js", "lib/uploader.js"],
        ["ui/panel-helpers.js", "ui/panel-helpers.js"]
      ];
      for (const [srcRel, destRel] of filesToCopy) {
        const srcPath = path.resolve(rootDir, srcRel);
        const destPath = path.resolve(extensionOutDir, destRel);
        fs.mkdirSync(path.dirname(destPath), { recursive: true });
        fs.copyFileSync(srcPath, destPath);
      }
    }
  };
}

export default defineConfig({
  root: path.resolve(rootDir, "src", "panel"),
  base: "./",
  plugins: [react(), copyExtensionRuntimeAssets()],
  resolve: {
    alias: {
      "@panel-helpers": path.resolve(rootDir, "ui", "panel-helpers.js")
    }
  },
  build: {
    outDir: uiOutDir,
    emptyOutDir: true,
    sourcemap: false,
    cssCodeSplit: false,
    rollupOptions: {
      input: {
        panel: path.resolve(rootDir, "src", "panel", "panel.html")
      },
      output: {
        entryFileNames: "assets/panel-[hash].js",
        chunkFileNames: "assets/chunk-[hash].js",
        assetFileNames: "assets/[name]-[hash][extname]"
      }
    }
  }
});

