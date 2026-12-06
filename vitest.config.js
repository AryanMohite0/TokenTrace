import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@panel-helpers": path.resolve(rootDir, "ui", "panel-helpers.js")
    }
  },
  test: {
    environment: "jsdom",
    globals: false,
    include: ["tests/react/**/*.test.{js,jsx}"],
    setupFiles: ["tests/react/setup.js"]
  }
});

