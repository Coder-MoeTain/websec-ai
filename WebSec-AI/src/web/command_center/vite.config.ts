import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "node:path";

/** Nested SPA deep-links for StaticFiles mounts (e.g. /command-center/activity-log/). */
function spaDeepLinkDirs(dirs: string[]): Plugin {
  return {
    name: "spa-deep-link-dirs",
    closeBundle() {
      const outDir = path.resolve(__dirname, "../static/command_center");
      const index = path.join(outDir, "index.html");
      if (!fs.existsSync(index)) return;
      for (const dir of dirs) {
        const targetDir = path.join(outDir, dir);
        fs.mkdirSync(targetDir, { recursive: true });
        fs.copyFileSync(index, path.join(targetDir, "index.html"));
      }
    },
  };
}

export default defineConfig({
  plugins: [
    react(),
    spaDeepLinkDirs([
      "activity-log",
      "chat",
      "research",
      "evidence",
      "findings",
      "tasks",
      "assets",
      "coverage",
      "workspace",
      "executions",
      "llm",
      "llm-records",
      "agents",
      "chatbot",
      "approvals",
      "notifications",
      "logs",
      "human-validation",
      "artex",
    ]),
  ],
  base: "/command-center/",
  build: {
    outDir: path.resolve(__dirname, "../static/command_center"),
    emptyOutDir: true,
    sourcemap: true,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8000",
      "/health": "http://127.0.0.1:8000",
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
  },
});
