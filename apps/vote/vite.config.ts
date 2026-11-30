import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const appRoot = fileURLToPath(new URL(".", import.meta.url));

function clientSourceHash(): string {
  const hash = createHash("sha256");
  const visit = (directory: string) => {
    for (const entry of readdirSync(directory, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    )) {
      const path = resolve(directory, entry.name);
      if (entry.isDirectory()) visit(path);
      else {
        hash.update(path.slice(appRoot.length));
        hash.update(readFileSync(path));
      }
    }
  };
  visit(resolve(appRoot, "src"));
  hash.update(readFileSync(resolve(appRoot, "index.html")));
  hash.update(readFileSync(resolve(appRoot, "package.json")));
  return hash.digest("hex");
}

export default defineConfig({
  base: process.env.VITE_BASE_PATH ?? "/",
  plugins: [react(), tailwindcss()],
  define: {
    "import.meta.env.VITE_CLIENT_BUNDLE_HASH": JSON.stringify(
      process.env.VITE_CLIENT_BUNDLE_HASH ?? clientSourceHash()
    )
  },
  build: {
    target: "es2022"
  },
  server: {
    host: "127.0.0.1"
  }
});
