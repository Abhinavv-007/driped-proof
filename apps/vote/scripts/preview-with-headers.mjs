import process from "node:process";
import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, resolve, sep } from "node:path";
import { pipeline } from "node:stream";
import { URL } from "node:url";

const root = resolve("dist");
const rootPrefix = `${root}${sep}`;
const configuredBase = process.env.VITE_BASE_PATH ?? "/";
const basePath = `/${configuredBase.replace(/^\/+|\/+$/g, "")}`.replace(/^\/$/u, "");
const securityHeaders = readFileSync(resolve(root, "_headers"), "utf8")
  .split(/\r?\n/)
  .map((line) => /^\s+([^:]+):\s*(.*)$/.exec(line))
  .filter((match) => match !== null)
  .map((match) => [match[1], match[2]]);
const contentTypes = new Map([
  [".css", "text/css; charset=utf-8"],
  [".html", "text/html; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".json", "application/json; charset=utf-8"],
  [".svg", "image/svg+xml"],
  [".woff", "font/woff"],
  [".woff2", "font/woff2"]
]);

const server = createServer((request, response) => {
  for (const [name, value] of securityHeaders) response.setHeader(name, value);
  let path;
  try {
    const pathname = decodeURIComponent(new URL(request.url ?? "/", "http://localhost").pathname);
    const relativePath =
      basePath !== "" && (pathname === basePath || pathname.startsWith(`${basePath}/`))
        ? pathname.slice(basePath.length) || "/"
        : pathname;
    path = resolve(root, `.${relativePath}`);
  } catch {
    response.writeHead(400).end();
    return;
  }
  if (path !== root && !path.startsWith(rootPrefix)) {
    response.writeHead(404).end();
    return;
  }
  if (!existsSync(path) || !statSync(path).isFile()) {
    if (extname(path) !== "") {
      response.writeHead(404).end();
      return;
    }
    path = resolve(root, "index.html");
  }
  response.setHeader("Content-Type", contentTypes.get(extname(path)) ?? "application/octet-stream");
  if (request.method === "HEAD") {
    response.writeHead(200).end();
    return;
  }
  pipeline(createReadStream(path), response, (error) => {
    if (error && !response.headersSent) response.writeHead(500).end();
  });
});

const port = Number(process.env.PORT ?? 4173);
server.listen(port, "127.0.0.1", () => {
  process.stdout.write(`Static preview with dist/_headers listening on http://127.0.0.1:${port}\n`);
});
