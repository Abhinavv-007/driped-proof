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
const hostConfig = basePath === "" ? root : resolve("dist-host");
const headerLines = readFileSync(resolve(hostConfig, "_headers"), "utf8").split(/\r?\n/u);
const headerSelector = headerLines.find((line) => line.startsWith("/")) ?? "/*";
const securityHeaders = headerLines
  .map((line) => /^\s+([^:]+):\s*(.*)$/u.exec(line))
  .filter((match) => match !== null)
  .map((match) => [match[1], match[2]]);
const redirects = existsSync(resolve(hostConfig, "_redirects"))
  ? readFileSync(resolve(hostConfig, "_redirects"), "utf8")
      .split(/\r?\n/u)
      .map((line) => {
        const match = /^\s*(\S+)\s+(\S+)\s+200\s*$/u.exec(line);
        return match === null ? undefined : { from: match[1], to: match[2] };
      })
      .filter((redirect) => redirect !== undefined)
  : [];
const globPattern = (path) =>
  new RegExp(`^${path.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&").replaceAll("\\*", ".*")}$`, "u");
const headerPattern = globPattern(headerSelector);
const matchingRedirect = (pathname) =>
  redirects.find(({ from }) => globPattern(from).test(pathname));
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
  let path;
  try {
    const requestUrl = new URL(request.url ?? "/", "http://localhost");
    const pathname = decodeURIComponent(requestUrl.pathname);
    if (basePath !== "" && pathname !== basePath && !pathname.startsWith(`${basePath}/`)) {
      response.writeHead(404).end();
      return;
    }
    const relativePath =
      basePath !== "" && (pathname === basePath || pathname.startsWith(`${basePath}/`))
        ? pathname.slice(basePath.length) || "/"
        : pathname;
    path = resolve(root, `.${relativePath}`);
    const redirect = matchingRedirect(pathname);
    if (headerPattern.test(pathname)) {
      for (const [name, value] of securityHeaders) response.setHeader(name, value);
    }
    if (relativePath === "/") path = resolve(root, "index.html");
    else if (!existsSync(path) || !statSync(path).isFile()) {
      if (extname(path) !== "" || (basePath !== "" && redirect === undefined)) {
        response.writeHead(404).end();
        return;
      }
      if (redirect !== undefined) {
        const target = new URL(redirect.to, requestUrl);
        if (target.pathname.endsWith("/index.html")) {
          response
            .writeHead(308, {
              location:
                target.pathname.replace(/index\.html$/u, "") + (target.search || requestUrl.search)
            })
            .end();
          return;
        }
        const targetPath =
          basePath !== "" && target.pathname.startsWith(`${basePath}/`)
            ? target.pathname.slice(basePath.length) || "/"
            : target.pathname;
        path = targetPath === "/" ? resolve(root, "index.html") : resolve(root, `.${targetPath}`);
      } else {
        path = resolve(root, "index.html");
      }
    }
  } catch {
    response.writeHead(400).end();
    return;
  }
  if (path !== root && !path.startsWith(rootPrefix)) {
    response.writeHead(404).end();
    return;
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
  process.stdout.write(`Static preview with host Pages rules on http://127.0.0.1:${port}\n`);
});
