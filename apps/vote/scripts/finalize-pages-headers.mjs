import process from "node:process";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { URL } from "node:url";

const configuredBase = process.env.VITE_BALLOT_API ?? "https://ballot-api.driped.in";
const apiOrigin = new URL(configuredBase).origin;
const headersPath = resolve("dist/_headers");
const headers = await readFile(headersPath, "utf8");
await writeFile(headersPath, headers.replaceAll("__BALLOT_API_ORIGIN__", apiOrigin));
