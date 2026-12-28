// Put the exported pages where Flask serves them. They are committed.
import { cp, mkdir, readdir, rename, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const source = new URL("./out/", import.meta.url);
const targetUrl = new URL("../static/app/", import.meta.url);
const target = fileURLToPath(targetUrl);
await rm(targetUrl, { recursive: true, force: true });
await cp(source, targetUrl, { recursive: true });

// Next 16.5.3 joins the router's segment filename with the OS separator. On Windows the dots
// become backslashes, so __next.activity.__PAGE__.txt lands as activity/__next.activity/__PAGE__.txt.
// The browser asks for the dotted file; put it back flat so navigating the menu works.
async function flatten(dir, parts = []) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    const next = [...parts, entry.name];
    if (entry.isDirectory()) {
      await flatten(full, next);
      continue;
    }
    const start = next.findIndex((part, index) => index > 0 && part.startsWith("__next."));
    if (start === -1) continue;
    const dest = path.join(target, ...next.slice(0, start), next.slice(start).join("."));
    await mkdir(path.dirname(dest), { recursive: true });
    await rename(full, dest);
  }
}

async function removeEmpty(dir) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) await removeEmpty(path.join(dir, entry.name));
  }
  if (dir !== target && (await readdir(dir)).length === 0) await rm(dir, { recursive: true });
}

await flatten(target);
await removeEmpty(target);
