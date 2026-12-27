// Put the exported pages where Flask serves them. They are committed.
import { cp, rm } from "node:fs/promises";

const target = new URL("../static/app/", import.meta.url);
await rm(target, { recursive: true, force: true });
await cp(new URL("./out/", import.meta.url), target, { recursive: true });
