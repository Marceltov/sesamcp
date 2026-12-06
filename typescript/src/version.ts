import { createRequire } from "node:module";

/** This package's version. */
export const { version: VERSION } = createRequire(import.meta.url)("../package.json") as { version: string };
