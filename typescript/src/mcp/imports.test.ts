// An app with accounts of its own uses sesamcp/mcp alone. Its bundler follows every import, an optional one too, so nothing here may lead to
// the sign-in (and from there to nodemailer, which such an app doesn't install): the app's production build would fail, its tests wouldn't.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { expect, test } from "vitest";

function reach(file: string, seen = new Map<string, string[]>()): Map<string, string[]> {
  if (seen.has(file)) {
    return seen;
  }
  const found = [...readFileSync(file, "utf8").matchAll(/^(?:import|export)(?! type\b)[^;]*?from "([^"]+)"|\bimport\("([^"]+)"\)/gm)].map(m => m[1] ?? m[2]!);
  seen.set(file, found);
  for (const f of found) {
    if (f.startsWith(".")) {
      reach(join(dirname(file), f.replace(/\.js$/, ".ts")), seen);
    }
  }
  return seen;
}

test("sesamcp/mcp doesn't reach the sign-in or nodemailer", () => {
  const all = reach(join(import.meta.dirname, "index.ts"));
  expect([...all.keys()].filter(f => f.endsWith("signin/accounts.ts"))).toEqual([]);
  expect([...all.values()].flat()).not.toContain("nodemailer");
  expect(all.size).toBeGreaterThan(5);
});
