// checkPeers, for one of an app's unit tests. SesaMCP's peers are exact so that npm refuses an install with another Better Auth, MCP SDK or
// zod beside SesaMCP's; an app that sets `legacy-peer-deps=true` switches that refusal off and gets two copies running side by side, which
// breaks quietly (a second Better Auth sees none of the first one's plugins). checkPeers makes the same check from what is installed: the
// kit's package.json and each peer's, found as Node finds them from the app's directory (its node_modules, then each parent's). It reads
// files only; it imports nothing, so it works the same under any test runner.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

type Manifest = {
  version?: string;
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
};

/** The package.json of `name` as Node resolves it from `dir`, or null when no node_modules up the tree holds it. */
function installed(dir: string, name: string): Manifest | null {
  for (let at = dir; ; at = dirname(at)) {
    const file = join(at, "node_modules", name, "package.json");
    if (existsSync(file)) {
      return JSON.parse(readFileSync(file, "utf8")) as Manifest;
    }
    if (dirname(at) === at) {
      return null;
    }
  }
}

/**
 * Throws, naming every mismatch, when a peer SesaMCP names is installed at another version than SesaMCP's, or not installed at all (an
 * optional peer, such as `next`, may be absent). `appDir` is where the app's package.json is; default the working directory, where a test
 * runner starts. `library` is whose peers are checked: a library built on SesaMCP passes its own name. Call it in one unit test, and don't set `legacy-peer-deps`.
 */
export function checkPeers(appDir: string = process.cwd(), library = "sesamcp"): void {
  const kit = installed(appDir, library);
  if (!kit) {
    throw new Error(`${library} is not installed in ${appDir}`);
  }
  const wrong: string[] = [];
  for (const [name, needed] of Object.entries(kit.peerDependencies ?? {})) {
    const got = installed(appDir, name);
    if (!got) {
      if (!kit.peerDependenciesMeta?.[name]?.optional) {
        wrong.push(`${name} is not installed, ${library} needs ${needed}`);
      }
    } else if (got.version !== needed) {
      wrong.push(`${name} ${got.version ?? "(no version)"} is installed, ${library} needs ${needed}`);
    }
  }
  // Better Auth's plugins are dependencies, not peers: npm installs them by itself. An app's own copy must still be the same version.
  for (const [name, needed] of Object.entries(kit.dependencies ?? {})) {
    if (!name.startsWith("@better-auth/")) {
      continue;
    }
    const got = installed(appDir, name);
    if (got && got.version !== needed) {
      wrong.push(`${name} ${got.version ?? "(no version)"} is installed, ${library} needs ${needed}`);
    }
  }
  if (wrong.length > 0) {
    throw new Error(`${library}'s peers don't match: ${wrong.join("; ")}. Install the versions ${library} names, together, and don't set legacy-peer-deps.`);
  }
}
