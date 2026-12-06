// The openapi section of the config: where the spec comes from, which operations become which tools, and what is taken out of the
// answers.
import { z } from "zod";
import { LIST, STRINGS, optional } from "./zod.js";

/** Where the spec comes from: a URL, a file, a release's URL found by the app's version, or the copy in the image. */
export const SPEC_SOURCE = z
  .strictObject({
    url: optional(z.string()),
    file: optional(z.string()),
    version_url: optional(z.string()),
    version_field: z.string().default("version"),
    version_header: optional(z.string()),
    template: optional(z.string()),
    bundled: optional(z.string()),
    wait: z.number().default(60),
  })
  .superRefine((s, ctx) => {
    if (!(s.url || s.file || (s.version_url && s.template) || s.bundled)) {
      ctx.addIssue({ code: "custom", message: "spec needs url, file, version_url with template, or bundled" });
    }
    if (!s.version_url !== !s.template) {
      ctx.addIssue({ code: "custom", message: "spec.version_url and spec.template go together" });
    }
  });
/** The spec's source, checked. */
export type SpecSource = z.infer<typeof SPEC_SOURCE>;

function groups(pattern: string): number | undefined {
  try {
    return new RegExp(`${pattern}|`).exec("")!.length - 1;
  } catch {
    return undefined;
  }
}
/** A header with part of a spec value: the group `match` captures replaces each `{spec.…}`. */
const SPEC_HEADER = z.strictObject({ value: z.string(), match: z.string() }).superRefine((h, ctx) => {
  const n = groups(h.match);
  if (n !== 1) {
    ctx.addIssue({ code: "custom", message: n === undefined ? "match is not a regular expression" : "match needs exactly one group" });
  }
});

/** How much of a masked text stays readable: its first and last characters. */
const MASK = z.strictObject({ first: z.int().nonnegative().default(0), last: z.int().nonnegative().default(0) });
/** Field names taken out of the app's JSON answers, at any depth: removed, or masked but for a few characters. */
const REDACT = z.strictObject({ remove: LIST, mask: z.record(z.string(), MASK).default({}) }).superRefine((r, ctx) => {
  const both = r.remove.filter(k => Object.hasOwn(r.mask, k)).sort();
  if (both.length) {
    ctx.addIssue({ code: "custom", message: `${both.join(", ")} is both to remove and to mask` });
  }
});
/** The fields taken out of the app's answers, checked. */
export type Redact = z.infer<typeof REDACT>;

/** The openapi section: the spec, the app's URL, and which operations become which tools. */
export const OPEN_API = z
  .strictObject({
    spec: SPEC_SOURCE,
    api_url: z.string(),
    name: optional(z.string()),
    toolsets: optional(z.array(z.string())),
    toolset_prefix: z.string().default(""),
    never_exposed: LIST,
    guides: STRINGS.default({}),
    overlays: LIST,
    headers: z.record(z.string(), z.union([z.string(), SPEC_HEADER])).default({}),
    max_file_bytes: z
      .int()
      .positive()
      .default(10 * 1024 * 1024),
    max_upload_bytes: z
      .int()
      .positive()
      .default(50 * 1024 * 1024),
    // `${HOSTS:-}` is a comma-separated text
    fetch_hosts: z.preprocess(
      v => (v === null || v === undefined || typeof v === "string" ? (v ?? "").split(",") : v),
      z.array(z.string()).transform(hosts => hosts.map(h => h.trim().toLowerCase()).filter(Boolean)),
    ),
    fetch_private: z.boolean().default(false),
    read_only: LIST,
    destructive: LIST,
    not_destructive: LIST,
    open_world: LIST,
    // list a few tools that find and call the operations, instead of every operation (ADR 0008)
    discovery: z.boolean().default(false),
    // with discovery: operations also listed as tools of their own
    direct: LIST,
    redact: REDACT.default({ remove: [], mask: {} }),
  })
  .superRefine((o, ctx) => {
    if (o.direct.length && !o.discovery) {
      ctx.addIssue({ code: "custom", path: ["direct"], message: "openapi.direct needs openapi.discovery: without it every operation is a tool of its own" });
    }
    const clash = o.direct.filter(n => ["search_tools", "call_read", "call_write", "call_destructive"].includes(n)).sort();
    if (clash.length) {
      ctx.addIssue({ code: "custom", path: ["direct"], message: `openapi.direct names ${clash.join(", ")}, which is the name of a discovery tool` });
    }
  });
/** The openapi section, checked. */
export type OpenApi = z.infer<typeof OPEN_API>;
