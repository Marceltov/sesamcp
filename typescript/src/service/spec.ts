// The app's OpenAPI spec: where it comes from, the overlays that patch it, and which of its operations become tools.
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { find, type JSONValue } from "json-p3";
import { parse as parseYaml } from "yaml";
import { ConfigError, type OpenApi, type SpecSource } from "./config.js";
import { has, isObject, pick } from "./credentials.js";
import { slug } from "./operation.js";
import { hostOf, yamlWhere } from "./urls.js";
import type { Log } from "./login.js";

/** A node of the spec, or of a schema in it. */
export type Node = Record<string, unknown>;
/** An OpenAPI document: at least its paths. */
export type Spec = Node & { paths: Record<string, Node> };

/** A spec that can't be served, with the reason; the service answers with it instead of tools. */
export class SpecError extends Error {}

/** The spec in `text`, JSON or YAML; `origin` names where it came from in an error. */
export function parseSpec(text: string, origin: string): Spec {
  let spec: unknown;
  try {
    spec = JSON.parse(text);
  } catch {
    try {
      spec = parseYaml(text, { version: "1.1" });
    } catch (e) {
      throw new SpecError(`OpenAPI spec from ${origin} is neither JSON nor YAML${yamlWhere(e)}.`, { cause: e });
    }
  }
  if (!isObject(spec) || !isObject(spec.paths)) {
    throw new SpecError(`OpenAPI spec from ${origin} is not a valid OpenAPI document.`);
  }
  return spec as Spec;
}

function load(path: string, named = path): [Spec, string] {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new SpecError(`OpenAPI spec not found at ${path}.`);
  }
  return [parseSpec(text, named), named];
}

/**
 * GETs `url`, retrying connection errors and 5xx answers for up to `wait` seconds (the app and this server start together); any other error
 * answer won't fix itself and fails at once.
 */
async function get(url: string, wait: number, refusalOk = false): Promise<Response> {
  const until = Date.now() + wait * 1000;
  for (;;) {
    let problem: string;
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(30_000) });
      if (r.status < 500 && !r.ok && !refusalOk) {
        throw new SpecError(`${hostOf(url)} answered HTTP ${r.status}.`);
      }
      if (r.status < 500) {
        return r;
      }
      problem = `HTTP ${r.status}`;
    } catch (e) {
      if (e instanceof SpecError) {
        throw e;
      }
      problem = ((e as Error).cause as NodeJS.ErrnoException | undefined)?.code ?? (e as Error).name; // its text may quote the URL
    }
    if (Date.now() >= until) {
      throw new SpecError(`${hostOf(url)} not reachable after ${wait}s (${problem}).`);
    }
    await sleep(2000);
  }
}

async function releaseUrl(s: SpecSource): Promise<string> {
  const r = await get(s.version_url!, s.wait, Boolean(s.version_header));
  let version: unknown;
  if (s.version_header) {
    version = r.headers.get(s.version_header);
  } else {
    version = pick(await r.json().catch(() => null), s.version_field);
  }
  if (!version) {
    throw new SpecError(`${hostOf(s.version_url!)} ${s.version_header ? `sent no ${s.version_header} header` : `did not name a '${s.version_field}'`}.`);
  }
  return s.template!.replaceAll("{version}", String(version).replace(/^v/, ""));
}

/** The spec and where it came from. */
export async function resolveSpec(s: SpecSource, log: Log): Promise<[Spec, string]> {
  if (s.file) {
    return load(s.file);
  }
  if (s.url || s.version_url) {
    try {
      const url = s.url ?? (await releaseUrl(s));
      return [parseSpec(await (await get(url, s.url ? s.wait : 0)).text(), hostOf(url)), hostOf(url)];
    } catch (e) {
      if (!(e instanceof SpecError) || !s.bundled) {
        throw e;
      }
      log(`Could not download the OpenAPI spec: ${e.message} Falling back to the bundled ${basename(s.bundled)}, which may not match the running version.`);
    }
  }
  return load(s.bundled!, `${basename(s.bundled!)} (bundled)`);
}

// -- overlays: OpenAPI Overlay 1.0 (https://spec.openapis.org/overlay/v1.0.0.html) -----------------

// JSON's own `__proto__` key would set the prototype.
const put = (o: Node, k: string, v: unknown) => Object.defineProperty(o, k, { value: v, writable: true, enumerable: true, configurable: true });

function merge(target: Node, update: Node): void {
  for (const [k, v] of Object.entries(update)) {
    const old = has(target, k) ? target[k] : undefined;
    if (isObject(v) && isObject(old)) {
      merge(old, v);
    } else {
      put(target, k, Array.isArray(v) && Array.isArray(old) ? [...(old as unknown[]), ...structuredClone(v)] : structuredClone(v));
    }
  }
}

/** Takes out of `root` what `location` points at: a list's item, or an object's member. */
function removeAt(root: unknown, location: ReturnType<typeof find>[number]["location"]): void {
  const parent = location.slice(0, -1).reduce<unknown>((n, k) => (n as Record<string | number, unknown> | undefined)?.[k], root);
  const last = location.at(-1);
  if (Array.isArray(parent)) {
    parent.splice(Number(last), 1);
  } else if (isObject(parent) && last !== undefined) {
    delete parent[last];
  }
}

/**
 * The spec with the overlay's actions applied in order. A target that matches nothing is logged and skipped: the spec of another release of
 * the app may have been fixed, or renamed the operation.
 */
export function applyOverlay(input: Spec, overlay: unknown, log: Log): Spec {
  if (!isObject(overlay) || !String(overlay.overlay ?? "").startsWith("1.") || !Array.isArray(overlay.actions)) {
    throw new Error("not an OpenAPI Overlay 1.x document (overlay, actions)");
  }
  const spec = structuredClone(input);
  overlay.actions.forEach((action: unknown, i) => {
    const a = isObject(action) ? action : {};
    const { target, update } = a;
    const where = `action ${i + 1}`;
    if (typeof target !== "string") {
      throw new Error(`${where}: no target`);
    }
    let found: ReturnType<typeof find>;
    try {
      found = find(target, spec as unknown as JSONValue);
    } catch (e) {
      throw new Error(`${where}: '${target}' is not a JSONPath: ${(e as Error).message}`, { cause: e });
    }
    if (a.remove !== true && (typeof update !== "object" || update === null)) {
      throw new Error(`${where} (${target}): needs remove: true, or an object or list to update with`);
    }
    if (!found.length) {
      log(`overlay ${where}: ${target} matches nothing in this spec`);
    }
    if (a.remove === true) {
      // from the end, so removing one list item doesn't shift the next
      for (const { location } of found.reverse()) {
        removeAt(spec, location);
      }
      return;
    }
    for (const { value } of found) {
      if (Array.isArray(value)) {
        value.push(...(structuredClone(Array.isArray(update) ? update : [update]) as JSONValue[]));
      } else if (isObject(value) && isObject(update)) {
        merge(value, update);
      } else {
        throw new Error(`${where} (${target}): the target is no object or list to merge this into`);
      }
    }
  });
  return spec;
}

/** The spec with the overlay file at `path` applied. */
export function patched(spec: Spec, path: string, log: Log): Spec {
  try {
    const text = readFileSync(path, "utf8");
    let overlay: unknown;
    try {
      overlay = parseYaml(text, { version: "1.1" });
    } catch (e) {
      throw new Error(`not valid YAML${yamlWhere(e)}`, { cause: e });
    }
    return applyOverlay(spec, overlay, log);
  } catch (e) {
    throw new ConfigError(`overlay ${basename(path)}: ${(e as Error).message}`, { cause: e });
  }
}

// -- what the config says about it -------------------------------------------------------------------

/** `{spec.info.version}` filled from the loaded spec, or the part of it `match` captures. */
export function specValues(header: OpenApi["headers"][string], spec: Spec): string {
  const [text, pattern] = typeof header === "string" ? [header, null] : [header.value, header.match];
  return text.replace(/\{spec\.([\w.-]+)\}/g, (_match, path: string) => {
    const found = pick(spec, path);
    if (found === undefined) {
      throw new ConfigError(`openapi.headers: the spec holds no {spec.${path}}`);
    }
    if (!pattern) {
      return String(found);
    }
    const part = new RegExp(pattern).exec(String(found));
    if (!part) {
      throw new ConfigError(`openapi.headers: ${path} is '${String(found)}', which ${pattern} does not match`);
    }
    return part[1] ?? "";
  });
}

const isOperation = (v: unknown): v is Node => isObject(v) && has(v, "operationId");

/**
 * A misspelt operation in an annotation set would silently change nothing: refused where the config brings the spec. A spec the app brings
 * changes with its releases, and one renamed operation must not take every tool away: that is logged.
 */
export function checkNames(spec: Spec, o: OpenApi, log: Log): void {
  const operations = Object.values(spec.paths).flatMap(item => (isObject(item) ? Object.values(item) : []));
  const known = new Set(operations.filter(isOperation).map(op => op.operationId));
  for (const where of ["read_only", "destructive", "not_destructive", "open_world", "direct"] as const) {
    const unknown = o[where].filter(n => !known.has(n)).sort();
    if (!unknown.length) {
      continue;
    }
    const problem = `openapi.${where} names ${unknown.join(", ")}, which the spec does not have`;
    if (o.spec.file) {
      throw new ConfigError(problem);
    }
    log(problem);
  }
  // a guide may also go by its tool's name
  const named = new Set<string>();
  for (const [path, item] of Object.entries(spec.paths)) {
    for (const method of METHODS) {
      const op = isObject(item) ? item[method] : undefined;
      if (!isObject(op)) {
        continue;
      }
      const id = typeof op.operationId === "string" ? op.operationId : "";
      const endpoint = `${method}_${path}`;
      known.add(id);
      named.add((slug(id.split("__")[0] || (typeof op.summary === "string" && op.summary) || endpoint) || slug(endpoint)).slice(0, 56));
    }
  }
  const unknown = Object.keys(o.guides).filter(g => !known.has(g) && !named.has(g) && !named.has(g.replace(/_\d+$/, ""))).sort(); // prettier-ignore
  if (!unknown.length) {
    return;
  }
  const problem = `openapi.guides names ${unknown.join(", ")}, which the spec does not have`;
  if (o.spec.file) {
    throw new ConfigError(problem);
  }
  log(problem);
}

/** `/pets/{petId}` is in `pets`; with prefix `/api/`, `/api/documents/1/` in `documents`. */
export const toolsetOf = (path: string, prefix: string) =>
  (prefix && path.startsWith(prefix) ? path.slice(prefix.length) : path).split("/").find(Boolean)?.toLowerCase() ?? "";

/**
 * The enabled toolsets from MCP_TOOLSETS; null means every operation. Empty means the config's (or everything when it names none); `all`
 * means everything; `default` stands for the config's, so `default,feeds` adds to them.
 */
export function resolveToolsets(configured: string[] | undefined, env: string | undefined): Set<string> | null {
  const own = (configured ?? []).map(t => t.toLowerCase());
  const names = (env ?? "").toLowerCase().split(",").map(n => n.trim()).filter(Boolean); // prettier-ignore
  if (names.includes("all")) {
    return null;
  }
  if (!names.length) {
    return own.length ? new Set(own) : null;
  }
  return new Set(names.flatMap(n => (n === "default" ? own : [n])));
}

/** A variant's properties among the union's: an enum both have is one with the values of both; else the first variant's counts. */
function addVariantProperties(properties: Record<string, Node>, own: Record<string, Node>): void {
  for (const [name, prop] of Object.entries(own)) {
    const known = properties[name];
    if (known && Array.isArray(known.enum) && Array.isArray(prop.enum)) {
      properties[name] = { ...known, enum: [...new Set([...known.enum, ...prop.enum])] };
    } else {
      properties[name] ??= prop;
    }
  }
}

/**
 * One object schema for a body that is an allOf of objects and a oneOf of object variants: every variant's fields are offered, the
 * discriminator's values are merged, and its description says which fields each value needs. The API validates the body itself. Anything
 * else (a $ref, a variant that isn't an inline object) is left as it is.
 */
export function flattenUnion(schema: Node): Node {
  let parts: Node[] = [];
  if (Array.isArray(schema.allOf) && schema.allOf.length) {
    parts = schema.allOf as Node[];
  } else if (has(schema, "oneOf")) {
    parts = [schema];
  }
  if (!parts.length || parts.some(p => has(p, "$ref"))) {
    return schema;
  }
  const properties: Record<string, Node> = {};
  const required = new Set<string>();
  const needs: [string, unknown, string[]][] = [];
  const req = (n: Node) => (n.required ?? []) as string[];
  for (const part of parts) {
    const variants = (part.oneOf ?? []) as Node[];
    if (!variants.length) {
      Object.assign(properties, part.properties);
      req(part).forEach(r => required.add(r));
      continue;
    }
    if (variants.some(v => has(v, "$ref") || !has(v, "properties"))) {
      return schema;
    }
    req(variants[0]!).filter(r => variants.every(v => req(v).includes(r))).forEach(r => required.add(r)); // prettier-ignore
    for (const variant of variants) {
      const own = variant.properties as Record<string, Node>;
      addVariantProperties(properties, own);
      const tag = Object.keys(own).find(n => Array.isArray(own[n]!.enum) && own[n]!.enum.length === 1);
      if (tag) {
        needs.push([
          tag,
          (own[tag]!.enum as unknown[])[0],
          req(variant)
            .filter(r => r !== tag)
            .sort(),
        ]);
      }
    }
  }
  for (const [tag, value, rest] of needs) {
    const line = rest.length ? `\`${String(value)}\` needs ${rest.map(r => `\`${r}\``).join(", ")}` : `\`${String(value)}\``;
    properties[tag] = { ...properties[tag], description: [properties[tag]!.description, line].filter(Boolean).join("; ") };
  }
  return { type: "object", properties, ...(required.size ? { required: [...required].sort() } : {}) };
}

/** Where JSON is among the bodies an operation offers, only JSON, with its unions flattened. */
function jsonBody(op: Node): Node {
  const body = isObject(op.requestBody) ? op.requestBody : {};
  const json = isObject(body.content) ? body.content["application/json"] : undefined;
  if (!isObject(json)) {
    return op;
  }
  const flat = isObject(json.schema) ? { ...json, schema: flattenUnion(json.schema) } : json;
  return { ...op, requestBody: { ...body, content: { "application/json": flat } } };
}

const METHODS = ["get", "put", "post", "delete", "options", "head", "patch", "trace"];

/**
 * The operations that become tools, as [path, method, operation, path item]. Dropped: paths under `never_exposed`, toolsets not enabled,
 * and PUT wherever the same path has PATCH (a full replace needs every field re-sent; the partial update does the same job without
 * accidental resets).
 */
export function selected(spec: Spec, o: OpenApi, toolsets: Set<string> | null): { path: string; method: string; op: Node; item: Node }[] {
  return Object.entries(spec.paths).flatMap(([path, item]) => {
    if (!isObject(item) || o.never_exposed.some(p => path.startsWith(p))) {
      return [];
    }
    if (toolsets && !toolsets.has(toolsetOf(path, o.toolset_prefix))) {
      return [];
    }
    if (!Object.values(item).some(isOperation)) {
      return [];
    }
    return METHODS.filter(m => isObject(item[m]) && !(m === "put" && has(item, "patch"))).map(method => ({
      path,
      method: method.toUpperCase(),
      op: jsonBody(item[method] as Node),
      item,
    }));
  });
}
