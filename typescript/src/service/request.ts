// The request an operation's arguments make: each where the spec puts it, in the style the spec gives it.
import { has, isObject } from "./credentials.js";
import type { Operation, Place } from "./operation.js";
import { ToolError } from "./answer.js";
import type { Node } from "./spec.js";

/** A tool's arguments. */
export type Args = Record<string, unknown>;
/** The request to the app, before the person's credential is added. */
export type Outgoing = { url: string; method: string; headers: Headers; body: string | FormData | Uint8Array<ArrayBuffer> | undefined };

/** A value as one parameter's text: null as Python writes it, an object as JSON. */
function scalar(v: unknown): string {
  if (v === null) {
    return "None";
  }
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

/** Unreserved characters only; a dot too is escaped, so no value can be a dot segment. */
const escaped = (s: string): string => encodeURIComponent(s).replace(/[!'()*.]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

function refuseDots(name: string, value: string): void {
  for (let i = 0, text = value; i < 32; i++) {
    if (text.split(/[/\\]/).some(s => s === "." || s === "..")) {
      break;
    }
    let next: string;
    try {
      next = decodeURIComponent(text);
    } catch {
      next = text.replace(/%2e/gi, ".").replace(/%2f/gi, "/").replace(/%5c/gi, "\\").replace(/%25/g, "%");
    }
    if (next === text) {
      return;
    }
    text = next;
  }
  throw new ToolError(`Path parameter '${name}' cannot contain dot segments`);
}

/** An empty value would address another resource: DELETE /pets/{id} would become DELETE /pets/. */
function empty(v: unknown): boolean {
  if (Array.isArray(v)) {
    return !v.length || v.some(empty);
  }
  return isObject(v) ? Object.values(v).every(empty) : v === "";
}

function pathValue(p: Place, value: unknown): string {
  const explode = p.explode === true;
  const enc = (v: unknown) => {
    const s = scalar(v);
    refuseDots(p.name, s);
    return escaped(s);
  };
  if (p.style === "matrix") {
    const n = escaped(p.name);
    if (Array.isArray(value)) {
      return explode ? value.map(v => `;${n}=${enc(v)}`).join("") : `;${n}=${value.map(enc).join(",")}`;
    }
    if (isObject(value)) {
      const pairs = Object.entries(value);
      return explode ? pairs.map(([k, v]) => `;${enc(k)}=${enc(v)}`).join("") : `;${n}=${pairs.flat().map(enc).join(",")}`;
    }
    return `;${n}=${enc(value)}`;
  }
  const label = p.style === "label";
  const sep = label && explode ? "." : ",";
  let out: string;
  if (Array.isArray(value)) {
    out = value.map(enc).join(sep);
  } else if (isObject(value)) {
    const pairs = Object.entries(value);
    out = explode ? pairs.map(([k, v]) => `${enc(k)}=${enc(v)}`).join(sep) : pairs.flat().map(enc).join(sep);
  } else {
    out = enc(value);
  }
  return label ? `.${out}` : out;
}

function simple(value: unknown, explode: boolean): string {
  if (Array.isArray(value)) {
    return value.map(scalar).join(",");
  }
  if (!isObject(value)) {
    return scalar(value);
  }
  const entries = Object.entries(value);
  return (explode ? entries.map(([k, v]) => `${k}=${scalar(v)}`) : entries.flat().map(scalar)).join(",");
}

const DELIMITERS: Record<string, string> = { spaceDelimited: " ", pipeDelimited: "|" };

function* query(p: Place, value: unknown): Generator<[string, string]> {
  const style = p.style ?? "form";
  const explode = p.explode ?? !(Array.isArray(value) && has(DELIMITERS, style));
  const sep = DELIMITERS[style] ?? ",";
  if (isObject(value)) {
    const pairs = Object.entries(value);
    if (!pairs.length) {
      return;
    }
    if (explode || style === "deepObject") {
      for (const [k, v] of pairs) {
        yield [style === "deepObject" ? `${p.name}[${k}]` : k, scalar(v)];
      }
    } else {
      yield [p.name, pairs.flat().map(scalar).join(sep)];
    }
  } else if (Array.isArray(value)) {
    if (explode) {
      for (const v of value) {
        yield [p.name, scalar(v)];
      }
    } else if (value.length) {
      yield [p.name, value.map(scalar).join(sep)];
    }
  } else {
    yield [p.name, scalar(value)];
  }
}

// RFC 6265 cookie octets; everything else is percent-encoded.
const cookieText = (v: unknown) => encodeURIComponent(scalar(v)).replace(/%(?:2[134]|2[6B]|3[ACDEF]|40|5[BDE]|60|7[BCD])/g, c => decodeURIComponent(c));
function cookies(p: Place, value: unknown): string[] {
  const explode = p.explode ?? true;
  const item = (v: unknown) => cookieText(v).replaceAll(",", "%2C").replaceAll("=", "%3D");
  if (Array.isArray(value)) {
    if (explode) {
      return value.map(v => `${p.name}=${cookieText(v)}`);
    }
    return value.length ? [`${p.name}=${value.map(item).join(",")}`] : [];
  }
  if (isObject(value)) {
    const pairs = Object.entries(value);
    if (explode) {
      return pairs.map(([k, v]) => `${k}=${cookieText(v)}`);
    }
    return pairs.length ? [`${p.name}=${pairs.flat().map(item).join(",")}`] : [];
  }
  return [`${p.name}=${cookieText(value)}`];
}

// -- bodies -------------------------------------------------------------------------------------------

/** A Content-Type without its parameters, in lower case. */
export const mediaType = (type: string): string => type.split(";")[0]!.trim().toLowerCase();
const isJson = (type: string) => mediaType(type) === "application/json" || mediaType(type).endsWith("+json");

function follow(schema: unknown, schemas: Record<string, Node>, open: string[]): [Node, string[]] {
  while (isObject(schema) && typeof schema.$ref === "string") {
    if (open.includes(schema.$ref)) {
      return [{}, open];
    }
    open = [...open, schema.$ref];
    schema = schemas[schema.$ref.split("/").at(-1)!];
  }
  return [isObject(schema) ? schema : {}, open];
}

/** Whether one of the schemas a value may follow satisfies a test. */
function any(schema: unknown, schemas: Record<string, Node>, test: (s: Node) => boolean, every = false, open: string[] = []): boolean {
  const [s, seen] = follow(schema, schemas, open);
  if (test(s)) {
    return true;
  }
  const within = (list: unknown) => (Array.isArray(list) ? list : []).map(m => any(m, schemas, test, every, seen));
  const all = within(s.allOf);
  return (every ? all.length > 0 && all.every(Boolean) : all.some(Boolean)) || within(s.anyOf).some(Boolean) || within(s.oneOf).some(Boolean);
}
const typeIs = (s: Node, t: string) => s.type === t || (Array.isArray(s.type) && s.type.includes(t));
const takesNull = (schema: unknown, schemas: Record<string, Node>) =>
  any(schema, schemas, s => s.nullable === true || typeIs(s, "null") || s.const === null || (s.type === undefined && Array.isArray(s.enum) && s.enum.includes(null)) || isFree(s), true); // prettier-ignore
/** The header a request body names its media type in. */
const CONTENT_TYPE = "content-type";

/** A schema that says nothing about the value. */
const isFree = (s: Node) => !["type", "$ref", "anyOf", "oneOf", "allOf", "enum", "const", "not", "if"].some(k => has(s, k));
const isObjectSchema = (schema: unknown, schemas: Record<string, Node>) =>
  any(schema, schemas, s => typeIs(s, "object") || has(s, "properties") || has(s, "additionalProperties"));

/** The text of a form's field: an object, or a list of them, is JSON. */
export const formText = (v: unknown): string => (typeof v === "object" && v !== null ? JSON.stringify(v) : scalar(v));

function urlencoded(op: Operation, body: Args): string {
  const out = new URLSearchParams();
  for (const [name, value] of Object.entries(body)) {
    const type = op.body!.encoding[name]?.contentType;
    const schema = isObject(op.body!.schema.properties) ? op.body!.schema.properties[name] : undefined;
    let json: boolean;
    if (typeof type === "string") {
      json = isJson(type);
    } else if (isObject(value) || value === null) {
      json = isObjectSchema(schema, op.schemas);
    } else {
      json = Array.isArray(value) && (value.some(isObject) || (!value.length && any(schema, op.schemas, s => isObjectSchema(s.items, op.schemas))));
    }
    if (json) {
      out.append(name, JSON.stringify(value));
    } else if (Array.isArray(value)) {
      for (const v of value) {
        out.append(name, v === null ? "" : scalar(v));
      }
    } else {
      out.append(name, value === null ? "" : formText(value));
    }
  }
  return out.toString();
}

function encode(op: Operation, body: unknown, headers: Headers): Outgoing["body"] {
  const { type } = op.body!;
  const media = mediaType(type);
  if (media === "multipart/form-data" && isObject(body)) {
    const form = new FormData(); // fetch names the boundary
    for (const [k, v] of Object.entries(body)) {
      // a list of texts is the field once per item
      const items = Array.isArray(v) && v.length && v.every(i => typeof i === "string") ? (v as string[]) : [formText(v)];
      for (const item of items) {
        form.append(k, item);
      }
    }
    return form;
  }
  if (media === "application/x-www-form-urlencoded" && isObject(body)) {
    headers.set(CONTENT_TYPE, media);
    return urlencoded(op, body);
  }
  if (isJson(type) || typeof body === "object") {
    headers.set(CONTENT_TYPE, media.includes("json") ? type : "application/json");
    return JSON.stringify(body);
  }
  headers.set(CONTENT_TYPE, type);
  return new TextEncoder().encode(scalar(body));
}

/** Whether the operation's body is a JSON object, the only place an undeclared argument can go. */
export function takesMore(op: Operation): boolean {
  if (!op.body || mediaType(op.body.type) !== "application/json") {
    return false;
  }
  return op.body.schema.type === "object" || has(op.body.schema, "properties");
}

/** Each argument in its place: the path, the query, a header, a cookie, or the body (a field of it, or all of it). */
function argumentsPlaced(op: Operation, args: Args) {
  const path: Record<string, string> = {};
  const search = new URLSearchParams();
  const headers = new Headers();
  const jar: string[] = [];
  const fields: Args = {};
  let whole: unknown;
  for (const [arg, value] of Object.entries(args)) {
    const p = op.places[arg];
    if (!p || value === undefined) {
      continue;
    }
    if (p.in === "body") {
      // null says "clear this field", where the API has that; elsewhere it is an argument left out
      if (value === null && !(isJson(op.body!.type) && takesNull(p.schema, op.schemas))) {
        continue;
      }
      if (op.body!.properties) {
        set(fields, p.name, value);
      } else {
        whole = value;
      }
    } else if (value === null) {
      continue;
    } else if (p.in === "path" && empty(value)) {
      throw new ToolError(`Path parameter '${arg}' cannot be empty`);
    } else if (p.in === "path") {
      path[p.name] = pathValue(p, value);
    } else if (p.in === "query") {
      for (const [k, v] of query(p, value)) {
        search.append(k, v);
      }
    } else if (p.in === "header") {
      headers.set(p.name, simple(value, p.explode === true));
    } else {
      jar.push(...cookies(p, value));
    }
  }
  return { path, search, headers, jar, fields, whole };
}

/** The request for these arguments; `extra` are the ones the spec doesn't declare, for the JSON body. */
export function build(op: Operation, base: string, args: Args, extra: Args = {}): Outgoing {
  const missing = Object.values(op.path_args).filter(a => args[a] === undefined || args[a] === null);
  if (missing.length) {
    throw new ToolError(`Missing required arguments: ${missing.join(", ")}`);
  }
  const placed = argumentsPlaced(op, args);
  const { path, search, headers, jar, whole } = placed;
  let { fields } = placed;
  if (jar.length) {
    headers.set("cookie", [headers.get("cookie"), ...jar].filter(Boolean).join("; "));
  }
  const queryText = search.size ? `?${encoded(search)}` : "";
  const url = base + op.path.replace(/\{([^{}]+)\}/g, (m, name: string) => (has(path, name) ? path[name]! : m)) + queryText;
  let body: Outgoing["body"];
  if (op.body) {
    const json = isJson(op.body.type);
    if (Object.keys(extra).length) {
      fields = { ...fields, ...(isObject(whole) ? whole : {}), ...extra };
    }
    const content = Object.keys(fields).length || (op.body.properties && op.body.required && json) ? fields : whole;
    if (content !== undefined) {
      body = encode(op, content, headers);
    }
  }
  return { url, method: op.method, headers, body };
}

const set = (o: Args, k: string, v: unknown) => Object.defineProperty(o, k, { value: v, writable: true, enumerable: true, configurable: true });
const encoded = (q: URLSearchParams) => q.toString().replaceAll("+", "%20");
