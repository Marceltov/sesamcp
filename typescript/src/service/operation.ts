// One operation of the spec as a tool's input: its parameters and JSON body as one flat object, in plain JSON Schema, and where each
// argument goes in the request. The Python library generates the same inputs with FastMCP; the conformance suite compares what they send.
import { has, isObject } from "./credentials.js";
import type { Node, Spec } from "./spec.js";

export type Location = "path" | "query" | "header" | "cookie" | "body";
export type Place = { in: Location; name: string; schema: Node; style?: string; explode?: boolean };
export type Body = { type: string; required: boolean; schema: Node; encoding: Record<string, Node>; properties: boolean };
export type Operation = {
  name: string;
  /** The operationId, as the spec writes it. */
  id?: string;
  method: string;
  path: string;
  text: string;
  /** The tool's arguments. */
  input: { type: "object"; properties: Record<string, Node>; required: string[]; $defs?: Record<string, Node>; additionalProperties?: boolean };
  places: Record<string, Place>;
  /** The path parameters, argument name by parameter name. */
  path_args: Record<string, string>;
  body: Body | undefined;
  /** The spec's schemas, for what the request needs to know about a value. */
  schemas: Record<string, Node>;
};

const COMPONENT = "#/components/schemas/";
const DEF = "#/$defs/";
const unescapePointer = (s: string) => s.replaceAll("~1", "/").replaceAll("~0", "~");

/** What a pointer reaches; undefined when it isn't there. */
export function at(root: unknown, pointer: string): unknown {
  let node = root;
  for (const part of pointer.split("/")) {
    const key = unescapePointer(part);
    if (Array.isArray(node) && /^\d+$/.test(key)) {
      node = node[Number(key)];
    } else if (isObject(node) && has(node, key)) {
      node = node[key];
    } else {
      return undefined;
    }
  }
  return node;
}

/** The thing behind its `$ref`s, which must be in this document. */
function resolved(spec: Spec, node: unknown): Node {
  let hops = 0;
  while (isObject(node) && typeof node.$ref === "string") {
    if (!node.$ref.startsWith("#/")) {
      throw new Error(`External or non-local reference not supported: ${node.$ref}.`);
    }
    node = hops < 32 ? at(spec, node.$ref.slice(2)) : undefined;
    hops++;
  }
  return isObject(node) ? node : {};
}

/** The component schema a reference leads to, by the whole pointer behind it; "" for any other reference. */
function refTo(ref: unknown): string {
  if (typeof ref !== "string") {
    return "";
  }
  const prefix = [DEF, COMPONENT].find(p => ref.startsWith(p));
  return prefix ? ref.slice(prefix.length) : "";
}

/** References into the components become references into `$defs`. */
function toDefs(node: unknown): unknown {
  if (Array.isArray(node)) {
    return node.map(toDefs);
  }
  if (!isObject(node)) {
    return node;
  }
  const out: Node = {};
  for (const [k, v] of Object.entries(node)) {
    set(out, k, k === "$ref" && typeof v === "string" && v.startsWith(COMPONENT) ? DEF + v.slice(COMPONENT.length) : toDefs(v));
  }
  return out;
}
const set = (o: Node, k: string, v: unknown) => Object.defineProperty(o, k, { value: v, writable: true, enumerable: true, configurable: true });

// -- JSON Schema from OpenAPI's ------------------------------------------------------------------

const without = (o: Node, key: string): Node => Object.fromEntries(Object.entries(o).filter(([k]) => k !== key));

const DROPPED = new Set(["nullable", "discriminator", "readOnly", "writeOnly", "xml", "externalDocs", "deprecated"]);
const MAPS = new Set(["properties", "$defs", "patternProperties", "dependentSchemas"]);
const SINGLE = new Set(["items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames", "unevaluatedProperties"]);
const LISTS = new Set(["allOf", "anyOf", "oneOf", "prefixItems"]);

/** The schemas that describe the same value as this one: what its $ref reaches and its allOf members, each once. */
function scopes(schema: Node, defs: Record<string, Node>, seen = new Set<string>()): Node[] {
  const out = [schema];
  const ref = refTo(schema.$ref);
  if (ref && !seen.has(ref)) {
    seen.add(ref);
    const target = at(defs, ref);
    if (isObject(target)) {
      out.push(...scopes(target, defs, seen));
    }
  }
  for (const m of Array.isArray(schema.allOf) ? schema.allOf : []) {
    if (isObject(m)) {
      out.push(...scopes(m, defs, seen));
    }
  }
  return out;
}

/** An object without the properties only the server sets. */
function withoutReadOnly(schema: Node, defs: Record<string, Node>): Node {
  const names = new Set<string>();
  for (const scope of scopes(schema, defs)) {
    if (isObject(scope.properties)) {
      for (const [name, p] of Object.entries(scope.properties)) {
        if (isObject(p) && scopes(p, defs).some(s => s.readOnly)) {
          names.add(name);
        }
      }
    }
  }
  return names.size ? dropped(schema, names) : schema;
}
function dropped(schema: Node, names: Set<string>): Node {
  const out = { ...schema };
  if (isObject(out.properties)) {
    out.properties = Object.fromEntries(Object.entries(out.properties).filter(([k]) => !names.has(k)));
  }
  if (Array.isArray(out.required)) {
    out.required = out.required.filter(n => !names.has(n as string));
    if (!(out.required as unknown[]).length) {
      delete out.required;
    }
  }
  for (const k of ["allOf", "anyOf", "oneOf"]) {
    const members = out[k];
    if (Array.isArray(members)) {
      out[k] = members.map((m: unknown) => (isObject(m) ? dropped(m, names) : m));
    }
  }
  return out;
}

const NULL = { type: "null" };

/** OpenAPI 3.0's `nullable` and boolean exclusive bounds. */
function from30(schema: Node): Node {
  const { nullable, ...out } = schema;
  if (nullable) {
    if (typeof out.type === "string") {
      out.type = [out.type, "null"];
    } else if (Array.isArray(out.type)) {
      out.type = out.type.includes("null") ? out.type : [...(out.type as unknown[]), "null"];
    } else if (Array.isArray(out.oneOf)) {
      out.anyOf = [...(out.oneOf as unknown[]), NULL];
      delete out.oneOf;
    } else if (Array.isArray(out.anyOf)) {
      if (!out.anyOf.some(m => isObject(m) && m.type === "null")) {
        out.anyOf = [...(out.anyOf as unknown[]), NULL];
      }
    } else if (Array.isArray(out.allOf)) {
      out.anyOf = [{ allOf: out.allOf }, NULL];
      delete out.allOf;
    }
    if (Array.isArray(out.enum) && !out.enum.includes(null)) {
      out.enum = [...(out.enum as unknown[]), null];
    }
  }
  for (const [flag, bound] of [
    ["exclusiveMinimum", "minimum"],
    ["exclusiveMaximum", "maximum"],
  ] as const) {
    if (typeof out[flag] !== "boolean") {
      continue;
    }
    const on = out[flag];
    delete out[flag];
    if (on && bound in out) {
      out[flag] = out[bound];
      delete out[bound];
    }
  }
  return out;
}

/** Keeps a discriminator's tag mandatory once the keyword is dropped. */
function tagged(schema: Node): Node {
  const tag = isObject(schema.discriminator) ? schema.discriminator.propertyName : undefined;
  if (typeof tag !== "string") {
    return schema;
  }
  const out = { ...schema };
  const need = (m: unknown): unknown => {
    if (!isObject(m) || !(isObject(m.properties) && has(m.properties, tag))) {
      return m;
    }
    const required = Array.isArray(m.required) ? m.required : [];
    return required.includes(tag) ? m : { ...m, required: [...(required as unknown[]), tag] };
  };
  for (const k of ["anyOf", "oneOf"]) {
    const members = out[k];
    if (Array.isArray(members)) {
      out[k] = members.map(need);
    }
  }
  return out;
}

function convert(input: unknown, v30: boolean, defs: Record<string, Node>): unknown {
  if (!isObject(input)) {
    return input;
  }
  let schema: Node = withoutReadOnly(input, defs);
  if (v30) {
    schema = from30(schema);
  }
  if (has(schema, "oneOf")) {
    const { oneOf, ...rest } = schema;
    schema = { ...rest, anyOf: oneOf };
  }
  schema = tagged(schema);
  const out: Node = {};
  for (const [k, v] of Object.entries(schema)) {
    if (DROPPED.has(k)) {
      continue;
    }
    if (MAPS.has(k) && isObject(v)) {
      const map: Node = {};
      for (const [name, s] of Object.entries(v)) {
        set(map, name, convert(s, v30, defs));
      }
      out[k] = map;
    } else if (SINGLE.has(k)) {
      out[k] = convert(v, v30, defs);
    } else if (LISTS.has(k) && Array.isArray(v)) {
      out[k] = v.map(s => convert(s, v30, defs));
    } else {
      out[k] = v;
    }
  }
  return out;
}

// -- references into the schema itself --------------------------------------------------------------

const MAX_NODES = 100_000;
const MAX_DEPTH = 128;
const MAX_TEXT = 5_000_000;

class CannotInline extends Error {}

/** The schema with every reference replaced by what it names; some clients follow none. Null where that never ends, or gets too big. */
function inlined(root: Node): Node | null {
  const defs = (root.$defs ?? {}) as Record<string, Node>;
  let nodes = 0;
  const walk = (node: unknown, open: string[], depth: number): unknown => {
    if (++nodes > MAX_NODES || depth > MAX_DEPTH) {
      throw new CannotInline();
    }
    if (Array.isArray(node)) {
      return node.map(n => walk(n, open, depth + 1));
    }
    if (!isObject(node)) {
      return node;
    }
    const ref = refTo(node.$ref);
    if (ref) {
      const target = at(defs, ref);
      if (open.includes(ref) || target === undefined) {
        throw new CannotInline();
      }
      const base = walk(target, [...open, ref], depth + 1);
      const beside = walk(Object.fromEntries(Object.entries(node).filter(([k]) => k !== "$ref")), open, depth + 1) as Node;
      return isObject(base) ? { ...base, ...beside } : base;
    }
    const out: Node = {};
    for (const [k, v] of Object.entries(node)) {
      if (!(node === root && k === "$defs")) {
        set(out, k, walk(v, open, depth + 1));
      }
    }
    return out;
  };
  try {
    const out = walk(root, [], 0) as Node;
    return JSON.stringify(out).length > MAX_TEXT ? null : out;
  } catch (e) {
    if (e instanceof CannotInline) {
      return null;
    }
    throw e;
  }
}

/** The definitions these schemas reach, directly or through each other. */
function reached(from: unknown, defs: Record<string, Node>): Record<string, Node> {
  const names = new Set<string>();
  const look = (node: unknown): void => {
    if (Array.isArray(node)) {
      node.forEach(look);
    } else if (isObject(node)) {
      const name = refTo(node.$ref).split("/")[0]!;
      const key = unescapePointer(name);
      if (name && !names.has(key) && has(defs, key)) {
        names.add(key);
        look(defs[key]);
      }
      Object.values(node).forEach(look);
    }
  };
  look(from);
  return Object.fromEntries(Object.entries(defs).filter(([k]) => names.has(k)));
}

// -- a body made of several schemas -------------------------------------------------------------------

/** The schemas an allOf is made of, the last occurrence of each, the schema's own keywords last. */
function members(schema: Node, defs: Record<string, Node>, open: string[] = []): Node[] {
  const out = new Set<Node>();
  const add = (list: Node[]) => {
    for (const m of list) {
      out.delete(m);
      out.add(m);
    }
  };
  const { $ref, allOf, ...own } = schema;
  const name = refTo($ref);
  const target = name && !open.includes(name) ? at(defs, name) : undefined;
  if (isObject(target)) {
    add(members(target, defs, [...open, name]));
    const beside = without(schema, "$ref");
    if (Object.keys(beside).length) {
      add(members(beside, defs, open));
    }
  } else if (Array.isArray(allOf)) {
    for (const m of allOf) {
      if (isObject(m)) {
        add(members(m, defs, open));
      }
    }
    if (Object.keys(own).length) {
      add([own]);
    }
  } else {
    add([schema]);
  }
  return [...out];
}

const quoted = (v: string) => `'${v}'`;

/**
 * A schema whose `discriminator.mapping` names its variants, with their fields merged in as optional ones and the tag's description saying
 * which value takes which. Null when there is no such mapping.
 */
function variants(schema: Node, defs: Record<string, Node>): Record<string, Node> | null {
  const d = isObject(schema.discriminator) ? schema.discriminator : {};
  if (typeof d.propertyName !== "string" || !isObject(d.mapping)) {
    return null;
  }
  const own = (schema.properties ?? {}) as Record<string, Node>;
  const found: Record<string, Node[]> = {};
  const values: string[] = [];
  const uses: string[] = [];
  for (const [value, target] of Object.entries(d.mapping)) {
    let name = "";
    if (typeof target === "string") {
      name = refTo(target) || (/^#|\//.test(target) ? "" : target);
    }
    const subtype = name && has(defs, name) ? defs[name] : undefined;
    if (!isObject(subtype)) {
      continue;
    }
    const fields = new Set<string>();
    for (const m of members(subtype, defs)) {
      for (const [p, s] of Object.entries((m.properties ?? {}) as Record<string, Node>)) {
        if (has(own, p)) {
          continue;
        }
        fields.add(p);
        const seen = (found[p] ??= []);
        if (!seen.some(o => JSON.stringify(o) === JSON.stringify(s))) {
          seen.push(s);
        }
      }
    }
    values.push(quoted(value));
    if (fields.size) {
      uses.push(`${quoted(value)} uses ${[...fields].join(", ")}`);
    }
  }
  if (!values.length) {
    return null;
  }
  const properties: Record<string, Node> = { ...own };
  for (const [p, list] of Object.entries(found)) {
    properties[p] = list.length === 1 ? list[0]! : { anyOf: list };
  }
  let note = `Selects the variant. Accepted values: ${values.join(", ")}.`;
  if (uses.length) {
    note += ` ${uses.join("; ")}. Send only the fields belonging to the selected variant.`;
  }
  const tag = isObject(properties[d.propertyName]) ? properties[d.propertyName]! : { type: "string" };
  const text = typeof tag.description === "string" && tag.description;
  properties[d.propertyName] = { ...tag, description: text ? `${text} ${note}` : note };
  return properties;
}

/** The same for the definitions. A variant that is made of its parent keeps the parent's own fields only (`…Base`). */
function withVariants(defs: Record<string, Node>): Record<string, Node> {
  const out = { ...defs };
  const bases = new Map<string, string>();
  for (const [name, schema] of Object.entries(defs)) {
    if (!isObject(schema) || has(schema, "oneOf") || has(schema, "anyOf")) {
      continue;
    }
    const properties = variants(schema, defs);
    if (!properties) {
      continue;
    }
    const rest = without(schema, "discriminator");
    let base = `${name}Base`;
    while (has(defs, base) || has(out, base)) {
      base += "_";
    }
    out[name] = { ...rest, properties };
    out[base] = rest;
    bases.set(name, DEF + base.replaceAll("~", "~0").replaceAll("/", "~1"));
  }
  if (!bases.size) {
    return out;
  }
  for (const [name, schema] of Object.entries(out)) {
    if (!isObject(schema) || !Array.isArray(schema.allOf)) {
      continue;
    }
    out[name] = {
      ...schema,
      allOf: schema.allOf.map((m: unknown) => {
        const base = isObject(m) ? bases.get(refTo(m.$ref)) : undefined;
        return base ? { ...(m as Node), $ref: base } : m;
      }),
    };
  }
  return out;
}

/** A body's schema with its allOf merged: of two definitions of a field the later counts. */
function merged(schema: Node, defs: Record<string, Node>): Node {
  let out = schema;
  if (Array.isArray(schema.allOf)) {
    const properties: Record<string, Node> = {};
    const required = new Set<string>();
    for (const m of members(schema, defs)) {
      Object.assign(properties, m.properties);
      for (const r of (m.required ?? []) as string[]) {
        required.add(r);
      }
    }
    const rest = without(schema, "allOf");
    out = { ...rest, properties, ...(required.size ? { required: [...required] } : {}) };
  }
  const tag = variants(out, defs);
  if (!tag) {
    return out;
  }
  const rest = without(out, "discriminator");
  return { ...rest, properties: tag };
}

// -- the operation ----------------------------------------------------------------------------------

type Param = Place & { required: boolean; description: string };

function parameters(spec: Spec, op: Node, item: Node): Param[] {
  const seen = new Map<string, Param>();
  for (const raw of [...((op.parameters ?? []) as unknown[]), ...((item.parameters ?? []) as unknown[])]) {
    const p = resolved(spec, raw);
    const key = `${String(p.in)} ${String(p.name)}`;
    if (typeof p.name !== "string" || seen.has(key)) {
      continue;
    }
    const content = isObject(p.content) ? Object.values(p.content)[0] : undefined;
    const schema = { ...(toDefs(resolved(spec, p.schema ?? (isObject(content) ? content.schema : {}))) as Node) };
    if (p.example !== undefined && p.example !== null) {
      delete schema.examples;
      schema.example = p.example;
    }
    const where = ["path", "query", "header", "cookie"].includes(p.in as string) ? (p.in as Location) : "query";
    seen.set(key, {
      in: where,
      name: p.name,
      schema,
      ...(typeof p.style === "string" ? { style: p.style } : {}),
      ...(typeof p.explode === "boolean" ? { explode: p.explode } : {}),
      required: p.required === true,
      description: typeof p.description === "string" ? p.description : "",
    });
  }
  return [...seen.values()];
}

/** The first body an operation declares that has a schema. */
function bodyOf(spec: Spec, op: Node): (Body & { description: string }) | undefined {
  const body = resolved(spec, op.requestBody);
  for (const [type, media] of Object.entries(isObject(body.content) ? body.content : {})) {
    if (!isObject(media) || !isObject(media.schema) || !Object.keys(media.schema).length) {
      continue;
    }
    return {
      type,
      required: body.required === true,
      schema: toDefs(resolved(spec, media.schema)) as Node,
      encoding: (media.encoding ?? {}) as Record<string, Node>,
      properties: false,
      description: typeof body.description === "string" ? body.description : "",
    };
  }
  return undefined;
}

const described = (schema: Node, text: string): Node => (text && !schema.description ? { ...schema, description: text } : schema);

export function operation(spec: Spec, name: string, method: string, path: string, op: Node, item: Node): Operation {
  const components = isObject(spec.components) && isObject(spec.components.schemas) ? spec.components.schemas : {};
  const schemas = toDefs(components) as Record<string, Node>;
  const params = parameters(spec, op, item);
  const raw = bodyOf(spec, op);
  const own = { ...schemas, ...((raw?.schema.$defs ?? {}) as Record<string, Node>) };
  const body = raw && { ...raw, schema: merged(described(raw.schema, raw.description), own) };
  const fields = ((body && isObject(body.schema.properties) && body.schema.properties) || {}) as Record<string, Node>;
  if (body) {
    body.properties = Object.keys(fields).length > 0;
  }

  let whole = "";
  if (body && !body.properties) {
    const title = typeof body.schema.title === "string" ? body.schema.title : "body";
    whole = title.toLowerCase().replace(/[^a-z0-9_]/g, "_");
    if (!whole || /^\d/.test(whole)) {
      whole = "body_data";
    }
  }
  const taken = new Set([...Object.keys(fields), ...(whole ? [whole] : [])]);
  const twice = new Set(params.map(p => p.name).filter((n, _i, all) => taken.has(n) || all.indexOf(n) !== all.lastIndexOf(n)));

  const properties: Record<string, Node> = {};
  const places: Record<string, Place> = {};
  const required: string[] = [];
  const pathArgs: Record<string, string> = {};
  for (const { required: needed, description, ...place } of params) {
    const arg = twice.has(place.name) ? `${place.name}__${place.in}` : place.name;
    let schema = described(place.schema, description);
    if (arg !== place.name) {
      const where = `(${place.in[0]!.toUpperCase()}${place.in.slice(1)} parameter)`;
      schema = { ...schema, description: typeof schema.description === "string" ? `${schema.description} ${where}` : where };
    }
    set(properties, arg, schema);
    set(places, arg, place);
    if (needed) {
      required.push(arg);
    }
    if (place.in === "path") {
      pathArgs[place.name] = arg;
    }
  }
  for (const [field, schema] of Object.entries(fields)) {
    set(properties, field, schema);
    set(places, field, { in: "body", name: field, schema });
  }
  if (whole) {
    set(properties, whole, body!.schema);
    set(places, whole, { in: "body", name: whole, schema: body!.schema });
  }
  if (body?.required) {
    required.push(...(whole ? [whole] : ((body.schema.required ?? []) as string[])));
  }

  const v30 = String(spec.openapi ?? "").startsWith("3.0");
  const defs = reached(properties, withVariants(own));
  // Only a body's fields are properties of an object, so only they can be the server's to set.
  const sent = withoutReadOnly({ properties: fields, required: required.filter(r => has(fields, r)) }, own);
  const left = (sent.properties ?? {}) as Record<string, Node>;
  const input: Node = { type: "object", properties: {}, required: required.filter(r => !has(fields, r) || ((sent.required ?? []) as string[]).includes(r)) };
  for (const [arg, schema] of Object.entries(properties)) {
    if (has(fields, arg) && !has(left, arg)) {
      continue;
    }
    set(input.properties as Node, arg, convert(schema, v30, defs));
  }
  const kept = Object.fromEntries(Object.entries(defs).map(([k, s]) => [k, convert(s, v30, defs)]));
  if (Object.keys(kept).length) {
    input.$defs = kept;
  }

  const text = [op.description, op.summary].find(t => typeof t === "string" && t) ?? `Executes ${method} ${path}`;
  const b = body && { type: body.type, required: body.required, schema: body.schema, encoding: body.encoding, properties: body.properties };
  return { name, method, path, text: String(text), input: (inlined(input) ?? input) as Operation["input"], places, path_args: pathArgs, body: b, schemas: own };
}

export const slug = (s: string) =>
  s
    .replace(/[\s\-.]+/g, "_")
    .replace(/[^a-zA-Z0-9_]/g, "")
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "");

/** The tools' names: the operationId (up to `__`), or the summary, or the endpoint; a name taken gets a number. */
export function namer(): (method: string, path: string, op: Node) => string {
  const used = new Map<string, number>();
  return (method, path, op) => {
    const id = typeof op.operationId === "string" && op.operationId ? op.operationId.split("__")[0]! : "";
    const endpoint = `${method}_${path}`;
    const name = (slug(id || (typeof op.summary === "string" && op.summary) || endpoint) || slug(endpoint)).slice(0, 56);
    let n = (used.get(name) ?? 0) + 1;
    let unique = n === 1 ? name : `${name}_${n}`;
    while (n > 1 && used.has(unique)) {
      unique = `${name}_${++n}`;
    }
    used.set(name, n);
    if (unique !== name) {
      used.set(unique, 1);
    }
    return unique;
  };
}
