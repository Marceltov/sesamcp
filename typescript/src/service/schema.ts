// JSON Schema as a tool's input takes it: OpenAPI 3.0's dialect in plain JSON Schema, references resolved or moved into `$defs`, and
// allOf, discriminators and read-only properties made into what clients understand.
import { has, isObject } from "./credentials.js";
import type { Node, Spec } from "./spec.js";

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
export function resolved(spec: Spec, node: unknown): Node {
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
export function toDefs(node: unknown): unknown {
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
/** Sets `k` on `o` as its own field, even when `k` is `__proto__`. */
export const set = (o: Node, k: string, v: unknown) => Object.defineProperty(o, k, { value: v, writable: true, enumerable: true, configurable: true });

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
export function withoutReadOnly(schema: Node, defs: Record<string, Node>): Node {
  const names = new Set<string>();
  for (const scope of scopes(schema, defs)) {
    const properties = isObject(scope.properties) ? Object.entries(scope.properties) : [];
    for (const [name, p] of properties) {
      if (isObject(p) && scopes(p, defs).some(s => s.readOnly)) {
        names.add(name);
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

/** An OpenAPI schema as JSON Schema: OpenAPI 3.0's own words (`v30`) rewritten, read-only fields left out, oneOf as anyOf. */
export function convert(input: unknown, v30: boolean, defs: Record<string, Node>): unknown {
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
export function inlined(root: Node): Node | null {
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
export function reached(from: unknown, defs: Record<string, Node>): Record<string, Node> {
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

/** One more of a field's schemas, unless the same one is there already. */
function addOnce(found: Record<string, Node[]>, field: string, schema: Node): void {
  const seen = found[field] ?? [];
  found[field] = seen;
  if (!seen.some(o => JSON.stringify(o) === JSON.stringify(schema))) {
    seen.push(schema);
  }
}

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
      for (const [p, s] of Object.entries((m.properties ?? {}) as Record<string, Node>).filter(([k]) => !has(own, k))) {
        fields.add(p);
        addOnce(found, p, s);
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
export function withVariants(defs: Record<string, Node>): Record<string, Node> {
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
export function merged(schema: Node, defs: Record<string, Node>): Node {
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
