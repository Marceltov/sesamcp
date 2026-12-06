// One operation of the spec as a tool's input: its parameters and JSON body as one flat object, in plain JSON Schema, and where each
// argument goes in the request. The Python library generates the same inputs with FastMCP; the conformance suite compares what they send.
import { has, isObject } from "./credentials.js";
import type { Node, Spec } from "./spec.js";
import { convert, inlined, merged, reached, resolved, set, toDefs, withVariants, withoutReadOnly } from "./schema.js";

/** Where an argument goes in the request. */
export type Location = "path" | "query" | "header" | "cookie" | "body";
/** Where an argument goes, under which name, and how it is written there (OpenAPI's style and explode). */
export type Place = { in: Location; name: string; schema: Node; style?: string; explode?: boolean };
/** An operation's request body: its media type, its schema and encoding, and whether its fields are arguments of their own. */
export type Body = { type: string; required: boolean; schema: Node; encoding: Record<string, Node>; properties: boolean };
/** An operation of the spec as a tool: its input schema, where each argument goes, and its body. */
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
    const description = typeof p.description === "string" ? p.description : "";
    const place: Place = { in: where, name: p.name, schema };
    if (typeof p.style === "string") {
      place.style = p.style;
    }
    if (typeof p.explode === "boolean") {
      place.explode = p.explode;
    }
    seen.set(key, { ...place, required: p.required === true, description });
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

/** The argument a body that isn't an object of fields is sent as: named after its title. */
function wholeName(schema: Node): string {
  const title = typeof schema.title === "string" ? schema.title : "body";
  const whole = title.toLowerCase().replace(/[^a-z0-9_]/g, "_");
  return !whole || /^\d/.test(whole) ? "body_data" : whole;
}

/** The parameters as arguments; one whose name is taken (by a body field or another parameter) gets its place in its name. */
function paramArgs(params: Param[], taken: Set<string>) {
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
  return { properties, places, required, pathArgs };
}

/** The operation at `method` `path` of the spec as a tool named `name`; `item` is its path item, whose parameters it shares. */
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

  const whole = body && !body.properties ? wholeName(body.schema) : "";
  const taken = new Set([...Object.keys(fields), ...(whole ? [whole] : [])]);
  const { properties, places, required, pathArgs } = paramArgs(params, taken);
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

/** `s` as a tool name: letters, digits and single underscores. */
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
