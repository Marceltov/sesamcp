// `{name}` placeholders in the config file's requests and headers, filled per login or per request. `{{` and `}}` are literal braces. In a
// JSON body a string that renders empty drops its key, so an optional form field left blank is not sent at all.

/** Variables by name, as `{name}` fills them in. */
export type Vars = Record<string, string>;
/** A JSON value. */
export type Json = string | number | boolean | null | Json[] | { [k: string]: Json };

/** Whether `o` has `k` of its own. */
export const has = (o: object, k: string): boolean => Object.hasOwn(o, k);
/** Whether `v` is a plain object: not null, not a list. */
export const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The functions a `vars:` entry may use: {"name": {"<function>": "<template>"}}. */
export const VAR_FUNCTIONS: Record<string, (s: string) => string> = {
  base64: s => Buffer.from(s).toString("base64"),
};

type Part = { text: string } | { name: string };

function parts(template: string): Part[] {
  const out: Part[] = [];
  let text = "";
  for (let i = 0; i < template.length; i++) {
    const c = template[i]!;
    if (c !== "{" && c !== "}") {
      text += c;
    } else if (template[i + 1] === c) {
      text += c;
      i++;
    } else {
      const end = c === "{" ? template.indexOf("}", i) : -1;
      if (end < 0) {
        throw new Error(c === "{" ? "expected '}' before end of string" : "single '}' encountered in a template");
      }
      const name = template.slice(i + 1, end);
      if (!/^[A-Za-z_]\w*$/.test(name)) {
        throw new Error(`only plain {name} placeholders are allowed, got {${name}}`);
      }
      out.push({ text }, { name });
      text = "";
      i = end;
    }
  }
  out.push({ text });
  return out;
}

/** Every placeholder name in a string, or in the strings of an object or list, recursively. */
export function placeholders(value: unknown): Set<string> {
  if (typeof value === "string") {
    return new Set(parts(value).flatMap(p => ("name" in p ? [p.name] : [])));
  }
  if (Array.isArray(value)) {
    return new Set(value.flatMap(v => [...placeholders(v)]));
  }
  if (isObject(value)) {
    return new Set(Object.values(value).flatMap(v => [...placeholders(v)]));
  }
  return new Set();
}

/** Fills the placeholders; a missing name is an error. */
export const render = (template: string, vars: Vars): string =>
  parts(template)
    .map(p => {
      if ("text" in p) {
        return p.text;
      }
      if (!has(vars, p.name)) {
        throw new Error(`{${p.name}} has no value`);
      }
      return vars[p.name];
    })
    .join("");

/** A JSON body with `{name}` filled in everywhere; a string that renders empty drops its key. */
export function renderJson(value: Json, vars: Vars): Json {
  if (typeof value === "string") {
    return render(value, vars);
  }
  if (Array.isArray(value)) {
    return value.map(v => renderJson(v, vars));
  }
  if (isObject(value)) {
    return Object.fromEntries(
      Object.entries(value)
        .map(([k, v]) => [k, renderJson(v, vars)] as const)
        .filter(([, v]) => v !== ""),
    );
  }
  return value;
}

/** The value at a dotted path, e.g. `data.0.token`: names into objects, numbers into lists. undefined when it isn't there. */
export function pick(data: unknown, path: string): unknown {
  for (const part of path.split(".")) {
    if (isObject(data) && has(data, part)) {
      data = data[part];
    } else if (Array.isArray(data) && /^\d+$/.test(part)) {
      data = data[Number(part)];
    } else {
      return undefined;
    }
  }
  return data;
}

/** A take path's selector matched more than one entry of the list. */
export class Ambiguous extends Error {}

// A part of a take path that picks one entry of a list: `data[company.id="x"]`, the name before it optional.
const SELECTOR = /^([^[\]"]*)\[([^[\]"=]+)="([^"]+)"\]$/;

/** The path split at the dots that stand outside a selector's brackets and quotes. */
function pathParts(path: string): string[] {
  const out: string[] = [];
  let part = "";
  let bracket = false;
  let quote = false;
  for (const c of path) {
    if (c === "." && !bracket) {
      out.push(part);
      part = "";
      continue;
    }
    if (bracket && c === '"') {
      quote = !quote;
    } else if (c === "[" && !quote) {
      bracket = true;
    } else if (c === "]" && !quote) {
      bracket = false;
    }
    part += c;
  }
  out.push(part);
  return out;
}

type TakePart = { name: string; select?: [field: string, value: string] };

/** A take path's parts: each a name, and the field and value its selector picks a list entry by. Throws for a selector that isn't
 * `name[field="value"]` with a value. */
export function takePath(path: string): TakePart[] {
  return pathParts(path).map(part => {
    if (!/[[\]"]/.test(part)) {
      return { name: part };
    }
    const m = SELECTOR.exec(part);
    if (!m) {
      throw new Error(`'${path}' is no path: a list entry is picked with name[field="value"]`);
    }
    return { name: m[1]!, select: [m[2]!, m[3]!] };
  });
}

/** A value as a selector compares it: a text, or a whole number. */
function text(v: unknown): string | undefined {
  if (typeof v === "string") {
    return v;
  }
  if (typeof v === "number" && Number.isInteger(v)) {
    return String(v);
  }
  return undefined;
}

/** The value at a take path: a dotted path as `pick` follows it, where `name[field="value"]` is the one entry of the list at `name` whose
 * `field` (a dotted path in the entry) is that text or number. undefined when it isn't there or no entry matches; throws Ambiguous when
 * more than one does. */
export function take(data: unknown, path: string): unknown {
  for (const { name, select } of takePath(path)) {
    if (name || !select) {
      data = pick(data, name);
      if (data === undefined) {
        return undefined;
      }
    }
    if (!select) {
      continue;
    }
    const [field, value] = select;
    const found = (Array.isArray(data) ? data : []).filter(entry => text(pick(entry, field)) === value);
    if (found.length > 1) {
      throw new Ambiguous(path);
    }
    if (!found.length) {
      return undefined;
    }
    data = found[0];
  }
  return data;
}

/** The config's `vars:` entries: each a function applied to a template. */
export type VarDefs = Record<string, Record<string, string>>;

/** The derived variables, e.g. {"basic": {"base64": "{user}:{token}"}}, added to `vars`. */
export function computeVars(defs: VarDefs, vars: Vars): Vars {
  const out = { ...vars };
  for (const [name, definition] of Object.entries(defs)) {
    const [fn, template] = Object.entries(definition)[0]!;
    out[name] = VAR_FUNCTIONS[fn]!(render(template, out));
  }
  return out;
}

/** The headers every request to the app carries for this grant: `upstream_headers` with `vars` derived. */
export function headersFor(service: { vars: VarDefs; upstream_headers: Vars }, grant: Vars): Vars {
  const vars = computeVars(service.vars, grant);
  return Object.fromEntries(Object.entries(service.upstream_headers).map(([name, value]) => [name.toLowerCase(), render(value, vars)]));
}
