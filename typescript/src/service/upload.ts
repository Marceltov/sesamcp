// Files into the app: an operation with one binary form field becomes a tool that takes `filename` with `content_base64` or a `url`, and
// `POST /upload/{operation}` for a file too big to pass through a model.
import { has, isObject } from "./credentials.js";
import { readUpTo, refuse, ToolError, typeOf, type App } from "./answer.js";
import type { OpenApi } from "./config.js";
import { download } from "./download.js";
import type { Operation } from "./operation.js";
import { build, formText, mediaType, type Args, type Outgoing } from "./request.js";
import type { Node } from "./spec.js";
import { withoutTrailingSlashes } from "./urls.js";

const INPUTS: Record<string, Node> = {
  filename: { type: "string", description: "The file's name, with its extension." },
  content_base64: { type: "string", description: "The file's content, base64-encoded." },
  url: { type: "string", description: "Where this server downloads the file from instead (https)." },
};

const UPLOAD_ID: Node = { type: "string", description: "The upload_id from create_upload, once its file was sent: instead of content_base64 or url." };

/** A file for an upload: its name and its bytes. */
export type UploadFile = [name: string, data: Buffer<ArrayBuffer>];
/** A multipart operation's form: its one file field, and the fields that always have one value. */
export type Form = { field: string; many: boolean; constants: Args };

/** A file field: `format: binary` (OpenAPI 3.0), or `contentMediaType` without a `contentEncoding` (3.1, as FastAPI writes it). With an
 * encoding such as base64 the field is text the client encodes itself. */
export const isBinary = (s: unknown) =>
  isObject(s) && s.type === "string" && (s.format === "binary" || (has(s, "contentMediaType") && !has(s, "contentEncoding")));

/** Undefined unless the operation's multipart body has exactly one binary field. */
export function formOf(op: Operation): Form | undefined {
  if (!op.body || mediaType(op.body.type) !== "multipart/form-data") {
    return undefined;
  }
  const fields = Object.entries((isObject(op.body.schema.properties) ? op.body.schema.properties : {}) as Record<string, Node>);
  const single = fields.filter(([, s]) => isBinary(s));
  const many = fields.filter(([, s]) => isObject(s) && s.type === "array" && isBinary(s.items));
  const files = [...single, ...many];
  if (files.length !== 1) {
    return undefined;
  }
  const constants: Args = {};
  for (const [k, s] of fields) {
    if (isObject(s) && !isBinary(s)) {
      if (has(s, "const")) {
        constants[k] = s.const;
      } else if (Array.isArray(s.enum) && s.enum.length === 1) {
        constants[k] = s.enum[0];
      }
    }
  }
  return { field: files[0]![0], many: many.length > 0, constants };
}

const hiddenBy = (form: Form, name: string) => name === form.field || has(form.constants, name);

/** The operation as an upload tool, or the names of its own arguments that are in the way. */
export function uploadTool(op: Operation, form: Form, withUrl: boolean, withId: boolean): Operation | string[] {
  const hidden = (arg: string) => op.places[arg]?.in === "body" && hiddenBy(form, op.places[arg].name);
  const properties = Object.fromEntries(Object.entries(op.input.properties).filter(([k]) => !hidden(k)));
  const taken = Object.keys(INPUTS).filter(k => has(properties, k));
  if (taken.length) {
    return taken;
  }
  const inputs = Object.fromEntries(Object.entries(INPUTS).filter(([k]) => k !== "url" || withUrl));
  const places = Object.fromEntries(Object.entries(op.places).filter(([k]) => !hidden(k)));
  const input = {
    ...op.input,
    properties: { ...properties, ...inputs, ...(withId && !has(properties, "upload_id") ? { upload_id: UPLOAD_ID } : {}) },
    required: op.input.required.filter(r => !hidden(r)),
  };
  return { ...op, places, input };
}

/** The request with the file: path and query as ever, the body as the form. */
export function buildUpload(op: Operation, form: Form, base: string, args: Args, files: UploadFile[]): Outgoing {
  const elsewhere = Object.fromEntries(Object.entries(args).filter(([k]) => op.places[k]?.in !== "body"));
  const request = build({ ...op, body: undefined }, base, elsewhere);
  const body = new FormData();
  for (const [name, data] of files) {
    body.append(form.field, new Blob([data], { type: typeOf(name) }), name);
  }
  for (const [k, v] of Object.entries(form.constants)) {
    body.append(k, formText(v));
  }
  for (const [k, v] of Object.entries(args)) {
    if (op.places[k]?.in === "body" && v !== null) {
      for (const one of Array.isArray(v) ? v : [v]) {
        body.append(op.places[k].name, formText(one));
      }
    }
  }
  return { ...request, body };
}

/** The file a tool call brings; its inputs are taken out of the arguments. */
export async function fileOf(args: Args, o: OpenApi): Promise<UploadFile> {
  const { filename, content_base64: content, url } = args;
  for (const k of Object.keys(INPUTS)) {
    delete args[k];
  }
  const limit = o.max_upload_bytes;
  const given = (v: unknown): v is string => v !== undefined && v !== null;
  const name = typeof filename === "string" ? filename : "";
  if (given(url) === given(content) || (given(url) && !o.fetch_hosts.length)) {
    throw new ToolError(o.fetch_hosts.length ? "Give either content_base64 or url." : "Give content_base64.");
  }
  if (given(url)) {
    const [found, data] = await download(url, o.fetch_hosts, limit, o.fetch_private);
    return [name || found, data];
  }
  if (!name) {
    throw new ToolError("content_base64 needs a filename.");
  }
  const over = new ToolError(`The file is over this server's limit of ${limit} bytes.`);
  const text = typeof content === "string" ? content.replace(/\s/g, "") : "!";
  if (Math.floor((text.length * 3) / 4) - 2 > limit) {
    throw over;
  }
  if (text.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) {
    throw new ToolError("content_base64 is not valid base64.");
  }
  const data = Buffer.from(text, "base64");
  if (data.length > limit) {
    throw over;
  }
  return [name, data];
}

/** An operation that takes a file, and its form. */
export type Upload = { op: Operation; form: Form };

/** An upload's refusal: a JSON error with its status. */
const no = (status: number, error: string) => Response.json({ error }, { status });

/** The multipart body, read up to the limit; an answer when it is no such body or too large. */
async function multipartOf(req: Request, limit: number): Promise<FormData | Response> {
  const type = req.headers.get("content-type") ?? "";
  if (mediaType(type) !== "multipart/form-data") {
    return no(400, "send the file as multipart/form-data: no file found");
  }
  const declared = Number(req.headers.get("content-length") ?? 0);
  const raw = declared > limit ? null : await readUpTo(req.body, limit);
  if (!raw) {
    return no(413, `over this server's limit of ${limit} bytes`);
  }
  try {
    return await new Response(new Uint8Array(raw), { headers: { "content-type": type } }).formData();
  } catch {
    return no(400, "send the file as multipart/form-data");
  }
}

/** The files of a form, and its text fields (a field sent twice has both values). */
async function partsOf(sent: FormData): Promise<{ files: UploadFile[]; fields: Record<string, string[]> }> {
  const files: UploadFile[] = [];
  const fields: Record<string, string[]> = {};
  for (const [k, v] of sent) {
    if (typeof v === "string") {
      const values = fields[k] ?? [];
      values.push(v);
      fields[k] = values;
    } else {
      files.push([v.name || "file", Buffer.from(await v.arrayBuffer())]);
    }
  }
  return { files, fields };
}

/** The upload sent on to the app, and its answer passed back as it came, up to the limit. */
async function forwarded(r: Outgoing, app: App, send: (r: Outgoing) => Promise<Response>): Promise<Response> {
  const answer = await send(r);
  await refuse(answer, r.method, r.url, app);
  const headers = {
    "content-type": answer.headers.get("content-type") ?? "text/plain",
    "x-content-type-options": "nosniff",
    "content-security-policy": "sandbox", // the app's file, on the sign-in's own address
  };
  const bodiless = [204, 205, 304].includes(answer.status);
  const data = bodiless ? null : await readUpTo(answer.body, app.limit);
  if (!bodiless && !data) {
    return no(502, `The answer is over this server's limit of ${app.limit} bytes.`);
  }
  return new Response(data && new Uint8Array(data), { status: answer.status, headers });
}

/** POST /upload/{operation}, for whom the gate let through. `send` adds the person's credential. */
export async function uploadRoute(
  req: Request,
  uploads: Map<string, Upload>,
  o: OpenApi,
  app: App,
  send: (r: Outgoing) => Promise<Response>,
): Promise<Response> {
  const { pathname, searchParams } = new URL(req.url);
  let name = "";
  try {
    name = decodeURIComponent(pathname.slice("/upload/".length));
  } catch {
    // no name at all: not found
  }
  const found = uploads.get(name);
  if (!found) {
    return no(404, "no such upload operation");
  }
  const { op, form } = found;
  const args: Args = Object.fromEntries(searchParams);
  const wrong = Object.keys(args).filter(k => (has(op.places, k) ? op.places[k]!.in : "body") === "body");
  const missing = Object.entries(op.places)
    .filter(([k, p]) => p.in === "path" && !args[k])
    .map(([k]) => k);
  if (wrong.length || missing.length) {
    return no(400, `query: unknown ${JSON.stringify(wrong)}, missing ${JSON.stringify(missing)}`);
  }
  const sent = await multipartOf(req, o.max_upload_bytes);
  if (sent instanceof Response) {
    return sent;
  }
  const { files, fields } = await partsOf(sent);
  if (!files.length) {
    return no(400, "send the file as multipart/form-data: no file found");
  }
  if (files.length > 1 && !form.many) {
    return no(400, "send the file as multipart/form-data");
  }
  const bad = Object.keys(fields).filter(k => !has(op.places, k) || op.places[k]!.in !== "body");
  if (bad.length) {
    return no(400, `unknown form fields ${JSON.stringify(bad)}`);
  }
  try {
    return await forwarded(buildUpload(op, form, withoutTrailingSlashes(o.api_url), { ...args, ...fields }, files), app, send);
  } catch (e) {
    if (e instanceof ToolError) {
      return no(403, e.message);
    }
    return no(502, `the app is unreachable: ${(e as Error).name}`);
  }
}
