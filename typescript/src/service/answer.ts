// What the app answered, as a tool's result: JSON as structured content, text as text, a file as an image or an embedded resource. The
// app's 401 and 403 become errors that say what to do, instead of a bare HTTP error.
import { STATUS_CODES } from "node:http";
import type { CallToolResult } from "@modelcontextprotocol/server";
import { isObject } from "./credentials.js";

/** An error the model gets to read. */
export class ToolError extends Error {}

const IMAGES = ["image/png", "image/jpeg", "image/gif", "image/webp"]; // what clients show
const TEXT = ["json", "xml", "javascript", "yaml", "x-yaml", "x-ndjson", "x-www-form-urlencoded"].map(t => `application/${t}`);
/** Whether an answer of this media type is text a model can read. */
export const isText = (mime: string) => !mime || mime.startsWith("text/") || TEXT.includes(mime) || /\+(json|xml)$/.test(mime);

const EXTENSIONS: Record<string, string> = {
  "application/gzip": ".gz",
  "application/msword": ".doc",
  "application/pdf": ".pdf",
  "application/rtf": ".rtf",
  "application/vnd.ms-excel": ".xls",
  "application/vnd.oasis.opendocument.spreadsheet": ".ods",
  "application/vnd.oasis.opendocument.text": ".odt",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
  "application/zip": ".zip",
  "audio/mpeg": ".mp3",
  "audio/ogg": ".ogg",
  "image/avif": ".avif",
  "image/gif": ".gif",
  "image/heic": ".heic",
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "image/tiff": ".tiff",
  "image/webp": ".webp",
  "video/mp4": ".mp4",
  "video/webm": ".webm",
};
/** The media type a file name says. */
export const typeOf = (name: string): string =>
  Object.entries({ ...EXTENSIONS, "image/jpeg ": ".jpeg", "text/plain": ".txt", "text/csv": ".csv", "text/html": ".html", "message/rfc822": ".eml" })
    .find(([, ext]) => name.toLowerCase().endsWith(ext))?.[0]
    .trim() ?? "application/octet-stream";

/** The name a Content-Disposition gives, without any directory; filename* (RFC 5987) wins. */
export function filenameOf(disposition: string): string | null {
  const star = /filename\*\s*=\s*([\w-]+)'[^']*'([^;\s]+)/i.exec(disposition);
  const plain = /filename\s*=\s*(?:"([^"]*)"|([^;\s]+))/i.exec(disposition);
  let name: string;
  if (star) {
    const bytes = star[2]!.replace(/%([0-9a-f]{2})/gi, (_match, h: string) => String.fromCharCode(parseInt(h, 16)));
    try {
      name = new TextDecoder(star[1]).decode(Buffer.from(bytes, "latin1"));
    } catch {
      name = Buffer.from(bytes, "latin1").toString();
    }
  } else if (plain) {
    name = plain[1] || plain[2] || "";
  } else {
    return null;
  }
  // control characters (below a space) are taken out
  name = Array.from(name.split(/[/\\]/).at(-1)!, c => (c < " " ? "" : c)).join("").trim(); // prettier-ignore
  return ["", ".", ".."].includes(name) ? null : name;
}

/** Reads a stream, up to the limit. */
export async function readUpTo(body: ReadableStream<Uint8Array> | null, limit: number): Promise<Buffer | null> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of body ?? []) {
    size += chunk.length;
    if (size > limit) {
      return null;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/** An error's text; none when it is over the limit: an error that long says nothing, its status does. */
const errorText = async (r: Response, limit: number): Promise<string> => new TextDecoder().decode((await readUpTo(r.body, limit)) ?? new Uint8Array());

/** The app's own reason for an error answer, when it gives one. */
function message(text: string, status: number): string {
  try {
    const body: unknown = JSON.parse(text);
    if (!isObject(body)) {
      return typeof body === "string" ? body : JSON.stringify(body);
    }
    const found = body.message || body.detail || body.error;
    if (!found) {
      return JSON.stringify(body);
    }
    return typeof found === "string" ? found : JSON.stringify(found);
  } catch {
    return text.slice(0, 300) || `HTTP ${status}`;
  }
}

/** What an error tells about the app: its name, the path its API lives under, a hint where a permission is missing, and the size limit. */
export type App = { service: string; prefix: string; hint: string | undefined; limit: number };

/** 401 means the credential is gone (sign in again), 403 that it lacks a permission. */
export async function refuse(r: Response, method: string, url: string, app: App): Promise<void> {
  if (r.status !== 401 && r.status !== 403) {
    return;
  }
  const path = new URL(url).pathname;
  const what = `${method} ${app.prefix && path.startsWith(app.prefix) ? path.slice(app.prefix.length) : path}`;
  if (r.status === 401) {
    throw new ToolError(
      `${app.service} no longer accepts this login (${what}): it was revoked or expired. The person has to sign in again (reconnect the connector).`,
    );
  }
  const where = app.hint ? `${app.service} (${app.hint})` : app.service;
  throw new ToolError(
    `${app.service} refused ${what} (HTTP 403): ${message(await errorText(r, app.limit), 403)}. The person's login lacks the permission for this; they can widen it in ${where} or sign in again with one that has it.`,
  );
}

const text = (t: string): CallToolResult => ({ content: [{ type: "text", text: t }] });

async function failure(r: Response, limit: number): Promise<never> {
  let what = `HTTP error ${r.status}: ${r.statusText || STATUS_CODES[r.status] || ""}`;
  const location = r.headers.get("location");
  if (r.status >= 300 && r.status < 400 && location) {
    what += ` - Location: ${location}`;
  }
  const body = await errorText(r, limit);
  let shown = body;
  try {
    shown = JSON.stringify(JSON.parse(body));
  } catch {
    if (/html/i.test(r.headers.get("content-type") ?? "")) {
      shown = "";
    }
  }
  throw new ToolError(shown ? `${what} - ${shown.slice(0, 1000)}` : what);
}

/** The app's answer as the tool's result: JSON as structured content, text as text, an image as an image, another file as a resource. */
export async function result(r: Response, tool: string, limit: number): Promise<CallToolResult> {
  if (!r.ok) {
    return failure(r, limit);
  }
  const mime = (r.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
  if (!isText(mime)) {
    const declared = r.headers.get("content-length") ?? "";
    if (/^\d+$/.test(declared) && Number(declared) > limit) {
      await r.body?.cancel();
      throw new ToolError(`The file is ${declared} bytes, over this server's limit of ${limit} bytes.`);
    }
    const data = await readUpTo(r.body, limit);
    if (!data) {
      throw new ToolError(`The file is over this server's limit of ${limit} bytes.`);
    }
    if (!data.length) {
      return text("");
    }
    const blob = data.toString("base64");
    if (IMAGES.includes(mime)) {
      return { content: [{ type: "image", data: blob, mimeType: mime }] };
    }
    const name = filenameOf(r.headers.get("content-disposition") ?? "") ?? tool + (EXTENSIONS[mime] ?? ".bin");
    const uri = `file:///${encodeURIComponent(name)}`;
    return { content: [{ type: "resource", resource: { uri, mimeType: mime, blob } }] };
  }
  const read = await readUpTo(r.body, limit);
  if (!read) {
    throw new ToolError(`The answer is over this server's limit of ${limit} bytes.`);
  }
  const body = new TextDecoder().decode(read);
  let json: unknown;
  try {
    json = JSON.parse(body);
  } catch {
    return text(body);
  }
  return { ...text(JSON.stringify(json)), structuredContent: isObject(json) ? json : { result: json } };
}
