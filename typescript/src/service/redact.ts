// Field names the config takes out of the app's answers: wherever they stand in a JSON answer, error answers included, before a tool, a
// refusal or the upload route reads it. A removed field is gone; a masked text keeps its first and last few characters and the rest becomes
// `*` (all of it when it is that short). A masked field that holds no text (a number, an object) is removed; null stays null.
import { isObject } from "./credentials.js";
import { isText } from "./answer.js";
import type { Redact } from "./config.js";

/** Counted in characters (code points), as Python counts them. */
export function masked(text: string, first: number, last: number): string {
  const chars = Array.from(text);
  if (chars.length <= first + last) {
    return "*".repeat(chars.length);
  }
  return chars.slice(0, first).join("") + "*".repeat(chars.length - first - last) + chars.slice(chars.length - last).join("");
}

/** `value` with the config's fields removed or masked, wherever they stand in it. */
export function redacted(value: unknown, r: Redact): unknown {
  if (Array.isArray(value)) {
    return value.map(v => redacted(v, r));
  }
  if (!isObject(value)) {
    return value;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    if (r.remove.includes(k)) {
      continue;
    }
    const mask = Object.hasOwn(r.mask, k) ? r.mask[k] : undefined;
    if (mask) {
      if (v === null) {
        out[k] = null;
      } else if (typeof v === "string") {
        out[k] = masked(v, mask.first, mask.last);
      }
      continue;
    }
    out[k] = redacted(v, r);
  }
  return out;
}

/** A JSON body with the fields taken out; any other body as it came. */
function redactedJson(body: Uint8Array, r: Redact): Uint8Array {
  try {
    const json: unknown = JSON.parse(new TextDecoder().decode(body));
    if (!Array.isArray(json) && !isObject(json)) {
      return body;
    }
    const clean = redacted(json, r);
    return JSON.stringify(clean) === JSON.stringify(json) ? body : new TextEncoder().encode(JSON.stringify(clean));
  } catch {
    // not JSON: as it came
    return body;
  }
}

const some = (r: Redact) => r.remove.length > 0 || Object.keys(r.mask).length > 0;

/**
 * The app's answer with the fields taken out. Read up to `limit`; an answer over it keeps what was read, more than the limit, so whoever
 * reads it next refuses it as before.
 */
export async function redactAnswer(answer: Response, r: Redact, limit: number): Promise<Response> {
  const mime = (answer.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
  if (!some(r) || !answer.body || [204, 205, 304].includes(answer.status) || !isText(mime)) {
    return answer;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of answer.body) {
    chunks.push(chunk);
    size += chunk.length;
    if (size > limit) {
      break;
    }
  }
  let body: Uint8Array = Buffer.concat(chunks);
  if (size <= limit) {
    body = redactedJson(body, r);
  }
  const headers = new Headers(answer.headers);
  headers.delete("content-length");
  headers.delete("content-encoding");
  return new Response(new Uint8Array(body), { status: answer.status, statusText: answer.statusText, headers });
}
