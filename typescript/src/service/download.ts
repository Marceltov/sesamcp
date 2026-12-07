// A file from a URL the model gave. It is downloaded by this server, so it is checked twice: https on a host the operator listed, and an
// address of that host that is public. The connection goes to the address that was checked (a second DNS answer can't change it),
// redirects are not followed, and the person's credential stays here.
import { lookup } from "node:dns/promises";
import { get, type RequestOptions } from "node:https";
import type { IncomingMessage } from "node:http";
import { BlockList, isIP, isIPv6 } from "node:net";
import { Readable } from "node:stream";
import { filenameOf, readUpTo, ToolError } from "./answer.js";
import { withoutTrailingSlashes } from "./urls.js";

const list = (ranges: string[]): BlockList => {
  const b = new BlockList();
  for (const r of ranges) {
    const [address, bits] = r.split("/") as [string, string];
    b.addSubnet(address, Number(bits), isIPv6(address) ? "ipv6" : "ipv4");
  }
  return b;
};
const PRIVATE = list(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]);
// This machine, link-local (a cloud's metadata), multicast, and everything else that isn't the public internet.
const NEVER = list([
  "0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24",
  "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
  "2002::/16", "3fff::/20", "fe80::/10", "fec0::/10", "ff00::/8",
]); // prettier-ignore

/** An IPv4 address written as IPv6 is that IPv4 address. */
function plain(address: string): string {
  if (!isIPv6(address) || address.includes("%")) {
    return address;
  }
  const short = new URL(`http://[${address}]/`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(short);
  if (!mapped) {
    return short;
  }
  const [a, b] = [parseInt(mapped[1]!, 16), parseInt(mapped[2]!, 16)];
  return [a >> 8, a & 255, b >> 8, b & 255].join(".");
}

/**
 * Whether a download may go to this IP address: never to a loopback, link-local or other special one, to a private one only with
 * `privateToo`.
 */
export function allowedAddress(raw: string, privateToo: boolean): boolean {
  const address = plain(raw);
  const kind = isIP(address);
  if (!kind || address.includes("%")) {
    return false;
  }
  const family = kind === 6 ? "ipv6" : "ipv4";
  return !NEVER.check(address, family) && (privateToo || !PRIVATE.check(address, family));
}

const open = (options: RequestOptions): Promise<IncomingMessage> => new Promise((done, fail) => get(options, done).on("error", fail));

/** The file at an https URL on one of `hosts`, up to `limit` bytes: its name and its bytes. */
export async function download(raw: string, hosts: string[], limit: number, privateToo: boolean): Promise<[string, Buffer<ArrayBuffer>]> {
  const url = URL.canParse(raw) ? new URL(raw) : null;
  const host = url?.hostname.replace(/^\[|\]$/g, "") ?? "";
  if (!url || url.protocol !== "https:" || url.port || url.username || url.password || !hosts.includes(host)) {
    throw new ToolError(`url must be https on one of: ${[...hosts].sort().join(", ")}.`);
  }
  let addresses: string[];
  try {
    addresses = (await lookup(host, { all: true })).map(a => a.address);
  } catch {
    throw new ToolError(`${host} could not be resolved.`);
  }
  if (!addresses.length || !addresses.every(a => allowedAddress(a, privateToo))) {
    throw new ToolError(`${host} has an address this server does not download from (private or local).`);
  }
  try {
    const r = await open({
      host: addresses[0],
      port: 443,
      path: url.pathname + url.search,
      headers: { host: url.host },
      ...(isIP(host) ? {} : { servername: host }),
      agent: false,
      signal: AbortSignal.timeout(60_000),
    });
    if (r.statusCode !== 200) {
      r.destroy();
      const moved = r.statusCode! >= 300 && r.statusCode! < 400 ? " (redirects are not followed)." : ".";
      throw new ToolError(`The download failed: HTTP ${r.statusCode}${moved}`);
    }
    const data = await readUpTo(Readable.toWeb(r) as ReadableStream<Uint8Array>, limit);
    if (!data) {
      throw new ToolError(`The file is over this server's limit of ${limit} bytes.`);
    }
    return [filenameOf(r.headers["content-disposition"] ?? "") ?? (lastPart(url.pathname) || "download"), Buffer.from(data)];
  } catch (e) {
    if (e instanceof ToolError) {
      throw e;
    }
    throw new ToolError(`The download failed: ${(e as NodeJS.ErrnoException).code ?? (e as Error).name}.`, { cause: e });
  }
}

function lastPart(path: string): string {
  const last = withoutTrailingSlashes(path).split("/").at(-1)!;
  try {
    return decodeURIComponent(last);
  } catch {
    return last;
  }
}
