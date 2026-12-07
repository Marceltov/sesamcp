// How often wrong logins may be tried: per address and per account, over all sign-ins. Kept in memory; a restart forgets.
import { BlockList, isIP } from "node:net";

const WINDOW = 15 * 60 * 1000;
/** Sign-in tries one client address has in a window of 15 minutes. */
export const PER_ADDRESS = 20;
/** Sign-in tries one account has in a window of 15 minutes. */
export const PER_ACCOUNT = 50; // higher: one who knows a name must not lock its person out with a few tries
const MAX_KEYS = 20_000;

/** Whom a request came from, as the socket says; httpServer fills it in. */
export const PEERS = new WeakMap<Request, string>();

// Who may say in X-Forwarded-For whom it speaks for: a proxy on this machine or network.
const PRIVATE = new BlockList();
for (const [net, bits] of [
  ["127.0.0.0", 8],
  ["10.0.0.0", 8],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
] as const) {
  PRIVATE.addSubnet(net, bits, "ipv4");
}
for (const [net, bits] of [
  ["::1", 128],
  ["fc00::", 7],
  ["fe80::", 10],
] as const) {
  PRIVATE.addSubnet(net, bits, "ipv6");
}

/** An address in one spelling, an IPv4 one written as IPv6 as IPv4. */
function ip(text: string): string | null {
  const t = text.trim().split("%")[0]!;
  if (isIP(t) === 4) {
    return t;
  }
  if (isIP(t) !== 6) {
    return null;
  }
  const host = new URL(`http://[${t}]/`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(host);
  if (!mapped) {
    return host;
  }
  const [high, low] = [parseInt(mapped[1]!, 16), parseInt(mapped[2]!, 16)];
  return [high >> 8, high & 255, low >> 8, low & 255].join(".");
}

function network(v6: string): string {
  const [head = "", tail] = v6.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const gap = tail === undefined ? 0 : 8 - left.length - right.length;
  return [...left, ...Array<string>(gap).fill("0"), ...right].slice(0, 4).join(":") + "::/64";
}

/** Who sent a request. A proxy appends whom it got the request from, so the entry that many `hops` from the end is the first a proxy
 * wrote; what stands before it is the client's own claim. An IPv6 network counts as one. */
export function address(req: Request, hops: number): string | null {
  let who = ip(PEERS.get(req) ?? "");
  if (!who) {
    return null;
  }
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded && PRIVATE.check(who, isIP(who) === 4 ? "ipv4" : "ipv6")) {
    const chain = forwarded.split(",");
    who = ip(chain[Math.max(0, chain.length - hops)]!) ?? who;
  }
  return isIP(who) === 6 ? network(who) : who;
}

/** The warning when the address counted is a proxy's: MCP_PROXY_HOPS counts one proxy too few. */
export const HOPS_HINT =
  "the address sign-ins are counted under is a private one, although X-Forwarded-For names another before it: MCP_PROXY_HOPS is probably too low, and everyone counts as one";

const isPrivate = (who: string) => PRIVATE.check(who, isIP(who) === 4 ? "ipv4" : "ipv6");

/** Whether the entry chosen is a proxy's: private, with another before it. */
export function tooFewHops(req: Request, hops: number): boolean {
  const peer = ip(PEERS.get(req) ?? "");
  const chain = req.headers.get("x-forwarded-for")?.split(",") ?? [];
  if (!peer || !isPrivate(peer) || chain.length <= hops) {
    return false;
  }
  const chosen = ip(chain[chain.length - hops]!);
  return chosen !== null && isPrivate(chosen);
}

/** Tries counted under keys (a client's address, an account), each with its own limit in a sliding window of 15 minutes. */
export class Limit {
  private tries = new Map<string, number[]>();

  /** Counts one try under every key, before it is checked: `at` gives it back when it was no wrong login. When a key is at its limit
   * nothing is counted, and `wait` is the seconds to wait. */
  reserve(keys: Map<string, number>): { at: number } | { wait: number } {
    const now = performance.now();
    let wait = 0;
    for (const [key, limit] of keys) {
      const left = (this.tries.get(key) ?? []).filter(t => t > now - WINDOW);
      if (left.length) {
        this.tries.set(key, left);
      } else {
        this.tries.delete(key);
      }
      if (left.length >= limit) {
        wait = Math.max(wait, Math.ceil((left[0]! + WINDOW - now) / 1000));
      }
    }
    if (wait) {
      return { wait };
    }
    for (const key of keys.keys()) {
      this.tries.set(key, [...(this.tries.get(key) ?? []), now]);
    }
    if (this.tries.size > MAX_KEYS) {
      for (const [key, t] of this.tries) {
        if (t.at(-1)! <= now - WINDOW) {
          this.tries.delete(key);
        }
      }
      for (const key of this.tries.keys()) {
        if (this.tries.size <= MAX_KEYS) {
          break;
        }
        this.tries.delete(key);
      }
    }
    return { at: now };
  }

  /** Takes back the try counted at `at` under every key: it was no wrong login. */
  giveBack(keys: Map<string, number>, at: number): void {
    for (const key of keys.keys()) {
      const left = this.tries.get(key) ?? [];
      const i = left.indexOf(at);
      if (i < 0) {
        continue;
      }
      left.splice(i, 1);
      if (!left.length) {
        this.tries.delete(key);
      }
    }
  }
}
