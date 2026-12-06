// What conformance/test_uploads.py can't reach over HTTP: time running out, a body that breaks off, and what is left on disk.
import { existsSync, mkdirSync, mkdtempSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { plainName, uploadOwner, Uploads, type NewUpload } from "./index.js";

let now = 0;
let dir = "";
let uploads: Uploads;
const open = (o: object = {}) =>
  new Uploads({
    dir,
    url: t => `https://x.test/uploads/${t}`,
    maxBytes: 100,
    ttlSeconds: 60,
    now: () => now,
    ...o,
  });
beforeEach(() => {
  now = Date.UTC(2026, 10, 29);
  dir = join(mkdtempSync(join(process.env.DATA_DIR!, "up-")), "waiting");
  uploads = open();
});

async function create(size?: number): Promise<NewUpload> {
  const made = await uploads.create("ada", { filename: "a.3mf", size });
  if ("error" in made) {
    throw new Error(made.error);
  }
  return made;
}
const put = (u: NewUpload, body: string | ReadableStream = "hello") =>
  uploads.receive(new Request(u.upload_url, { method: "PUT", body, duplex: "half" } as RequestInit), u.upload_url.split("/").at(-1)!);
const take = async (u: NewUpload) => uploads.take("ada", [u.upload_id]);
/** Waits until the event loop has run what was waiting. */
const tick = () => new Promise(go => setImmediate(go));

describe("Uploads over time", () => {
  it("expires, with its file", async () => {
    const [sent, waiting] = [await create(), await create()];
    expect((await put(sent)).status).toBe(201);
    expect(statSync(join(dir, sent.upload_id)).mode & 0o777).toBe(0o600);
    now += 60_000;
    expect((await put(waiting)).status).toBe(404);
    expect(await take(sent)).toHaveProperty("error");
    expect(uploads.open).toBe(0);
    expect(readdirSync(dir)).toEqual([]);
  });

  it("keeps a file that is in use past its time, and gives it up afterwards", async () => {
    const u = await create();
    await put(u);
    const taken = await take(u);
    if ("error" in taken) {
      throw new Error(taken.error);
    }
    expect(await take(u)).toEqual({ error: `upload ${u.upload_id} is in use` });
    now += 60_000;
    await create();
    expect(existsSync(taken.files[0]!.path)).toBe(true);
    await taken.done(false);
    await taken.done(true);
    await create();
    expect(existsSync(taken.files[0]!.path)).toBe(false);
  });

  it("forgets a body that breaks off, and takes the file again", async () => {
    const u = await create();
    const broken = new ReadableStream({
      start: c => c.enqueue(new Uint8Array(50)),
      pull: c => c.error(new Error("gone")),
    });
    expect((await put(u, broken)).status).toBe(400);
    expect(readdirSync(dir)).toEqual([]);
    expect((await put(u, "x".repeat(100))).status).toBe(201);
  });

  it("drops a body that never ends once the time is up", async () => {
    uploads = open({ ttlSeconds: 0.05, now: Date.now });
    const u = await create();
    const endless = new ReadableStream({
      start: c => c.enqueue(new Uint8Array(10)),
    });
    expect((await put(u, endless)).status).toBe(404);
    expect(uploads.open).toBe(0);
    expect(readdirSync(dir)).toEqual([]);
  });

  it("takes no part of a file when the timer is ahead of the clock", async () => {
    uploads = open({ ttlSeconds: 0.05 }); // the clock stands still, the timer doesn't
    const u = await create();
    const endless = new ReadableStream({
      start: c => c.enqueue(new Uint8Array(10)),
    });
    expect((await put(u, endless)).status).toBe(404);
    expect(await take(u)).toHaveProperty("error");
    expect(readdirSync(dir)).toEqual([]);
  });
});

describe("Uploads, one file at a time", () => {
  it("keeps a file that comes the moment another was refused", async () => {
    let met = 0;
    for (let i = 0; i < 200 || (met === 0 && i < 5000); i++) {
      const u = await create(5);
      const refused = put(u, "four");
      let next = 409;
      const until = performance.now() + 3000; // a busy disk may take its time
      for (let n = 0; next === 409 && performance.now() < until; n++) {
        await tick();
        next = (await put(u)).status;
        met += Number(n > 0 && next === 201);
      }
      expect([(await refused).status, next]).toEqual([400, 201]);
      const t = await take(u);
      if ("error" in t) {
        throw new Error(t.error);
      }
      expect(existsSync(t.files[0]!.path)).toBe(true);
      await t.done(true);
    }
    expect(met).toBeGreaterThan(0); // else nothing came in between
  });

  it("refuses a second file while one arrives", async () => {
    const u = await create();
    let end = () => {};
    const slow = new ReadableStream({
      start: c => {
        c.enqueue(new Uint8Array(10));
        end = () => c.close();
      },
    });
    const first = put(u, slow);
    expect((await put(u)).status).toBe(409);
    end();
    expect((await first).status).toBe(201);
  });

  it("gives back the room of everything that is gone", async () => {
    uploads = open({ maxTotalBytes: 100 });
    for (let i = 0; i < 3; i++) {
      const u = await create();
      expect((await put(u, "x".repeat(100))).status).toBe(201);
      const more = await create();
      expect((await put(more, "x")).status).toBe(503);
      const taken = await take(u);
      if ("error" in taken) {
        throw new Error(taken.error);
      }
      await taken.done(true);
      expect((await put(more, "x")).status).toBe(201);
      now += 60_000;
    }
  });

  it("clears what a restart left", () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "old"), "x");
    open();
    expect(readdirSync(dir)).toEqual([]);
  });
});

it("plainName takes a file's name only", () => {
  expect(["a/b.3mf", "..\\c", "d\n", "..", "x/", " e "].map(plainName)).toEqual(["b.3mf", "c", "d", "", "", "e"]);
});

describe("what is not the sender's fault", () => {
  const put = (u: Uploads, made: NewUpload) => u.receive(new Request(made.upload_url, { method: "PUT", body: "abc" }), made.upload_url.split("/").at(-1)!);

  it("an upload may stand longer than a timer can hold", async () => {
    const u = open({ ttlSeconds: 30 * 86400 });
    expect((await put(u, (await u.create("o", { filename: "a" })) as NewUpload)).status).toBe(201);
  });

  it("a disk that fails is an error of this server, and the upload can be sent again", async () => {
    const u = open();
    const made = (await u.create("o", { filename: "a" })) as NewUpload;
    const blocker = join(dir, made.upload_id);
    mkdirSync(blocker);
    await expect(put(u, made)).rejects.toThrow();
    const { rmdirSync } = await import("node:fs");
    if (existsSync(blocker)) {
      rmdirSync(blocker);
    }
    expect((await put(u, made)).status).toBe(201);
  });
});

describe("room", () => {
  const put = (u: Uploads, made: NewUpload) =>
    u.receive(new Request(made.upload_url, { method: "PUT", body: "x".repeat(100) }), made.upload_url.split("/").at(-1)!);
  const owner = (who: string, clientId: string) => uploadOwner({ person: who, clientId });

  it("one person takes half of it, over all their clients", async () => {
    const u = open({ maxTotalBytes: 400 });
    const told = [];
    for (const [who, client] of [
      ["a", "1"],
      ["a", "2"],
      ["a", "3"],
      ["b", "1"],
    ] as const)
    // prettier-ignore
    {told.push((await put(u, (await u.create(owner(who, client), { filename: "f" })) as NewUpload)).status);}
    expect(told).toEqual([201, 201, 503, 201]);
  });

  it("all of them together take no more than all of it", async () => {
    const u = open({ maxTotalBytes: 250 });
    const told = [];
    for (const who of ["a", "b", "c"]) {
      told.push((await put(u, (await u.create(owner(who, "1"), { filename: "f" })) as NewUpload)).status);
    }
    expect(told).toEqual([201, 201, 503]);
  });

  it("another client of the same person doesn't take its files, and counts towards its number", async () => {
    const u = open({ perOwner: 1 });
    const made = (await u.create(owner("a", "1"), { filename: "f" })) as NewUpload;
    await put(u, made);
    expect(await u.take(owner("a", "2"), [made.upload_id])).toHaveProperty("error");
    expect(await u.create(owner("a", "2"), { filename: "f" })).toHaveProperty("error");
    expect(await u.create(owner("b", "1"), { filename: "f" })).not.toHaveProperty("error");
  });
});

describe("making room", () => {
  const url = (made: NewUpload) => made.upload_url.split("/").at(-1)!;
  const make = async (u: Uploads, who: string) => (await u.create(uploadOwner({ person: who, clientId: "1" }), { filename: "f" })) as NewUpload;
  const send = async (u: Uploads, who: string, size = 100) => {
    const made = await make(u, who);
    return (await u.receive(new Request(made.upload_url, { method: "PUT", body: "x".repeat(size) }), url(made))).status;
  };

  it("who holds more makes room for who holds less", async () => {
    const u = open({ maxTotalBytes: 400 });
    const first = await make(u, "a");
    expect((await u.receive(new Request(first.upload_url, { method: "PUT", body: "x".repeat(100) }), url(first))).status).toBe(201);
    for (const who of ["a", "b", "b", "c", "d"]) {
      expect(await send(u, who)).toBe(201);
    }
    expect(existsSync(join(dir, first.upload_id))).toBe(false);
    expect(readdirSync(dir)).toHaveLength(4);
    expect(await send(u, "e")).toBe(503); // everyone holds one
    expect(readdirSync(dir)).toHaveLength(4);
  });

  it("a body that dawdles makes room too", async () => {
    const u = open({ maxTotalBytes: 200 });
    const slow = await make(u, "a");
    const body = new ReadableStream({
      start: c => c.enqueue(new Uint8Array(99)),
    });
    const waiting = u.receive(new Request(slow.upload_url, { method: "PUT", body, duplex: "half" } as RequestInit), url(slow));
    await new Promise(go => setTimeout(go, 50));
    expect(await send(u, "b", 60)).toBe(201);
    expect(await send(u, "c", 60)).toBe(201);
    expect((await waiting).status).toBe(503);
    expect(readdirSync(dir)).toHaveLength(2);
  });
});
