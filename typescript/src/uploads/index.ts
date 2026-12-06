// sesamcp/uploads: a file reaches a tool without passing through the model. create_upload gives out a URL that takes one PUT of the file's
// bytes (`curl -T`) and needs no other credential; another tool then takes the `upload_id`. What a tool call carries is written by the model
// byte by byte, and a shell doesn't hold the connection's access token, so neither base64 nor the app's own API does for a large file.
// An upload belongs to whoever made it: for anyone else its id does not exist, and its URL can only send that one file. The list is in memory
// and the files in a directory of their own, so this is for one process: a restart forgets what was waiting, and clears the directory.
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, rmSync } from "node:fs";
import { open, rm } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { defineTool, refuse, type Tool, type Who } from "../mcp/tools.js";

/** Where the files wait, how they are sent, and how much room they may take. */
export type UploadsOptions = {
  /** Where the files wait: a directory for this alone, cleared when the uploads are opened. */
  dir: string;
  /** The URL an upload's file is PUT to; the app's route there calls `receive`. */
  url: (token: string) => string;
  /** The largest file, in bytes. */
  maxBytes: number;
  /** How much may wait on disk, all together; default four of the largest files. */
  maxTotalBytes?: number;
  /** How long an upload stands; default 15 minutes. */
  ttlSeconds?: number;
  /** How many uploads one person may have at a time; default 20. */
  perOwner?: number;
  now?: () => number;
};

/** What create_upload answers: where to send the file, until when, and how large it may be. */
export type NewUpload = { upload_id: string; upload_url: string; expires_at: string; max_bytes: number };
/** A file that was sent: what its maker called it, and where it waits. */
export type SentFile = { id: string; filename: string; path: string; size: number };
/** Files in use: `done(true)` deletes them, `done(false)` leaves them for another try. */
export type Taken = { files: SentFile[]; done: (used: boolean) => Promise<void> };

type Upload = {
  id: string;
  owner: string;
  filename: string;
  expected: number | undefined;
  expires: number;
  size: number;
  state: "waiting" | "receiving" | "sent" | "used";
  /** It made way for someone else's file. */
  evicted?: boolean;
  cancel?: (() => void) | undefined;
};

const CROWDED = "this upload made way for others' files: make a new one in a few minutes";
const MAX_UPLOADS = 1000;
const hash = (s: string) => createHash("sha256").update(s).digest("hex");
const answer = (status: number, body: object) => Response.json(body, { status, headers: { "cache-control": "no-store" } });

/** A file's name without any directory or control character; empty when nothing is left. */
export function plainName(name: string): string {
  // control characters (below a space, and DEL) are taken out
  const plain = Array.from(name.split(/[/\\]/).at(-1) ?? "", c => (c < " " || c === "\x7f" ? "" : c))
    .join("")
    .trim();
  return plain === "." || plain === ".." ? "" : plain;
}

/** Who an owner is, whatever the client. */
const personOf = (owner: string): string => /^([0-9a-f]{64})\./.exec(owner)?.[1] ?? owner;

/** The disk failed, not the sender. */
class DiskError extends Error {}
const disk = (cause: unknown): never => {
  throw new DiskError("the disk failed", { cause });
};

/** Files sent to a short-lived URL from a shell, waiting for a tool to use them; each person gets a share of the room. */
export class Uploads {
  private readonly byToken = new Map<string, Upload>();
  private readonly byId = new Map<string, Upload>();
  private readonly ttl: number;
  private readonly total: number;
  private readonly share: number; // one person never takes all of the room
  private readonly perOwner: number;
  private readonly now: () => number;
  private bytes = 0;

  constructor(private readonly o: UploadsOptions) {
    this.ttl = (o.ttlSeconds ?? 15 * 60) * 1000;
    this.total = o.maxTotalBytes ?? 4 * o.maxBytes;
    this.share = Math.max(o.maxBytes, Math.floor(this.total / 2));
    this.perOwner = o.perOwner ?? 20;
    this.now = o.now ?? Date.now;
    rmSync(o.dir, { recursive: true, force: true });
    mkdirSync(o.dir, { recursive: true, mode: 0o700 });
  }

  /** What one person's files take, over all their clients. */
  private taken = (owner: string) => [...this.byId.values()].reduce((sum, u) => (personOf(u.owner) === personOf(owner) ? sum + u.size : sum), 0);

  private path = (u: Upload) => join(this.o.dir, u.id);

  /** Forgets an upload and what it took on disk. Its file goes when nothing writes it any more. */
  private async drop(u: Upload): Promise<void> {
    this.byId.delete(u.id);
    for (const [k, v] of this.byToken) {
      if (v === u) {
        this.byToken.delete(k);
      }
    }
    this.bytes -= u.size;
    u.size = 0;
    await rm(this.path(u), { force: true });
  }

  private async sweep(): Promise<void> {
    const now = this.now();
    // One being received ends by itself when its time is up, and one in use when its user is done.
    for (const u of [...this.byId.values()]) {
      if (u.expires <= now && (u.state === "waiting" || u.state === "sent")) {
        await this.drop(u);
      }
    }
  }

  /** Makes an upload for `owner`, or says why not. */
  async create(owner: string, file: { filename: string; size?: number }): Promise<NewUpload | { error: string }> {
    await this.sweep();
    const filename = plainName(file.filename);
    if (!filename || filename.length > 200) {
      return { error: "filename: the file's own name, 1 to 200 characters" };
    }
    const { size } = file;
    if (size !== undefined && (!Number.isSafeInteger(size) || size < 1)) {
      return { error: "size: the file's size in bytes" };
    }
    if (size !== undefined && size > this.o.maxBytes) {
      return { error: `the file is over this server's limit of ${this.o.maxBytes} bytes` };
    }
    if ([...this.byId.values()].filter(u => personOf(u.owner) === personOf(owner)).length >= this.perOwner) {
      return { error: `${this.perOwner} uploads are open already: use them, or wait until they expire` };
    }
    if (this.byId.size >= MAX_UPLOADS) {
      return { error: "too many uploads are open: try again in a few minutes" };
    }
    const token = randomBytes(32).toString("base64url");
    const expires = this.now() + this.ttl;
    const u: Upload = { id: randomBytes(16).toString("hex"), owner, filename, expected: size, expires, size: 0, state: "waiting" };
    this.byId.set(u.id, u);
    this.byToken.set(hash(token), u);
    return { upload_id: u.id, upload_url: this.o.url(token), expires_at: new Date(expires).toISOString(), max_bytes: this.o.maxBytes };
  }

  /** PUT of an upload's file, its raw bytes. A file that is refused may be sent again; a second one after one was taken may not. */
  async receive(req: Request, token: string): Promise<Response> {
    if (req.method !== "PUT") {
      return new Response(null, { status: 405, headers: { allow: "PUT" } });
    }
    await this.sweep();
    const u = this.byToken.get(hash(token));
    if (!u || u.expires <= this.now()) {
      return answer(404, { error: "no such upload, or it has expired" });
    }
    if (u.state !== "waiting") {
      return answer(409, { error: "this upload has its file already" });
    }
    const limit = this.o.maxBytes;
    if (Number(req.headers.get("content-length") ?? 0) > limit) {
      return answer(413, { error: `over this server's limit of ${limit} bytes` });
    }
    u.state = "receiving";
    let refused: Response;
    let failed: DiskError | null = null;
    try {
      const status = await this.write(req, u);
      if (u.evicted) {
        await rm(this.path(u), { force: true });
        return answer(503, { error: CROWDED });
      }
      if (!status) {
        u.state = "sent";
        return answer(201, { upload_id: u.id, size: u.size });
      }
      refused = status;
    } catch (e) {
      if (e instanceof DiskError) {
        failed = e;
      }
      refused = answer(400, { error: "the file did not arrive whole" });
    }
    return this.notTaken(u, refused, failed);
  }

  /** A file that was not taken goes, and the upload waits for another; one the server failed to write is its own error. */
  private async notTaken(u: Upload, refused: Response, failed: DiskError | null): Promise<Response> {
    if (u.evicted) {
      await rm(this.path(u), { force: true });
      return answer(503, { error: CROWDED });
    }
    this.bytes -= u.size;
    u.size = 0;
    try {
      await rm(this.path(u), { force: true }); // before it takes another, which would be the one removed
    } finally {
      u.state = "waiting";
    }
    if (u.expires <= this.now()) {
      await this.drop(u);
    }
    // this server's fault, not the sender's: the app's own 500 and log
    if (failed) {
      throw failed.cause;
    }
    return refused;
  }

  /** Whether `u` fits. Who holds more makes way for who holds less: their oldest goes, unless it is in use. */
  private async roomFor(u: Upload): Promise<boolean> {
    while (this.bytes > this.total && !u.evicted) {
      const mine = this.taken(u.owner);
      let most: Upload | undefined;
      let held = mine;
      for (const o of this.byId.values()) {
        if (o.size && (o.state === "sent" || o.state === "receiving") && this.taken(o.owner) > held) {
          [most, held] = [o, this.taken(o.owner)];
        }
      }
      if (!most) {
        return false;
      }
      most.evicted = true;
      most.cancel?.();
      await this.drop(most);
    }
    return true;
  }

  /** The body into the upload's file; an answer when it can't be taken. */
  private async write(req: Request, u: Upload): Promise<Response | null> {
    const file = await open(this.path(u), "w", 0o600).catch(disk);
    const reader = req.body?.getReader();
    u.cancel = () => {
      reader?.cancel().catch(() => {});
    };
    // A body that never ends must not hold its place longer than the upload stands.
    let cut = false; // cancelled, the body looks like one that ended
    const late = setTimeout(
      () => {
        cut = true;
        reader?.cancel().catch(() => {});
      },
      Math.min(2 ** 31 - 1, Math.max(0, u.expires - this.now())), // what a timer can hold
    );
    try {
      for (;;) {
        const { done, value } = reader ? await reader.read() : { done: true, value: undefined };
        if (done || !value) {
          break;
        }
        const refused = await this.counted(u, value.byteLength);
        if (refused) {
          return refused;
        }
        await file.writeFile(value).catch(disk);
      }
      return this.whole(u, cut);
    } finally {
      clearTimeout(late);
      u.cancel = undefined;
      reader?.cancel().catch(() => {});
      await file.close();
    }
  }

  /** One more piece of the file counted; an answer when it may not be kept. */
  private async counted(u: Upload, bytes: number): Promise<Response | null> {
    if (u.evicted) {
      return answer(503, { error: CROWDED });
    }
    u.size += bytes;
    this.bytes += bytes;
    if (u.size > this.o.maxBytes) {
      return answer(413, { error: `over this server's limit of ${this.o.maxBytes} bytes` });
    }
    if (this.taken(u.owner) > this.share) {
      return answer(503, { error: "your files take up too much room: use them, or try again in a few minutes" });
    }
    if (!(await this.roomFor(u))) {
      return answer(503, { error: "too many files are waiting: try again in a few minutes" });
    }
    return null;
  }

  /** Whether the whole file arrived, in time and as large as announced; an answer when not. */
  private whole(u: Upload, cut: boolean): Response | null {
    if (u.evicted) {
      return answer(503, { error: CROWDED });
    }
    if (cut || u.expires <= this.now()) {
      return answer(404, { error: "no such upload, or it has expired" });
    }
    if (!u.size) {
      return answer(400, { error: "the file is empty" });
    }
    if (u.expected !== undefined && u.size !== u.expected) {
      return answer(400, { error: `${u.size} bytes arrived, but the upload was made for ${u.expected}` });
    }
    return null;
  }

  /** The owner's uploads, for use now: nobody else takes them until `done`. An error leaves all of them as they were. */
  async take(owner: string, ids: string[]): Promise<Taken | { error: string }> {
    await this.sweep();
    if (new Set(ids).size !== ids.length) {
      return { error: "the same upload_id is given twice" };
    }
    const found: Upload[] = [];
    for (const id of ids) {
      const u = this.byId.get(id);
      if (!u || u.owner !== owner || u.expires <= this.now()) {
        return { error: `no upload ${id}: it was used, has expired, or was never made` };
      }
      if (u.state === "waiting" || u.state === "receiving") {
        return { error: `upload ${id} has no file yet: send it to its upload_url first` };
      }
      if (u.state === "used") {
        return { error: `upload ${id} is in use` };
      }
      found.push(u);
    }
    for (const u of found) {
      u.state = "used";
    }
    let open = true;
    const done = async (used: boolean) => {
      if (!open) {
        return;
      }
      open = false;
      for (const u of found) {
        if (used) {
          await this.drop(u);
        } else {
          u.state = "sent";
        }
      }
    };
    return { files: found.map(u => ({ id: u.id, filename: u.filename, path: this.path(u), size: u.size })), done };
  }

  /** How many uploads stand; for tests. */
  get open(): number {
    return this.byId.size;
  }
}

/** Whose an upload is: the person's, through this one client. All of one person's share that person's room; `of` names who that is where
 * `person` is only one login. */
export const uploadOwner = (who: Pick<Who, "person" | "clientId">, of: string = who.person): string =>
  `${hash(of)}.${hash(JSON.stringify([who.person, who.clientId]))}`;

/** What to do with a new upload. */
export const uploadGuidance = (u: NewUpload): string[] => [
  `Send the file from a shell: curl -sS --fail-with-body -T <path of the file> '${u.upload_url}'. Do it before ${u.expires_at}; the file may have at most ${u.max_bytes} bytes.`,
  `It answers 201. Then pass upload_id "${u.upload_id}" to the tool that takes the file. The URL is a secret until then and takes one file.`,
];

/** The description of create_upload. */
export const CREATE_UPLOAD =
  "Makes a short-lived URL to send one file to from a shell (curl -T), so its bytes never pass through the conversation; then pass the upload_id to the tool that takes the file.";

/** The tool `create_upload`. `allow` may refuse a person, with the reason. */
export const createUploadTool = (uploads: Uploads, opts: { description?: string; allow?: (who: Who) => string | null } = {}): Tool =>
  defineTool({
    name: "create_upload",
    description: opts.description ?? CREATE_UPLOAD,
    input: z.object({
      filename: z.string().describe("The file's name, with its extension."),
      size: z.number().int().optional().describe("The file's size in bytes; the upload then takes exactly that many."),
    }),
    output: z.object({ upload_id: z.string(), upload_url: z.string(), expires_at: z.string(), max_bytes: z.number().int() }),
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    handle: async (file, who) => {
      const no = opts.allow?.(who);
      if (no) {
        return refuse(no);
      }
      const made = await uploads.create(uploadOwner(who), file);
      return "error" in made ? refuse(made.error) : { ...made, guidance: uploadGuidance(made) };
    },
  });
