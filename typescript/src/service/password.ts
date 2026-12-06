// argon2id hashes as `sesamcp hash` prints them (PHC strings), the same in both languages.
import { argon2, randomBytes, timingSafeEqual } from "node:crypto";

const PHC = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;

const derive = (message: string, nonce: Buffer, memory: number, passes: number, parallelism: number, tagLength: number): Promise<Buffer> =>
  new Promise((done, fail) => {
    argon2("argon2id", { message, nonce, memory, passes, parallelism, tagLength }, (e, key) => (e ? fail(e) : done(key)));
  });
const b64 = (b: Buffer) => b.toString("base64").replace(/=+$/, "");

/** An argon2id hash of `password` with a new salt, as a PHC string. */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  return `$argon2id$v=19$m=65536,t=3,p=4$${b64(salt)}$${b64(await derive(password, salt, 65536, 3, 4, 32))}`;
}

/** Whether `password` matches an argon2id PHC hash; false for a hash in another form. */
export async function passwordMatches(hash: string, password: string): Promise<boolean> {
  const m = PHC.exec(hash);
  if (!m) {
    return false;
  }
  const tag = Buffer.from(m[5]!, "base64");
  try {
    const made = await derive(password, Buffer.from(m[4]!, "base64"), Number(m[1]), Number(m[2]), Number(m[3]), tag.length);
    return timingSafeEqual(made, tag);
  } catch {
    return false;
  }
}
