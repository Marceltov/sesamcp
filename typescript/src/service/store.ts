// The service's own rows in auth.sqlite, next to the OAuth server's: logins under way, what each connection's grant holds, and linked keys.
// Every value is sealed (AES-256-GCM, a key derived from the instance's secret) and every key is stored as its hash, so a copy of the file
// gives nothing away. A value sealed with another secret reads as missing.
import type Database from "better-sqlite3";
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from "node:crypto";

/** The service's sealed rows in auth.sqlite, by collection and key. */
export class Store {
  private readonly key: Buffer;

  constructor(
    private readonly db: Database.Database,
    secret: string,
  ) {
    this.key = Buffer.from(hkdfSync("sha256", secret, "", "sesamcp-store", 32));
    db.exec(
      'create table if not exists "sesamcp" (collection text not null, key text not null, value blob not null, expires integer, primary key (collection, key))',
    );
  }

  private id = (key: string): string => createHash("sha256").update(key).digest("base64url");

  /** Seals `value` under `key`; with `ttlSeconds` it reads as missing once they have passed. */
  /** Seals `value` under `key`; with `ttlSeconds` it reads as missing once they have passed. */
  put(collection: string, key: string, value: unknown, ttlSeconds?: number): void {
    const iv = randomBytes(12);
    const id = this.id(key);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv).setAAD(Buffer.from(`${collection}/${id}`)); // a row can't stand in for another
    const sealed = Buffer.concat([iv, cipher.update(JSON.stringify(value)), cipher.final(), cipher.getAuthTag()]);
    this.db.prepare('delete from "sesamcp" where expires < ?').run(Date.now());
    this.db.prepare('insert or replace into "sesamcp" values (?, ?, ?, ?)').run(collection, id, sealed, ttlSeconds ? Date.now() + ttlSeconds * 1000 : null);
  }

  /** The value under `key`; null when there is none, it expired, or another secret sealed it. */
  /** The value under `key`; null when there is none, it expired, or another secret sealed it. */
  get<T>(collection: string, key: string): T | null {
    const id = this.id(key);
    const row = this.db.prepare('select value, expires from "sesamcp" where collection = ? and key = ?').get(collection, id) as
      { value: Buffer; expires: number | null } | undefined;
    if (!row || (row.expires !== null && row.expires < Date.now())) {
      return null;
    }
    try {
      const open = createDecipheriv("aes-256-gcm", this.key, row.value.subarray(0, 12)).setAAD(Buffer.from(`${collection}/${id}`));
      open.setAuthTag(row.value.subarray(-16));
      return JSON.parse(Buffer.concat([open.update(row.value.subarray(12, -16)), open.final()]).toString()) as T;
    } catch {
      return null;
    }
  }

  /** Removes a row, and says whether it was there: of two who take it, one does. */
  take<T>(collection: string, key: string): T | null {
    const value = this.get<T>(collection, key);
    return this.db.prepare('delete from "sesamcp" where collection = ? and key = ?').run(collection, this.id(key)).changes ? value : null;
  }
}
