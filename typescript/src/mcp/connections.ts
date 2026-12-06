// The person's connections: the MCP clients they allowed, one Better Auth OAuth consent each. /mcp
// asks `connected` at every call, so revoking a connection stops its access tokens at the next call instead of when they expire.
/** Any Better Auth instance with Sesamcp's OAuth server in it (oauthPlugins): openAuth's, or an app's own. */
/* eslint-disable @typescript-eslint/no-explicit-any */
export type AnyAuth = { $context: Promise<any>; handler: (req: Request) => Promise<Response>; api: any };
/* eslint-enable @typescript-eslint/no-explicit-any */

/** One client the person allowed: `id` is the consent's, what revokeConnection takes. */
export type Connection = { id: string; client_id: string; client_name: string; created_at: string };

/** Whether a change was made, or why not. */
export type Outcome = { ok: true } | { ok: false; error: string };

type Row = Record<string, unknown>;
type Where = { field: string; value: string }[];
type Adapter = {
  findMany(q: { model: string; where: Where }): Promise<Row[]>;
  findOne(q: { model: string; where: Where }): Promise<Row | null>;
  deleteMany(q: { model: string; where: Where }): Promise<number>;
};

const adapterOf = async (auth: AnyAuth): Promise<Adapter> => (await auth.$context).adapter as unknown as Adapter;
const iso = (d: unknown) => new Date(d as string | Date).toISOString();

/** The name a client registered with; its id when it gave none. */
export async function clientName(auth: AnyAuth, clientId: string): Promise<string> {
  const c = await (await adapterOf(auth)).findOne({ model: "oauthClient", where: [{ field: "clientId", value: clientId }] });
  return typeof c?.name === "string" && c.name ? c.name : clientId;
}

/** The person's connected clients, newest first. */
export async function connections(auth: AnyAuth, person: string): Promise<Connection[]> {
  const rows = await (await adapterOf(auth)).findMany({ model: "oauthConsent", where: [{ field: "userId", value: person }] });
  const list = await Promise.all(
    rows.map(async r => ({
      id: String(r.id),
      client_id: String(r.clientId),
      client_name: await clientName(auth, String(r.clientId)),
      created_at: iso(r.createdAt),
    })),
  );
  return list.sort((x, y) => y.created_at.localeCompare(x.created_at));
}

/**
 * Whether the person still allows this client, and did when the token was issued (`issuedAt`, its `iat` in seconds): after a connection was
 * revoked and made again, the tokens of the old one stay dead. A token without `iat` stands on no connection.
 */
export async function connected(auth: AnyAuth, person: string, clientId: string, issuedAt: number | undefined): Promise<boolean> {
  if (typeof issuedAt !== "number") {
    return false;
  }
  const rows = await (
    await adapterOf(auth)
  ).findMany({
    model: "oauthConsent",
    where: [
      { field: "userId", value: person },
      { field: "clientId", value: clientId },
    ],
  });
  return rows.some(r => Math.floor(new Date(r.createdAt as string | Date).getTime() / 1000) <= issuedAt);
}

/**
 * Revokes one of the person's own connections: the consent goes, and with it every refresh and access token of that client for them. An
 * access token already handed out is a signed JWT that outlives its row; /mcp refuses it at the next call because the consent is gone.
 */
export async function revokeConnection(auth: AnyAuth, person: string, id: string): Promise<Outcome> {
  const a = await adapterOf(auth);
  const c = await a.findOne({
    model: "oauthConsent",
    where: [
      { field: "id", value: id },
      { field: "userId", value: person },
    ],
  });
  if (!c) {
    return { ok: false, error: "no such connection" };
  }
  const mine = [
    { field: "clientId", value: String(c.clientId) },
    { field: "userId", value: person },
  ];
  await a.deleteMany({ model: "oauthRefreshToken", where: mine });
  await a.deleteMany({ model: "oauthAccessToken", where: mine });
  await a.deleteMany({ model: "oauthConsent", where: [{ field: "id", value: id }] });
  return { ok: true };
}

/** Every connection that was last allowed before `before` ends, whoever's it is: for an app whose connections last only so long. */
export async function endConnectionsBefore(auth: AnyAuth, before: Date): Promise<void> {
  const rows = (await (await adapterOf(auth)).findMany({ model: "oauthConsent", where: [] })).filter(
    r => new Date((r.updatedAt ?? r.createdAt) as string | Date) < before,
  );
  for (const r of rows) {
    await revokeConnection(auth, String(r.userId), String(r.id));
  }
}
