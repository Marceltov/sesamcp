import { expect, test } from "vitest";
import Database from "better-sqlite3";
import { filenameOf, typeOf } from "./answer.js";
import { allowedAddress } from "./download.js";
import { injectInstructions } from "./proxy.js";
import { Store } from "./store.js";
import { isBinary } from "./upload.js";

test.each([
  ["8.8.8.8", true, true],
  ["2606:4700::1111", true, true],
  ["10.0.0.1", false, true],
  ["192.168.1.1", false, true],
  ["172.31.0.1", false, true],
  ["fd00::1", false, true],
  ["::ffff:10.0.0.1", false, true],
  ["127.0.0.1", false, false],
  ["::1", false, false],
  ["::ffff:127.0.0.1", false, false],
  ["::ffff:7f00:1", false, false],
  ["::7f00:1", false, false],
  ["64:ff9b::7f00:1", false, false],
  ["2002:7f00:1::", false, false],
  ["169.254.169.254", false, false],
  ["::ffff:a9fe:a9fe", false, false],
  ["fe80::1", false, false],
  ["fe80::1%eth0", false, false],
  ["0.0.0.0", false, false],
  ["::", false, false],
  ["100.64.0.1", false, false],
  ["224.0.0.1", false, false],
  ["255.255.255.255", false, false],
  ["ff02::1", false, false],
  ["localhost", false, false],
])("a download from %s: public %s, private %s", (address, open, home) => {
  expect(allowedAddress(address, false)).toBe(open);
  expect(allowedAddress(address, true)).toBe(home);
});

test.each([
  ['attachment; filename="a b.pdf"', "a b.pdf"],
  ["attachment; filename=a.pdf", "a.pdf"],
  ["attachment; filename=\"x.pdf\"; filename*=UTF-8''%C3%BC.pdf", "ü.pdf"],
  ["attachment; filename*=iso-8859-1''%FC.pdf", "ü.pdf"],
  ["attachment; filename*=nope''%41.pdf", "A.pdf"],
  ['attachment; filename="../../etc/passwd"', "passwd"],
  ['attachment; filename="..\\\\x"', "x"],
  ['attachment; filename=".."', null],
  ["inline", null],
  ["", null],
])("the name in %s", (disposition, name) => expect(filenameOf(disposition)).toBe(name));

test("a file name says its media type", () => {
  expect(["a.PNG", "a.jpeg", "a.jpg", "a.csv", "a"].map(typeOf)).toEqual(["image/png", "image/jpeg", "image/jpeg", "text/csv", "application/octet-stream"]);
});

test("what is stored is sealed, and no row stands in for another", () => {
  const db = new Database(":memory:");
  const store = new Store(db, "secret");
  store.put("grants", "ada", { key: "key-ada" });
  store.put("links", "ada", { key: "key-link" });
  expect(store.get("grants", "ada")).toEqual({ key: "key-ada" });
  expect(new Store(db, "other").get("grants", "ada")).toBeNull();
  expect(
    JSON.stringify(
      db
        .prepare('select * from "sesamcp"')
        .all()
        .map(r => Object.values(r as object).map(String)),
    ),
  ).not.toMatch(/ada|key-/);
  db.exec(`update "sesamcp" set value = (select value from "sesamcp" where collection = 'links') where collection = 'grants'`);
  expect(store.get("grants", "ada")).toBeNull();
  store.put("pending", "p", 1, -1);
  expect(store.get("pending", "p")).toBeNull();
  expect([store.take("links", "ada"), store.take("links", "ada")]).toEqual([{ key: "key-link" }, null]);
});

test("instructions go into an initialize answer and nothing else", () => {
  const answer = JSON.stringify({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "x", instructions: " " } });
  expect(JSON.parse(injectInstructions(answer, "application/json", "Rules.")).result.instructions).toBe("Rules.");
  for (const other of ['{"result":{"ok":true}}', "not json", "[]"]) {
    expect(injectInstructions(other, "application/json", "Rules.")).toBe(other);
  }
  const event = `event: message\r\ndata: ${answer}\r\n\r\n`;
  expect(injectInstructions(event, "text/event-stream; charset=utf-8", "Rules.")).toMatch(/^event: message\r\ndata: \{.*Rules\..*\}\r\n\r\n$/);
});

test.each([
  [{ type: "string", format: "binary" }, true],
  [{ type: "string", contentMediaType: "application/octet-stream" }, true],
  [{ type: "string", contentMediaType: "image/png" }, true],
  [{ type: "string", contentMediaType: "image/png", contentEncoding: "base64" }, false],
  [{ type: "string" }, false],
  [{ type: "integer", contentMediaType: "application/octet-stream" }, false],
  [{ type: "string", format: "byte" }, false],
])("%j is a file: %s", (schema, file) => expect(isBinary(schema)).toBe(file));
