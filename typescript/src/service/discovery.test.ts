import { expect, test } from "vitest";
import type { Tool } from "@modelcontextprotocol/server";
import { callOf, discovery, search, type Entry } from "./discovery.js";
import { masked, redactAnswer, redacted } from "./redact.js";

const tool = (name: string, description: string, annotations: Tool["annotations"] = { readOnlyHint: true }): Tool => ({
  name,
  description,
  inputSchema: { type: "object", properties: {} },
  annotations,
});
const entry = (name: string, description: string, toolset = "t", annotations?: Tool["annotations"], direct = false): Entry => {
  const t = tool(name, description, annotations);
  return { name, toolset, tool: t, call: callOf(t), direct };
};

test("search counts a word in the name twice and breaks ties by name", () => {
  const entries = [entry("b_queue", "nothing"), entry("a_queue", "nothing"), entry("print", "puts it in the queue"), entry("other", "nothing", "u")];
  const names = (r: ReturnType<typeof search>) => [r.tools.map((t) => t.name), r.more];
  expect(names(search(entries, "Queue!", null, 10))).toEqual([["a_queue", "b_queue", "print"], 0]);
  expect(names(search(entries, "queue", null, 1))).toEqual([["a_queue"], 2]);
  expect(names(search(entries, "", "U", 10))).toEqual([["other"], 0]);
  expect(names(search(entries, "nothing at all", null, 10))[0]).toEqual(["a_queue", "b_queue", "other"]);
});

test("a tool is read, written or destroyed by its hints", () => {
  expect(callOf(tool("a", "", { readOnlyHint: true }))).toBe("call_read");
  expect(callOf(tool("a", "", { readOnlyHint: false, destructiveHint: false }))).toBe("call_write");
  expect(callOf(tool("a", "", { readOnlyHint: false, destructiveHint: true }))).toBe("call_destructive");
});

test("discovery lists the call tools that have something to call, and each calls only its kind", async () => {
  const d = discovery([entry("look", "x"), entry("stop", "x", "t", { destructiveHint: true })]);
  expect(d.tools.map((t) => t.name)).toEqual(["search_tools", "call_read", "call_destructive"]);
  expect(d.tools.find((t) => t.name === "call_destructive")!.annotations).toEqual({
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: false,
  });
  const ran: string[] = [];
  const run = (name: string) => {
    ran.push(name);
    return Promise.resolve({ content: [] });
  };
  await d.call("call_read", { name: "look", arguments: { a: 1 } }, run);
  await d.call("call_destructive", { name: "stop" }, run);
  expect(ran).toEqual(["look", "stop"]);
  expect(() => d.call("call_read", { name: "stop" }, run)).toThrow("call it with call_destructive");
  expect(() => d.call("call_destructive", { name: "look" }, run)).toThrow("call it with call_read");
  expect(() => d.call("call_read", { name: "nope" }, run)).toThrow("search_tools");
  expect(() => d.call("search_tools", { limit: 51 }, run)).toThrow("limit");
  const overview = (await d.call("search_tools", {}, run))!.structuredContent;
  expect(overview).toEqual({ toolsets: [{ name: "t", tools: ["look", "stop"] }] });
  expect(d.call("stop", {}, run)).toBeUndefined();
  expect(() => discovery([entry("call_read", "x", "t", undefined, true)])).toThrow("has the name of a discovery tool");
});

test.each([
  ["01S00A123456", 2, 3, "01*******456"],
  ["abcde", 2, 3, "*****"],
  ["", 1, 1, ""],
  ["secret", 0, 0, "******"],
  ["äöüßxyz", 1, 1, "ä*****z"],
  ["😀abc😀", 1, 1, "😀***😀"],
])("%s masked keeping %i and %i is %s", (text, first, last, shown) => expect(masked(text, first, last)).toBe(shown));

const MASK = { remove: ["ip_address"], mask: { serial_number: { first: 2, last: 3 } } };

test("fields go at any depth; a masked one that holds no text goes, null stays", () => {
  const body = [
    {
      ip_address: "1.2.3.4",
      printer: { serial_number: "01S00A123456", ams: [{ serial_number: "AMS0001" }] },
      n: { serial_number: 7 },
      z: { serial_number: null },
    },
  ];
  expect(redacted(body, MASK)).toEqual([
    { printer: { serial_number: "01*******456", ams: [{ serial_number: "AM**001" }] }, n: {}, z: { serial_number: null } },
  ]);
});

test("an answer is redacted, an error too; text and files are left", async () => {
  const of = async (body: string, type = "application/json", status = 200) =>
    (await redactAnswer(new Response(body, { status, headers: { "content-type": type, "content-length": "999" } }), MASK, 1000)).text();
  expect(await of('{"ip_address":"10.0.0.9","serial_number":"01S00A123456"}')).toBe('{"serial_number":"01*******456"}');
  expect(await of('{"detail":{"ip_address":"10.0.0.9"}}', "application/json", 409)).toBe('{"detail":{}}');
  expect(await of('{"ip_address":"10.0.0.9"}', "text/plain")).toBe("{}");
  expect(await of('{ "a": 1 }')).toBe('{ "a": 1 }');
  expect(await of("ip_address 10.0.0.9", "text/plain")).toBe("ip_address 10.0.0.9");
  expect(await of('{"ip_address":"x"}', "application/octet-stream")).toBe('{"ip_address":"x"}');
  const long = await redactAnswer(new Response(`{"ip_address":"${"x".repeat(50)}"}`, { headers: { "content-type": "application/json" } }), MASK, 10);
  expect((await long.text()).length).toBeGreaterThan(10); // over the limit: whoever reads it next refuses it
});
