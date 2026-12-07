// The name a downloaded file gets when the server sends none: the last part of the URL's path, decoded. DNS and the HTTPS request are
// stand-ins here, so nothing reaches the network.
import { Readable } from "node:stream";
import { afterEach, expect, test, vi } from "vitest";
import { download } from "./download.js";

vi.mock("node:dns/promises", () => ({ lookup: vi.fn(async () => [{ address: "93.184.216.34", family: 4 }]) }));
vi.mock("node:https", () => ({
  get: vi.fn((_options: unknown, done: (r: Readable) => void) => {
    const reply = Object.assign(Readable.from([Buffer.from("file")]), { statusCode: 200, headers: {} });
    setImmediate(() => done(reply));
    return { on: () => undefined };
  }),
}));

afterEach(() => {
  vi.clearAllMocks();
});

test.each([
  ["https://files.example/reports/q3.pdf", "q3.pdf"],
  ["https://files.example/reports/annual%20report.pdf//", "annual report.pdf"],
  ["https://files.example/reports/100%.txt", "100%.txt"],
  ["https://files.example/", "download"],
])("a download from %s is named %s", async (url, name) => {
  const [filename, data] = await download(url, ["files.example"], 1000, false);
  expect(filename).toBe(name);
  expect(data.toString()).toBe("file");
});
