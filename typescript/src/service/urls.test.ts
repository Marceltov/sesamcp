import { describe, expect, it } from "vitest";
import { withoutTrailingSlashes } from "./urls.js";

describe("withoutTrailingSlashes", () => {
  it("drops every slash at the end and keeps the rest", () => {
    expect(withoutTrailingSlashes("https://app.example/api///")).toBe("https://app.example/api");
    expect(withoutTrailingSlashes("/")).toBe("");
    expect(withoutTrailingSlashes("a/b")).toBe("a/b");
  });

  it("stays fast on a long run of slashes that does not end the text", () => {
    const text = `${"/".repeat(100_000)}x`;
    expect(withoutTrailingSlashes(text)).toBe(text);
  });
});
