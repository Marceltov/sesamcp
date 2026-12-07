// The theme section of the config: the upstream's colours and logo on the login pages.
import { readFileSync } from "node:fs";
import { extname } from "node:path";
import { z } from "zod";
import { IMAGE_TYPES, THEME_VARIABLES } from "./style.js";
import { STRINGS, optional } from "./zod.js";

// Colours, lengths and font lists; no ";", braces or angle brackets that could end the rule, and no url().
const SAFE_VALUE = /^[A-Za-z0-9#\s.,%()"'+\-/]+$/;
const SCHEME = STRINGS.default({}).superRefine((vars, ctx) => {
  for (const [name, value] of Object.entries(vars)) {
    if (!THEME_VARIABLES.includes(name)) {
      ctx.addIssue({ code: "custom", message: `unknown variable '${name}'; known: ${THEME_VARIABLES.join(", ")}` });
    } else if (!SAFE_VALUE.test(value) || /url\(/i.test(value)) {
      ctx.addIssue({ code: "custom", message: `value of '${name}' is not a plain CSS value: '${value}'` });
    }
  }
});

/** The upstream's design on the login pages. `logo` is the path of an image file, read once at startup and inlined. */
export const THEME = z
  .strictObject({
    light: SCHEME,
    dark: SCHEME,
    logo: optional(z.string()),
    logo_ratio: optional(z.number()),
    logo_tint: z.boolean().default(true),
    logo_name: z.boolean().default(false),
  })
  .transform((t, ctx) => {
    if (!t.logo) {
      return { ...t, data: undefined as string | undefined };
    }
    const kind = IMAGE_TYPES[extname(t.logo).toLowerCase()];
    const bad = (message: string) => {
      ctx.addIssue({ code: "custom", message });
      return z.NEVER;
    };
    if (!kind) {
      return bad(`logo ${t.logo} is not an image file (.svg, .png, …)`);
    }
    if (!t.logo_ratio || t.logo_ratio <= 0) {
      return bad("a logo needs logo_ratio (its width divided by its height)");
    }
    try {
      return { ...t, data: `data:${kind};base64,${readFileSync(t.logo).toString("base64")}` as string | undefined };
    } catch (e) {
      return bad(`can't read the logo ${t.logo}: ${(e as NodeJS.ErrnoException).code}`);
    }
  });
/** The config's theme, checked. */
export type Theme = z.infer<typeof THEME>;
