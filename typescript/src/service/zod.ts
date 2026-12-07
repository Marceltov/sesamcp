// Building blocks of the config's schema, the same in every section of it.
import { z } from "zod";

/** Texts by name. */
export const STRINGS = z.record(z.string(), z.string());
/** Texts, none when left out. */
export const LIST = z.array(z.string()).default([]);
/** A value that may be left out or null; either way it is undefined. */
export const optional = <T extends z.ZodType>(t: T) => t.nullish().transform(v => v ?? undefined);
