// A configured URL as it may be logged and shown.
const PLAIN = /^(https?:\/\/)(?:[^/?#]*@)?([\w.-]+(?::\d+)?|\[[0-9a-f:.]+\](?::\d+)?)(?:[/?#][^@]*)?$/i;

/** Its scheme, host and port: anything else may be a credential. A URL that isn't plainly one is not told at all. */
export const hostOf = (url: string): string => {
  const found = PLAIN.exec(url);
  return found ? found[1]! + found[2]! : "the configured URL";
};

/** Where a YAML error is, without the line itself: a value that stands there may be a secret. */
export const yamlWhere = (e: unknown): string => {
  const at = (e as { linePos?: { line: number; col: number }[] }).linePos?.[0];
  return at ? `: line ${at.line}, column ${at.col}` : "";
};
