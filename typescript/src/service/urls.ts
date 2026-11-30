// A configured URL as it may be logged and shown.
const PLAIN = /^(https?:\/\/)(?:[^/?#]*@)?([\w.-]+(?::\d+)?|\[[0-9a-f:.]+\](?::\d+)?)(?:[/?#][^@]*)?$/i;

/** Its scheme, host and port: anything else may be a credential. A URL that isn't plainly one is not told at all. */
export const hostOf = (url: string): string => {
  const found = PLAIN.exec(url);
  return found ? found[1]! + found[2]! : "the configured URL";
};
