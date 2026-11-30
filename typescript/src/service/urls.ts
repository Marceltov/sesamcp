// URLs as they may be logged and shown.

/** Every URL in a text without its userinfo, path, query and fragment, where credentials stand. With an @ that isn't plainly the end of the
 * userinfo, any part may be a password, and nothing but the scheme is left. */
export const withoutSecrets = (text: string): string =>
  text.replace(/(\b\w[\w+.-]*:\/\/)([^\s'"]*)/g, (_, scheme: string, rest: string) => {
    const authority = rest.split(/[/?#]/, 1)[0]!;
    const after = rest.slice(authority.length);
    if (after.includes("@") && !authority.includes("@")) return `${scheme}...`;
    const host = authority.slice(authority.lastIndexOf("@") + 1);
    return scheme + host + (["", "/", "."].includes(after) ? "" : "/...");
  });
