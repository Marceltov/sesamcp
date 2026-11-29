/** Whether the allowlist (addresses, and `@domain` for everyone there) lets `email` in. */
export function emailAllowed(allowed: string[], email: string): boolean {
  const e = email.trim().toLowerCase();
  return allowed.some((a) => (a.startsWith("@") ? e.endsWith(a) : e === a));
}
