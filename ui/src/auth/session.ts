// The access token lives in this module's memory only (ADR019); a reload
// or a new tab signs in again.
let token: string | null = null;
const listeners = new Set<() => void>();

export function getToken(): string | null {
  return token;
}

export function setToken(t: string | null): void {
  token = t;
  for (const l of listeners) l();
}

export function onTokenChange(l: () => void): () => void {
  listeners.add(l);
  return () => listeners.delete(l);
}
