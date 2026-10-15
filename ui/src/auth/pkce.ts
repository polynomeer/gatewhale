// OIDC authorization code flow with PKCE for a public browser client
// (RFC 7636, ADR019). The access token is kept in memory only: never in
// storage, cookies, or the URL. sessionStorage holds the one-time state and
// code verifier between the redirect and the callback, and they are removed
// as soon as the callback is handled.

export interface UIConfig {
  issuer: string;
  client_id: string;
  scope: string;
}

export interface Endpoints {
  authorization_endpoint: string;
  token_endpoint: string;
  end_session_endpoint?: string;
}

export interface Deps {
  fetch: typeof fetch;
  storage: Pick<Storage, "getItem" | "setItem" | "removeItem">;
  random: (bytes: Uint8Array<ArrayBuffer>) => Uint8Array<ArrayBuffer>;
  digest: (data: Uint8Array<ArrayBuffer>) => Promise<ArrayBuffer>;
}

export const browserDeps = (): Deps => ({
  fetch: window.fetch.bind(window),
  storage: window.sessionStorage,
  random: (b) => window.crypto.getRandomValues(b),
  digest: (d) => window.crypto.subtle.digest("SHA-256", d),
});

const stateKey = "gatewhale.oidc.state";
const verifierKey = "gatewhale.oidc.verifier";

export function base64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function randomToken(deps: Deps): string {
  return base64url(deps.random(new Uint8Array(32)));
}

export async function challengeS256(verifier: string, deps: Deps): Promise<string> {
  return base64url(new Uint8Array(await deps.digest(new TextEncoder().encode(verifier))));
}

function httpsURL(value: unknown): string {
  if (typeof value !== "string") throw new Error("missing endpoint");
  const u = new URL(value);
  if (u.protocol !== "https:") {
    throw new Error("endpoint must use https");
  }
  return u.toString();
}

// discover reads the issuer's metadata and requires it to name the same
// issuer, so a misconfigured or swapped document is not followed.
export async function discover(cfg: UIConfig, deps: Deps): Promise<Endpoints> {
  const issuer = cfg.issuer.replace(/\/$/, "");
  const resp = await deps.fetch(issuer + "/.well-known/openid-configuration", { credentials: "omit", redirect: "error" });
  if (!resp.ok) throw new Error(`discovery failed: ${resp.status}`);
  const doc = (await resp.json()) as Record<string, unknown>;
  if (typeof doc.issuer !== "string" || doc.issuer.replace(/\/$/, "") !== issuer) {
    throw new Error("discovery names another issuer");
  }
  return {
    authorization_endpoint: httpsURL(doc.authorization_endpoint),
    token_endpoint: httpsURL(doc.token_endpoint),
    end_session_endpoint: doc.end_session_endpoint === undefined ? undefined : httpsURL(doc.end_session_endpoint),
  };
}

// authorizeURL starts a login: it stores a fresh state and verifier for
// the callback and returns where to send the browser.
export async function authorizeURL(cfg: UIConfig, ep: Endpoints, redirectURI: string, deps: Deps): Promise<string> {
  const state = randomToken(deps);
  const verifier = randomToken(deps);
  deps.storage.setItem(stateKey, state);
  deps.storage.setItem(verifierKey, verifier);
  const u = new URL(ep.authorization_endpoint);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", cfg.client_id);
  u.searchParams.set("redirect_uri", redirectURI);
  u.searchParams.set("scope", cfg.scope);
  u.searchParams.set("state", state);
  u.searchParams.set("code_challenge", await challengeS256(verifier, deps));
  u.searchParams.set("code_challenge_method", "S256");
  return u.toString();
}

// completeLogin handles the callback URL: the state must match the stored
// one, which is consumed either way, and the code is exchanged with the
// stored verifier. It returns the access token.
export async function completeLogin(cfg: UIConfig, ep: Endpoints, callback: URL, redirectURI: string, deps: Deps): Promise<string> {
  const want = deps.storage.getItem(stateKey);
  const verifier = deps.storage.getItem(verifierKey);
  deps.storage.removeItem(stateKey);
  deps.storage.removeItem(verifierKey);
  const code = callback.searchParams.get("code");
  const state = callback.searchParams.get("state");
  if (callback.searchParams.has("error")) throw new Error("the identity provider refused the login");
  if (!want || !verifier || !code || state !== want) throw new Error("login state does not match; start again");
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectURI,
    client_id: cfg.client_id,
    code_verifier: verifier,
  });
  const resp = await deps.fetch(ep.token_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
    credentials: "omit",
    redirect: "error",
  });
  if (!resp.ok) throw new Error(`token exchange failed: ${resp.status}`);
  const tok = (await resp.json()) as Record<string, unknown>;
  if (typeof tok.access_token !== "string" || tok.access_token === "") throw new Error("no access token");
  return tok.access_token;
}
