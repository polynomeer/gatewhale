import { describe, expect, it, vi } from "vitest";
import { authorizeURL, base64url, challengeS256, completeLogin, discover, type Deps, type UIConfig } from "./pkce";

const cfg: UIConfig = { issuer: "https://idp.example", client_id: "gatewhale-ui", scope: "openid" };
const ep = { authorization_endpoint: "https://idp.example/authorize", token_endpoint: "https://idp.example/token" };

function deps(fetchImpl: Deps["fetch"] = vi.fn()): Deps & { store: Map<string, string> } {
  const store = new Map<string, string>();
  return {
    store,
    fetch: fetchImpl,
    storage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => void store.set(k, v), removeItem: (k) => void store.delete(k) },
    random: (b) => globalThis.crypto.getRandomValues(b),
    digest: async (d) => globalThis.crypto.subtle.digest("SHA-256", d),
  };
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

describe("PKCE", () => {
  it("matches the RFC 7636 appendix B example", async () => {
    expect(await challengeS256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", deps())).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    expect(base64url(new Uint8Array([251, 255]))).toBe("-_8");
  });

  it("builds an S256 authorization request and remembers state and verifier", async () => {
    const d = deps();
    const u = new URL(await authorizeURL(cfg, ep, "https://control.example/ui/", d));
    expect(u.origin + u.pathname).toBe("https://idp.example/authorize");
    expect(u.searchParams.get("response_type")).toBe("code");
    expect(u.searchParams.get("code_challenge_method")).toBe("S256");
    expect(u.searchParams.get("state")).toBe(d.store.get("gatewhale.oidc.state"));
    expect(u.searchParams.get("code_challenge")).toBe(await challengeS256(d.store.get("gatewhale.oidc.verifier")!, d));
    expect(u.searchParams.has("code_verifier")).toBe(false);
  });

  it("exchanges the code with the verifier and consumes the state", async () => {
    const fetchImpl = vi.fn(async () => json({ access_token: "tok", token_type: "Bearer" }));
    const d = deps(fetchImpl);
    const u = new URL(await authorizeURL(cfg, ep, "https://control.example/ui/", d));
    const verifier = d.store.get("gatewhale.oidc.verifier");
    const cb = new URL(`https://control.example/ui/?code=abc&state=${u.searchParams.get("state")}`);
    expect(await completeLogin(cfg, ep, cb, "https://control.example/ui/", d)).toBe("tok");
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(ep.token_endpoint);
    const body = new URLSearchParams(init.body as URLSearchParams);
    expect(body.get("code_verifier")).toBe(verifier);
    expect(body.get("grant_type")).toBe("authorization_code");
    expect(init.redirect).toBe("error");
    expect(d.store.size).toBe(0);
  });

  it("refuses a callback whose state does not match, and does not retry it", async () => {
    const fetchImpl = vi.fn();
    const d = deps(fetchImpl);
    await authorizeURL(cfg, ep, "https://control.example/ui/", d);
    await expect(completeLogin(cfg, ep, new URL("https://control.example/ui/?code=abc&state=forged"), "https://control.example/ui/", d)).rejects.toThrow(/state/);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(d.store.size).toBe(0);
  });

  it("refuses discovery that names another issuer or plain-http endpoints", async () => {
    await expect(discover(cfg, deps(vi.fn(async () => json({ ...ep, issuer: "https://evil.example" }))))).rejects.toThrow(/issuer/);
    await expect(discover(cfg, deps(vi.fn(async () => json({ ...ep, issuer: cfg.issuer, token_endpoint: "http://idp.example/token" }))))).rejects.toThrow(/https/);
    await expect(discover(cfg, deps(vi.fn(async () => json({ ...ep, issuer: cfg.issuer, authorization_endpoint: "http://127.0.0.1:8080/authorize" }))))).rejects.toThrow(/https/);
    expect(await discover(cfg, deps(vi.fn(async () => json({ ...ep, issuer: cfg.issuer + "/" })))))
      .toEqual({ ...ep, end_session_endpoint: undefined });
  });
});
