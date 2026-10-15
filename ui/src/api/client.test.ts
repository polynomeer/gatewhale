import { afterEach, describe, expect, it, vi } from "vitest";
import { getToken, setToken } from "../auth/session";
import { api, APIError } from "./client";

afterEach(() => setToken(null));

describe("api", () => {
  it("sends the in-memory token and never follows redirects", async () => {
    setToken("tok");
    const f = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));
    expect(await api<{ ok: boolean }>("/v1/sites", {}, f)).toEqual({ ok: true });
    const [, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer tok");
    expect(init.redirect).toBe("error");
    expect(init.credentials).toBe("omit");
  });

  it("drops the token on 401 and reports problem details", async () => {
    setToken("tok");
    const f = vi.fn(async () => new Response(JSON.stringify({ title: "unauthorized", detail: "expired" }), { status: 401, headers: { "Content-Type": "application/problem+json" } }));
    await expect(api("/v1/sites", {}, f)).rejects.toMatchObject({ problem: { status: 401, title: "unauthorized", detail: "expired" } });
    expect(getToken()).toBeNull();
  });

  it("only calls the management API", async () => {
    await expect(api("https://elsewhere.example/v1/x", {}, vi.fn())).rejects.toThrow(/\/v1\//);
    expect(APIError).toBeDefined();
  });
});
