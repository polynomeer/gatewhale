import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { getToken, setToken } from "./auth/session";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  setToken(null);
  window.history.replaceState(null, "", "/");
});

const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
const cfg = { issuer: "https://idp.example", client_id: "gatewhale-ui", scope: "openid" };
const metadata = { issuer: "https://idp.example", authorization_endpoint: "https://idp.example/authorize", token_endpoint: "https://idp.example/token" };

describe("App", () => {
  it("removes a callback code before configuration loads, even if it fails", async () => {
    window.history.replaceState(null, "", "/ui/?code=abc&state=s");
    vi.stubGlobal("fetch", vi.fn(async () => new Response("down", { status: 503 })));
    render(<App />);
    expect(window.location.search).toBe("");
    expect(await screen.findByRole("alert")).toBeDefined();
  });

  it("asks to sign in when there is no token", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => json(url === "/ui/config.json" ? cfg : metadata)));
    render(<App />);
    expect(await screen.findByRole("button", { name: "로그인" })).toBeDefined();
    expect(screen.getByRole("navigation", { name: "화면" }).textContent).toContain("감사 기록");
  });

  it("removes a callback code from the address bar even when the login fails", async () => {
    window.history.replaceState(null, "", "/ui/?code=abc&state=forged");
    vi.stubGlobal("fetch", vi.fn(async (url: string) => json(url === "/ui/config.json" ? cfg : metadata)));
    render(<App />);
    expect(await screen.findByRole("alert")).toBeDefined();
    expect(window.location.search).toBe("");
    expect(getToken()).toBeNull();
  });
});
