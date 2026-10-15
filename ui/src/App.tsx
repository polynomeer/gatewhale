import { useEffect, useState, useSyncExternalStore } from "react";
import { authorizeURL, browserDeps, completeLogin, discover, type Endpoints, type UIConfig } from "./auth/pkce";
import { getToken, onTokenChange, setToken } from "./auth/session";

// Screens of docs/08 section 1; S5-03 implements them.
export const screens = ["개요", "사이트", "정책", "탐지 이벤트", "배포", "노드", "감사 기록"] as const;

type Load = { kind: "loading" } | { kind: "ready"; cfg: UIConfig; ep: Endpoints } | { kind: "error"; message: string };

const redirectURI = () => `${window.location.origin}/ui/`;

export function App() {
  const token = useSyncExternalStore(onTokenChange, getToken);
  const [load, setLoad] = useState<Load>({ kind: "loading" });

  useEffect(() => {
    const deps = browserDeps();
    // The code and state leave the address bar and history before any
    // request, so a failing configuration or discovery cannot strand them.
    const here = new URL(window.location.href);
    const callback = here.searchParams.has("code") || here.searchParams.has("error");
    if (callback) window.history.replaceState(null, "", "/ui/");
    (async () => {
      const resp = await fetch("/ui/config.json", { credentials: "omit", redirect: "error" });
      if (!resp.ok) throw new Error(`configuration unavailable: ${resp.status}`);
      const cfg = (await resp.json()) as UIConfig;
      const ep = await discover(cfg, deps);
      if (callback) setToken(await completeLogin(cfg, ep, here, redirectURI(), deps));
      setLoad({ kind: "ready", cfg, ep });
    })().catch((e: unknown) => setLoad({ kind: "error", message: e instanceof Error ? e.message : String(e) }));
  }, []);

  if (load.kind === "loading") return <p role="status">불러오는 중입니다</p>;
  if (load.kind === "error") return <p role="alert">관리 화면을 시작하지 못했습니다: {load.message}</p>;
  const signIn = async () => {
    window.location.assign(await authorizeURL(load.cfg, load.ep, redirectURI(), browserDeps()));
  };
  const signOut = () => {
    setToken(null);
    if (load.ep.end_session_endpoint) window.location.assign(load.ep.end_session_endpoint);
  };
  return (
    <div>
      <header>
        <h1>GateWhale</h1>
        {token ? <button onClick={signOut}>로그아웃</button> : <button onClick={signIn}>로그인</button>}
      </header>
      <nav aria-label="화면">
        <ul>
          {screens.map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ul>
      </nav>
      <main>{token ? <p>화면은 S5-03에서 구현합니다.</p> : <p>로그인이 필요합니다.</p>}</main>
    </div>
  );
}
