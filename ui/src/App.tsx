import { useEffect, useState, useSyncExternalStore } from "react";
import { authorizeURL, browserDeps, completeLogin, discover, type Endpoints, type UIConfig } from "./auth/pkce";
import { getToken, onTokenChange, setToken } from "./auth/session";
import { parseRoute, usePath } from "./router";
import { AuditScreen } from "./screens/Audit";
import { DeploymentScreen, DeploymentsScreen } from "./screens/Deployments";
import { EventsScreen } from "./screens/Events";
import { NodesScreen } from "./screens/Nodes";
import { OverviewScreen } from "./screens/Overview";
import { PoliciesScreen, PolicyScreen, VersionScreen } from "./screens/Policies";
import { SiteScreen, SitesScreen } from "./screens/Sites";
import { Link } from "./ui/common";

// Screen renders the route; every screen reads the same /v1 API the CLI
// uses, and the server checks every role again (docs/08 section 5).
export function Screen() {
  const route = parseRoute(usePath().split("?")[0] ?? "");
  switch (route.screen) {
    case "overview":
      return <OverviewScreen />;
    case "sites":
      return <SitesScreen />;
    case "site":
      return <SiteScreen siteId={route.siteId} />;
    case "policies":
      return <PoliciesScreen siteId={route.siteId} />;
    case "policy":
      return <PolicyScreen policyId={route.policyId} />;
    case "version":
      return <VersionScreen versionId={route.versionId} />;
    case "events":
      return <EventsScreen siteId={route.siteId} />;
    case "deployments":
      return <DeploymentsScreen siteId={route.siteId} />;
    case "deployment":
      return <DeploymentScreen deploymentId={route.deploymentId} />;
    case "nodes":
      return <NodesScreen />;
    case "audit":
      return <AuditScreen siteId={route.siteId} />;
    default:
      return <p role="alert">없는 화면입니다.</p>;
  }
}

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
        <Link to="/ui/">개요</Link> · <Link to="/ui/sites">사이트</Link> · <Link to="/ui/nodes">노드</Link>
        <p>정책, 탐지 이벤트, 배포, 감사 기록은 사이트 화면에서 엽니다.</p>
      </nav>
      <main>{token ? <Screen /> : <p>로그인이 필요합니다.</p>}</main>
    </div>
  );
}
