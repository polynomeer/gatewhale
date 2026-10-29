import { useEffect, useState, useSyncExternalStore } from "react";
import { authorizeURL, browserDeps, completeLogin, discover, type Endpoints, type UIConfig } from "./auth/pkce";
import { getToken, onTokenChange, setToken } from "./auth/session";
import { parseRoute, usePath, type Route } from "./router";
import { AuditScreen } from "./screens/Audit";
import { DeploymentScreen, DeploymentsScreen } from "./screens/Deployments";
import { EventsScreen } from "./screens/Events";
import { NodesScreen } from "./screens/Nodes";
import { OverviewScreen } from "./screens/Overview";
import { PoliciesScreen, PolicyScreen, VersionScreen } from "./screens/Policies";
import { SiteScreen, SitesScreen } from "./screens/Sites";
import { Icon, Logo, type IconName } from "./ui/brand";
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
  const route = parseRoute(usePath().split("?")[0] ?? "");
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
    <div className="shell">
      <Rail route={route} />
      <div className="main">
        <header className="topbar">
          <h1>GateWhale 관리</h1>
          {token ? <button onClick={signOut}>로그아웃</button> : <button onClick={signIn}>로그인</button>}
        </header>
        <main className="content">{token ? <Screen /> : <p>로그인이 필요합니다.</p>}</main>
      </div>
    </div>
  );
}

type NavItem = { to: string; label: string; icon: IconName; screens: Route["screen"][] };

// Rail lists the global screens, and the site screens once a route names
// a site; the server still checks every role on every call.
function Rail({ route }: { route: Route }) {
  const global: NavItem[] = [
    { to: "/ui/", label: "개요", icon: "overview", screens: ["overview"] },
    { to: "/ui/sites", label: "사이트", icon: "sites", screens: ["sites", "site"] },
    { to: "/ui/nodes", label: "노드", icon: "nodes", screens: ["nodes"] },
  ];
  const siteId = "siteId" in route ? route.siteId : null;
  const site: NavItem[] = siteId
    ? [
        { to: `/ui/sites/${siteId}/policies`, label: "정책", icon: "policies", screens: ["policies"] },
        { to: `/ui/sites/${siteId}/events`, label: "이벤트", icon: "events", screens: ["events"] },
        { to: `/ui/sites/${siteId}/deployments`, label: "배포", icon: "deployments", screens: ["deployments"] },
        { to: `/ui/sites/${siteId}/audit`, label: "감사", icon: "audit", screens: ["audit"] },
      ]
    : [];
  const item = (n: NavItem) => (
    <Link key={n.to} to={n.to} current={n.screens.includes(route.screen)}>
      <Icon name={n.icon} />
      {n.label}
    </Link>
  );
  return (
    <nav aria-label="화면" className="rail">
      <div className="rail-brand">
        <Logo size={44} label="GateWhale" />
      </div>
      <div className="rail-links">{global.map(item)}</div>
      {siteId ? (
        <>
          <p className="rail-group">이 사이트</p>
          <div className="rail-links">{site.map(item)}</div>
        </>
      ) : (
        <p className="rail-hint">정책, 탐지 이벤트, 배포, 감사 기록은 사이트 화면에서 엽니다.</p>
      )}
    </nav>
  );
}
