import { useSyncExternalStore } from "react";

// Routes live under /ui/; navigation uses the history API, so URLs can be
// shared and reloaded (after signing in again).
const listeners = new Set<() => void>();

function subscribe(l: () => void): () => void {
  listeners.add(l);
  window.addEventListener("popstate", l);
  return () => {
    listeners.delete(l);
    window.removeEventListener("popstate", l);
  };
}

export function navigate(to: string): void {
  window.history.pushState(null, "", to);
  for (const l of listeners) l();
}

export function usePath(): string {
  return useSyncExternalStore(subscribe, () => window.location.pathname + window.location.search);
}

export type Route =
  | { screen: "overview" }
  | { screen: "sites" }
  | { screen: "site"; siteId: string }
  | { screen: "policies"; siteId: string }
  | { screen: "policy"; policyId: string }
  | { screen: "version"; versionId: string }
  | { screen: "events"; siteId: string }
  | { screen: "deployments"; siteId: string }
  | { screen: "deployment"; deploymentId: string }
  | { screen: "nodes" }
  | { screen: "audit"; siteId: string }
  | { screen: "unknown" };

const uuid = "([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})";

const table: [RegExp, (m: string[]) => Route][] = [
  [new RegExp(`^/ui/?$`), () => ({ screen: "overview" })],
  [new RegExp(`^/ui/sites/?$`), () => ({ screen: "sites" })],
  [new RegExp(`^/ui/sites/${uuid}$`), (m) => ({ screen: "site", siteId: m[1]! })],
  [new RegExp(`^/ui/sites/${uuid}/policies$`), (m) => ({ screen: "policies", siteId: m[1]! })],
  [new RegExp(`^/ui/sites/${uuid}/events$`), (m) => ({ screen: "events", siteId: m[1]! })],
  [new RegExp(`^/ui/sites/${uuid}/deployments$`), (m) => ({ screen: "deployments", siteId: m[1]! })],
  [new RegExp(`^/ui/sites/${uuid}/audit$`), (m) => ({ screen: "audit", siteId: m[1]! })],
  [new RegExp(`^/ui/policies/${uuid}$`), (m) => ({ screen: "policy", policyId: m[1]! })],
  [new RegExp(`^/ui/versions/${uuid}$`), (m) => ({ screen: "version", versionId: m[1]! })],
  [new RegExp(`^/ui/deployments/${uuid}$`), (m) => ({ screen: "deployment", deploymentId: m[1]! })],
  [new RegExp(`^/ui/nodes/?$`), () => ({ screen: "nodes" })],
];

export function parseRoute(pathname: string): Route {
  for (const [re, make] of table) {
    const m = re.exec(pathname);
    if (m) return make(m as unknown as string[]);
  }
  return { screen: "unknown" };
}
