import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DeliveryRecord, Deployment, EventCollection, MatchedRule, NodeStatus, PolicyVersion, TrafficSummary } from "../api/types";
import { App } from "../App";
import { getToken, setToken } from "../auth/session";
import { parseRoute } from "../router";
import { short } from "../ui/common";
import { diffPolicy } from "../ui/diff";
import { CollectionStatus, lagText } from "./Collection";
import { CommandCell, DeploymentScreen, DeploymentsScreen, rollbackCandidate, Steps } from "./Deployments";
import { decisionLabel, EventsScreen, ExceptionDraft, targetOf } from "./Events";
import { NodeDetail, NodesScreen, policyRows } from "./Nodes";
import { OverviewScreen } from "./Overview";
import { VersionStrip } from "./Policies";
import { TrafficPanels } from "./Traffic";
import { SiteScreen } from "./Sites";

const siteA = "00000000-0000-4000-8000-00000000000a";
const siteB = "00000000-0000-4000-8000-00000000000b";
const route = "00000000-0000-4000-8000-0000000000a1";
const v1 = "c1c1c1c1-0000-4000-8000-0000000000c1";
const v2 = "c2c2c2c2-0000-4000-8000-0000000000c2";
const n1 = "e1e1e1e1-0000-4000-8000-0000000000e1";
const n2 = "e2e2e2e2-0000-4000-8000-0000000000e2";

type Handler = (url: string, init?: RequestInit) => Response | undefined;
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": status < 400 ? "application/json" : "application/problem+json" } });

function serve(handler: Handler) {
  const f = vi.fn(async (url: string, init?: RequestInit) => handler(url, init) ?? json({ title: "Not found", code: "not_found" }, 404));
  vi.stubGlobal("fetch", f);
  return f;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  setToken(null);
  window.history.replaceState(null, "", "/");
});

const failed: Deployment = {
  id: "00000000-0000-4000-8000-0000000000d1", site_id: siteA, policy_id: "00000000-0000-4000-8000-0000000000b1", version_id: v2,
  validation_id: "00000000-0000-4000-8000-0000000000f1", kind: "rollout", rollback_of: null, state: "FAILED", failure_reason: "node_rejected",
  partially_applied: true, created_at: "2026-10-15T00:00:00Z", reason: "roll out the second version",
  nodes: [
    { node_id: n1, desired_version_id: v2, active_version_id: v2, phase: "active", reason_code: null, updated_at: "2026-10-15T00:01:00Z", stage: "canary" },
    { node_id: n2, desired_version_id: v2, active_version_id: v1, phase: "rejected", reason_code: "compile_failed", updated_at: "2026-10-15T00:01:00Z", stage: "rollout" },
  ],
};

describe("screens", () => {
  it("shows another site's ID in the URL as missing, without its data", async () => {
    setToken("tok");
    serve((url) => (url === `/v1/sites/${siteA}` ? json({ id: siteA, name: "a", hostname: "a.example", proxy_generation: 1, routes: [], created_at: "2026-10-15T00:00:00Z" }) : undefined));
    render(<SiteScreen siteId={siteB} />);
    expect((await screen.findByRole("alert")).textContent).toContain("대상이 없거나 조회 권한이 없습니다");
    expect(document.body.textContent).not.toContain("a.example");
  });

  it("drops an expired session and asks to sign in again", async () => {
    setToken("tok");
    window.history.replaceState(null, "", "/ui/sites");
    serve((url) => {
      if (url === "/ui/config.json") return json({ issuer: "https://idp.example", client_id: "ui", scope: "openid" });
      if (url.startsWith("https://idp.example/")) return json({ issuer: "https://idp.example", authorization_endpoint: "https://idp.example/a", token_endpoint: "https://idp.example/t" });
      if (url.startsWith("/v1/")) return json({ title: "Unauthorized", code: "unauthorized" }, 401);
      return undefined;
    });
    render(<App />);
    expect(await screen.findByRole("button", { name: "로그인" })).toBeDefined();
    expect(getToken()).toBeNull();
  });

  it("shows a partial failure node by node and never as success", async () => {
    setToken("tok");
    serve((url) => (url === `/v1/deployments/${failed.id}` ? json(failed) : undefined));
    render(<DeploymentScreen deploymentId={failed.id} />);
    const heading = await screen.findByRole("heading", { level: 2 });
    expect(heading.textContent).toContain("실패(node_rejected), 일부 노드에 적용됨");
    expect(heading.textContent).not.toContain("성공");
    const rows = screen.getAllByRole("row").map((r) => r.textContent ?? "");
    const canary = rows.find((r) => r.includes("e1e1e1e1"))!;
    const other = rows.find((r) => r.includes("e2e2e2e2"))!;
    expect(canary).toContain("active");
    expect(canary).toContain("c2c2c2c2");
    expect(other).toContain("거부(compile_failed)");
    // The rejecting node still shows what it actually runs: v1.
    expect(other).toContain("c1c1c1c1");
  });

  it("reports rollback conflicts and validation errors, and acceptance as not yet success", async () => {
    setToken("tok");
    let answer: Response = json({ title: "Conflict", code: "deployment_in_progress" }, 409);
    serve((url, init) => {
      if (url === `/v1/deployments/${failed.id}`) return json(failed);
      if (url === `/v1/deployments/${failed.id}/rollback` && init?.method === "POST") return answer;
      return undefined;
    });
    render(<DeploymentScreen deploymentId={failed.id} />);
    const form = await screen.findByRole("form", { name: "롤백" });
    const inputs = form.querySelectorAll("input");
    fireEvent.change(inputs[0]!, { target: { value: v1 } });
    fireEvent.change(inputs[1]!, { target: { value: "00000000-0000-4000-8000-0000000000f0" } });
    fireEvent.change(inputs[2]!, { target: { value: "return to the first version" } });
    fireEvent.submit(form);
    expect((await screen.findByRole("alert")).textContent).toContain("충돌했습니다");
    answer = json({ title: "Validation failed", code: "validation_failed", validation_errors: [{ path: "target_version_id", code: "never_succeeded" }] }, 422);
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("target_version_id: never_succeeded"));
    answer = json({ ...failed, id: "00000000-0000-4000-8000-0000000000d2", kind: "rollback", state: "CREATED", partially_applied: false }, 202);
    fireEvent.submit(form);
    const status = await screen.findByText(/롤백 배포가 접수되었습니다/);
    expect(status.textContent).toContain("접수는 성공이 아닙니다");
  });

  it("shows a node without a recent heartbeat as unresponsive, not ready", async () => {
    setToken("tok");
    const now = Date.parse("2026-10-15T01:00:00Z");
    const nodes: NodeStatus[] = [
      { id: n1, name: "fresh", proxy_generation: 1, last_seen_at: "2026-10-15T00:59:55Z", ready: true, assigned_site_ids: [siteA], active_versions: [], report: null, deliveries: [] },
      { id: n2, name: "stale", proxy_generation: 1, last_seen_at: "2026-10-15T00:50:00Z", ready: true, assigned_site_ids: [siteA], active_versions: [], report: null, deliveries: [] },
    ];
    serve((url) => (url.startsWith("/v1/nodes") ? json({ items: nodes, next_cursor: null }) : undefined));
    render(<NodesScreen now={now} />);
    const stale = (await screen.findByText("stale")).closest("tr")!;
    expect(stale.className).toBe("stale");
    expect(stale.textContent).toContain("응답 없음(마지막 보고: 준비)");
    expect(screen.getByText("fresh").closest("tr")!.textContent).toContain("준비");
  });

  it("does not read an empty event list as no attacks", async () => {
    setToken("tok");
    serve((url) => (url.startsWith("/v1/security-events") ? json({ items: [], next_cursor: null }) : undefined));
    render(<EventsScreen siteId={siteA} />);
    expect((await screen.findByText(/조회된 이벤트가 없습니다/)).textContent).toContain("공격이 없었다는 뜻은 아닙니다");
  });
});

describe("exception drafts", () => {
  it("are made only from a confirmed field", () => {
    expect(targetOf({ rule_id: 941100, category: "xss", target_name: "ARGS:json.content" })).toEqual({ collection: "ARGS", name: "json.content" });
    expect(targetOf({ rule_id: 941100, category: "xss", target_name: "ARGS:*" })).toBeNull();
    expect(targetOf({ rule_id: 920350, category: "protocol", target_name: "REQUEST_HEADERS" })).toBeNull();
    expect(targetOf({ rule_id: 1, category: "x", target_name: "REQUEST_BODY:x" })).toBeNull();
  });

  it("create a new version with the operator's path, reason, owner, and expiry, not an activation", async () => {
    setToken("tok");
    const policy = "00000000-0000-4000-8000-0000000000b1";
    const latest: PolicyVersion = { id: v1, site_id: siteA, policy_id: policy, version_no: 1, content: { site_id: siteA, route_id: route, mode: "block" },
      content_hash: "a".repeat(64), created_at: "2026-10-15T00:00:00Z", created_by: "otto" };
    let posted: Record<string, unknown> | null = null;
    serve((url, init) => {
      if (url.startsWith(`/v1/sites/${siteA}/policies`)) return json({ items: [{ id: policy, site_id: siteA, route_id: route, name: "root", created_at: latest.created_at }], next_cursor: null });
      if (url.startsWith(`/v1/policies/${policy}/versions`) && init?.method === "POST") {
        posted = JSON.parse(String(init.body)) as Record<string, unknown>;
        return json({ ...latest, id: v2, version_no: 2 }, 201);
      }
      if (url.startsWith(`/v1/policies/${policy}/versions`)) return json({ items: [latest], next_cursor: null });
      return undefined;
    });
    const rule: MatchedRule = { rule_id: 941100, category: "xss", target_name: "ARGS:json.content" };
    render(<ExceptionDraft siteId={siteA} routeId={route} rule={rule} />);
    const form = screen.getByRole("form", { name: "예외 초안" });
    const inputs = form.querySelectorAll("input");
    fireEvent.change(form.querySelector("select")!, { target: { value: "POST" } });
    fireEvent.change(inputs[0]!, { target: { value: "/api/articles" } });
    fireEvent.change(inputs[1]!, { target: { value: "articles carry rich text by design" } });
    fireEvent.change(inputs[2]!, { target: { value: "content-team" } });
    fireEvent.change(inputs[3]!, { target: { value: "2026-11-01T00:00" } });
    fireEvent.submit(form);
    expect((await screen.findByRole("status")).textContent).toContain("아직 적용되지 않았으며 검증과 배포가 필요합니다");
    const content = (posted as unknown as { content: { exceptions: Record<string, unknown>[]; mode: string } }).content;
    expect(content.mode).toBe("block");
    expect(content.exceptions).toHaveLength(1);
    expect(content.exceptions[0]).toMatchObject({ exact_path: "/api/articles", method: "POST", rule_id: 941100,
      target: { collection: "ARGS", name: "json.content" }, owner: "content-team" });
    expect(String(content.exceptions[0]!.expires_at)).toMatch(/^2026-1[01]-\d\dT\d\d:00:00Z$/);
  });
});

describe("more section 5 scenarios", () => {
  it("shows other sites' events and deployments as missing", async () => {
    setToken("tok");
    serve(() => undefined);
    render(
      <>
        <EventsScreen siteId={siteB} />
        <DeploymentsScreen siteId={siteB} />
      </>,
    );
    // The events list, its collection status, and the deployments.
    const alerts = await screen.findAllByRole("alert");
    expect(alerts).toHaveLength(3);
    for (const a of alerts) expect(a.textContent).toContain("대상이 없거나 조회 권한이 없습니다");
    expect(screen.queryAllByRole("row")).toHaveLength(0);
  });

  it("show a rejected draft's problems and resend the same draft unchanged", async () => {
    setToken("tok");
    const policy = "00000000-0000-4000-8000-0000000000b1";
    const latest: PolicyVersion = { id: v1, site_id: siteA, policy_id: policy, version_no: 1, content: { site_id: siteA, route_id: route, mode: "block" },
      content_hash: "a".repeat(64), created_at: "2026-10-15T00:00:00Z", created_by: "otto" };
    const posts: { body: string; key: string | null }[] = [];
    let answer = json({ title: "Validation failed", code: "validation_failed", validation_errors: [{ path: "content.exceptions[0].exact_path", code: "invalid" }] }, 422);
    serve((url, init) => {
      if (url.startsWith(`/v1/sites/${siteA}/policies`)) return json({ items: [{ id: policy, site_id: siteA, route_id: route, name: "root", created_at: latest.created_at }], next_cursor: null });
      if (url.startsWith(`/v1/policies/${policy}/versions`) && init?.method === "POST") {
        posts.push({ body: String(init.body), key: new Headers(init.headers).get("Idempotency-Key") });
        return answer;
      }
      if (url.startsWith(`/v1/policies/${policy}/versions`)) return json({ items: [latest], next_cursor: null });
      return undefined;
    });
    render(<ExceptionDraft siteId={siteA} routeId={route} rule={{ rule_id: 941100, category: "xss", target_name: "ARGS:json.content" }} />);
    const form = screen.getByRole("form", { name: "예외 초안" });
    const inputs = form.querySelectorAll("input");
    fireEvent.change(form.querySelector("select")!, { target: { value: "POST" } });
    fireEvent.change(inputs[0]!, { target: { value: "/api/articles" } });
    fireEvent.change(inputs[1]!, { target: { value: "articles carry rich text by design" } });
    fireEvent.change(inputs[2]!, { target: { value: "content-team" } });
    fireEvent.change(inputs[3]!, { target: { value: "2026-11-01T00:00" } });
    expect(form.textContent).toMatch(/만료\(UTC\): 2026-1[01]-\d\dT\d\d:00:00Z/);
    fireEvent.submit(form);
    expect((await screen.findByRole("alert")).textContent).toContain("content.exceptions[0].exact_path: invalid");
    answer = json({ title: "Conflict", code: "idempotency_conflict" }, 409);
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("충돌했습니다"));
    expect(posts).toHaveLength(2);
    expect(posts[1]).toEqual(posts[0]);
  });

  it("starts a fresh draft when another event is opened", async () => {
    setToken("tok");
    const ev = (id: string, routeId: string, rule: number) => ({ event_id: id, request_id: "r-" + id, occurred_at: "2026-10-15T00:00:00Z", site_id: siteA,
      route_id: routeId, policy_version_id: null, decision: "block", inspection: "complete", reason_code: "signature_match", mode: "block", would_block: false,
      matched_rules: [{ rule_id: rule, category: "xss", target_name: "ARGS:json.content" }] });
    const routeB = "00000000-0000-4000-8000-0000000000a2";
    const events = [ev("00000000-0000-4000-8000-000000000ee1", route, 941100), ev("00000000-0000-4000-8000-000000000ee2", routeB, 942100)];
    serve((url) => (url.startsWith("/v1/security-events") ? json({ items: events, next_cursor: null }) : undefined));
    render(<EventsScreen siteId={siteA} />);
    const views = await screen.findAllByRole("button", { name: "보기" });
    fireEvent.click(views[0]!);
    fireEvent.click(screen.getByRole("button", { name: "예외 초안" }));
    expect(screen.getByRole("form", { name: "예외 초안" }).textContent).toContain("규칙 941100");
    fireEvent.click(views[1]!);
    expect(screen.queryByRole("form", { name: "예외 초안" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "예외 초안" }));
    const draft = screen.getByRole("form", { name: "예외 초안" }).textContent ?? "";
    expect(draft).toContain("규칙 942100");
    expect(draft).not.toContain("941100");
  });

  it("offers the last successful version as the rollback target", () => {
    const ok = { ...failed, id: "d0", version_id: v1, validation_id: "val-v1", state: "SUCCEEDED", partially_applied: false, created_at: "2026-10-14T00:00:00Z" };
    expect(rollbackCandidate(failed, [failed, ok])?.version_id).toBe(v1);
    expect(rollbackCandidate(failed, [failed])).toBeUndefined();
  });
});

describe("helpers", () => {
  it("diff policies field by field and exceptions by id", () => {
    const a = { mode: "block", crs: { paranoia_level: 1 }, exceptions: [{ id: "x", owner: "a" }] };
    const b = { mode: "detect_only", crs: { paranoia_level: 1 }, exceptions: [{ id: "x", owner: "b" }, { id: "y", owner: "c" }] };
    expect(diffPolicy(a, b)).toEqual([
      { path: "exceptions[x].owner", before: "a", after: "b" },
      { path: "exceptions[y]", before: undefined, after: { id: "y", owner: "c" } },
      { path: "mode", before: "block", after: "detect_only" },
    ]);
  });

  it("route only well-formed paths", () => {
    expect(parseRoute(`/ui/sites/${siteA}/events`)).toEqual({ screen: "events", siteId: siteA });
    expect(parseRoute("/ui/sites/not-a-uuid")).toEqual({ screen: "unknown" });
    expect(parseRoute(`/ui/sites/${siteA}/../x`)).toEqual({ screen: "unknown" });
  });
});

describe("design (S7-01)", () => {
  it("marks passed deployment steps and claims none for a failed deployment", () => {
    const { unmount } = render(<Steps state="CANARY" />);
    const items = screen.getAllByRole("listitem").map((li) => li.textContent ?? "");
    expect(items[0]).toContain("✓ 지남");
    expect(items[2]).toContain("◐ 진행 중");
    expect(items[2]).toContain("카나리");
    expect(items[4]).toContain("대기");
    unmount();
    render(<Steps state="FAILED" />);
    expect(screen.queryByRole("list", { name: "배포 단계" })).toBeNull();
    expect(document.body.textContent).toContain("어느 단계에서 멈췄는지는 API가 알려주지 않습니다");
  });

  it("names a detect-only would-block request as allowed", () => {
    render(<>{decisionLabel({ decision: "allow", would_block: true })}</>);
    expect(document.body.textContent).toBe("허용(탐지 전용: 차단 대상)");
  });

  it("counts the site's nodes that run each version, stale nodes apart", async () => {
    setToken("tok");
    const mk = (id: string, no: number): PolicyVersion => ({ id, site_id: siteA, policy_id: "p", version_no: no, content: { site_id: siteA, route_id: route, mode: "block" },
      content_hash: "a".repeat(64), created_at: "2026-10-15T00:00:00Z", created_by: "otto" });
    const running = (id: string, version: string): NodeStatus => ({ id, name: id, proxy_generation: 1, last_seen_at: "2026-10-15T00:00:00Z", ready: true,
      assigned_site_ids: [siteA], active_versions: [{ policy_id: "p", version_id: version, content_hash: "a".repeat(64), bundle_digest: null }], report: null, deliveries: [] });
    const quiet = { ...running("e3e3e3e3-0000-4000-8000-0000000000e3", v2), last_seen_at: "2026-10-14T23:50:00Z" };
    serve((url) => (url === `/v1/nodes?site_id=${siteA}&limit=200` ? json({ items: [running(n1, v2), running(n2, v2), quiet], next_cursor: null }) : undefined));
    render(<VersionStrip versions={[mk(v2, 2), mk(v1, 1)]} current={v1} now={Date.parse("2026-10-15T00:00:10Z")} />);
    const items = await waitFor(() => {
      const li = screen.getAllByRole("listitem").map((x) => x.textContent ?? "");
      expect(li[1]).toContain("● 노드 2");
      return li;
    });
    expect(items[1]).toContain("○ 응답 없음 1(마지막 보고)");
    expect(items[0]).toContain("v1");
    expect(items[0]).toContain("실행 노드 없음");
    expect(items[0]).toContain("이 버전");
  });

  it("shows versions without counts when the caller has no operator role on the site", async () => {
    setToken("tok");
    const v: PolicyVersion = { id: v1, site_id: siteA, policy_id: "p", version_no: 1, content: { site_id: siteA, route_id: route, mode: "block" },
      content_hash: "a".repeat(64), created_at: "2026-10-15T00:00:00Z", created_by: "otto" };
    // The server checks the operator role only when site_id is given.
    serve((url) => (url === `/v1/nodes?site_id=${siteA}&limit=200` ? json({ title: "Forbidden", code: "forbidden" }, 403) : undefined));
    render(<VersionStrip versions={[v]} />);
    expect(await screen.findByText(/버전별 실행 노드 수를 보여주지 않습니다/)).toBeDefined();
    expect(screen.getByRole("listitem").textContent).toBe("v1");
  });

  it("shows a stale node tile and an empty event stream honestly on the overview", async () => {
    setToken("tok");
    const site = { id: siteA, name: "a", hostname: "a.example", proxy_generation: 1, routes: [], created_at: "2026-10-15T00:00:00Z" };
    const node: NodeStatus = { id: n1, name: "quiet", proxy_generation: 1, last_seen_at: "2026-10-15T00:50:00Z", ready: true, assigned_site_ids: [siteA], active_versions: [], report: null, deliveries: [] };
    serve((url) => {
      if (url === "/v1/sites?limit=200") return json({ items: [site], next_cursor: null });
      if (url === "/v1/nodes?limit=200") return json({ items: [node], next_cursor: null });
      if (url.startsWith(`/v1/security-events?site_id=${siteA}`)) return json({ items: [], next_cursor: null });
      if (url.startsWith(`/v1/sites/${siteA}/traffic?`))
        return json({ site_id: siteA, from: "2026-10-14T01:00:00Z", to: "2026-10-15T01:00:00Z", bucket: "hour", last_recorded_at: null,
          totals: { requests: 0, blocked: 0, would_block: 0, refused: 0, incomplete: 0, engine_errors: 0 }, series: [] });
      return undefined;
    });
    render(<OverviewScreen now={Date.parse("2026-10-15T01:00:00Z")} />);
    const tile = (await screen.findByText("quiet")).closest("li")!;
    expect(tile.className).toContain("tile-stale");
    expect(tile.textContent).toContain("응답 없음(마지막 보고: 준비)");
    expect((await screen.findByText(/조회된 이벤트가 없습니다/)).textContent).toContain("공격이 없었다는 뜻은 아닙니다");
    // No history is not zero requests.
    expect((await screen.findByText(/트래픽 기록이 아직 없습니다/)).textContent).toContain("0건이라는 뜻은 아닙니다");
  });

  it("shows the site's outcome totals, hour bars, and ratio from the traffic summary", async () => {
    setToken("tok");
    const from = "2026-10-14T01:00:00Z";
    const counts = (requests: number, blocked: number) => ({ requests, blocked, would_block: 2, refused: 1, incomplete: 3, engine_errors: 0 });
    const summary: TrafficSummary = { site_id: siteA, from, to: "2026-10-15T01:00:00Z", bucket: "hour", last_recorded_at: "2026-10-15T00:59:00Z",
      totals: counts(1200, 34), series: [{ start: from, ...counts(1000, 30) }, { start: "2026-10-14T05:00:00Z", ...counts(200, 4) }] };
    const f = serve((url) => (url.startsWith(`/v1/sites/${siteA}/traffic?`) && url.includes("bucket=hour") ? json(summary) : undefined));
    // Opened at 00:30: 24 whole hours ending at 01:00.
    render(<TrafficPanels siteId={siteA} now={Date.parse("2026-10-15T00:30:00Z")} />);
    const tiles = await screen.findByRole("region", { name: "최근 24시간 요청 결과" });
    expect(tiles.textContent).toContain("1,200");
    expect(tiles.textContent).toContain("차단34");
    const chart = screen.getByRole("img");
    expect(chart.getAttribute("aria-label")).toContain("24구간");
    // Two recorded hours draw bars; the 22 others are marked missing.
    expect(chart.querySelectorAll("rect.bar-missing")).toHaveLength(22);
    expect(chart.querySelectorAll("rect.bar-block")).toHaveLength(2);
    expect(document.body.textContent).toContain("허용·취소 1,163");
    const asked = new URL(String(f.mock.calls[0]![0]), "http://x").searchParams;
    expect(asked.get("from")).toBe("2026-10-14T01:00:00.000Z");
    expect(asked.get("to")).toBe("2026-10-15T01:00:00.000Z");
  });

  it("does not show zeros for a period without records", async () => {
    setToken("tok");
    serve((url) =>
      url.startsWith(`/v1/sites/${siteA}/traffic?`)
        ? json({ site_id: siteA, from: "2026-10-14T01:00:00Z", to: "2026-10-15T01:00:00Z", bucket: "hour", last_recorded_at: "2026-10-12T00:00:00Z",
            totals: { requests: 0, blocked: 0, would_block: 0, refused: 0, incomplete: 0, engine_errors: 0 }, series: [] })
        : undefined,
    );
    render(<TrafficPanels siteId={siteA} now={Date.parse("2026-10-15T00:30:00Z")} />);
    expect((await screen.findByText(/최근 24시간에는 트래픽 기록이 없습니다/)).textContent).toContain("0건이라는 뜻은 아닙니다");
    expect(screen.queryByRole("region", { name: "최근 24시간 요청 결과" })).toBeNull();
  });
});

describe("event collection (S7-03c)", () => {
  const status = (over: Partial<EventCollection> = {}, loss: Partial<EventCollection["event_loss"]> = {}): EventCollection => ({
    site_id: siteA, checked_at: "2026-10-15T00:30:00Z", last_received_at: null, last_occurred_at: null, lag_seconds: null,
    ...over,
    event_loss: { nodes_assigned: 2, nodes_reporting: 0, oldest_report_at: null, queued: null, dropped_total: null, dropped: {}, ...loss },
  });
  const now = Date.parse("2026-10-15T00:30:00Z");

  it("says nothing was received or reported instead of showing zeros", async () => {
    setToken("tok");
    serve((url) => (url === `/v1/sites/${siteA}/event-collection` ? json(status()) : undefined));
    render(<CollectionStatus siteId={siteA} now={now} />);
    const panel = await screen.findByRole("region", { name: "이벤트 수집 상태" });
    expect(panel.textContent).toContain("수신 기록 없음");
    expect(panel.textContent).toContain("보고 없음");
    expect(panel.textContent).toContain("수집기가 없으면");
    expect(panel.textContent).toContain("손실을 보고한 노드가 없습니다");
    expect(panel.textContent).not.toMatch(/손실 0건/);
  });

  it("shows losses by reason, the lag, and a stale report", async () => {
    setToken("tok");
    serve((url) =>
      url === `/v1/sites/${siteA}/event-collection`
        ? json(status({ last_received_at: "2026-10-15T00:29:50Z", last_occurred_at: "2026-10-15T00:29:47Z", lag_seconds: 3.2 },
            { nodes_reporting: 2, oldest_report_at: "2026-10-15T00:28:00Z", queued: 12, dropped_total: 1205, dropped: { queue_full_pass: 1200, write_error: 5, build_error: 0 } }))
        : undefined,
    );
    render(<CollectionStatus siteId={siteA} now={now} />);
    const panel = await screen.findByRole("region", { name: "이벤트 수집 상태" });
    expect(panel.textContent).toContain("1,205건 손실");
    expect(panel.textContent).toContain("3초");
    expect(panel.textContent).toContain("12건");
    expect(panel.textContent).toContain("오래된 보고 포함");
    const reasons = screen.getByRole("list", { name: "손실 사유" });
    expect(reasons.querySelectorAll("li")).toHaveLength(2);
    expect(reasons.textContent).toContain("출력 쓰기 오류");
    expect(panel.textContent).not.toContain("수집기가 없으면");
  });

  it("names zero reported losses only when every node reported", async () => {
    setToken("tok");
    serve((url) =>
      url === `/v1/sites/${siteA}/event-collection`
        ? json(status({}, { nodes_reporting: 2, oldest_report_at: "2026-10-15T00:29:58Z", queued: 0, dropped_total: 0 }))
        : undefined,
    );
    render(<CollectionStatus siteId={siteA} now={now} />);
    const panel = await screen.findByRole("region", { name: "이벤트 수집 상태" });
    expect(panel.textContent).toContain("보고된 손실 0건");
    expect(panel.textContent).not.toContain("보고하지 않은 노드");
    expect(panel.textContent).not.toContain("오래된 보고 포함");
  });

  it("does not call zero losses healthy while a node is unreported or stale", async () => {
    setToken("tok");
    for (const loss of [
      { nodes_reporting: 1, oldest_report_at: "2026-10-15T00:29:58Z", queued: 0, dropped_total: 0 },
      { nodes_reporting: 2, oldest_report_at: "2026-10-15T00:20:00Z", queued: 0, dropped_total: 0 },
    ]) {
      serve((url) => (url === `/v1/sites/${siteA}/event-collection` ? json(status({}, loss)) : undefined));
      render(<CollectionStatus siteId={siteA} now={now} />);
      const panel = await screen.findByRole("region", { name: "이벤트 수집 상태" });
      expect(panel.textContent).toContain("보고된 노드 기준 0건");
      expect(panel.querySelector(".badge-ok")).toBeNull();
      cleanup();
    }
  });

  it("says when no node is assigned and how long ago the last event came", async () => {
    setToken("tok");
    serve((url) =>
      url === `/v1/sites/${siteA}/event-collection`
        ? json(status({ last_received_at: "2026-10-15T00:25:00Z", last_occurred_at: "2026-10-15T00:24:59Z", lag_seconds: -0.4 }, { nodes_assigned: 0 }))
        : undefined,
    );
    render(<CollectionStatus siteId={siteA} now={now} />);
    const panel = await screen.findByRole("region", { name: "이벤트 수집 상태" });
    expect(panel.textContent).toContain("5분 전");
    expect(panel.textContent).toContain("1초 미만");
    expect(panel.textContent).toContain("배정된 노드가 없습니다");
  });

  it("shows the collection status on the overview", async () => {
    setToken("tok");
    serve((url) =>
      url.startsWith("/v1/sites?")
        ? json({ items: [{ id: siteA, name: "a", hostname: "a.example", created_at: "2026-10-01T00:00:00Z", routes: [] }], next_cursor: null })
        : url === `/v1/sites/${siteA}/event-collection`
          ? json(status())
          : undefined,
    );
    render(<OverviewScreen now={now} />);
    expect((await screen.findByText("수신 기록 없음")).closest("section")?.getAttribute("aria-labelledby")).toBe("collection-head");
  });

  it("shows the collection status under an empty event list", async () => {
    setToken("tok");
    serve((url) =>
      url.startsWith("/v1/security-events?") ? json({ items: [], next_cursor: null }) : url === `/v1/sites/${siteA}/event-collection` ? json(status()) : undefined,
    );
    render(<EventsScreen siteId={siteA} now={now} />);
    expect((await screen.findByText(/이 기간에 조회된 이벤트가 없습니다/)).textContent).toContain("이벤트 수집 상태");
    expect((await screen.findByRole("region", { name: "이벤트 수집 상태" })).textContent).toContain("수신 기록 없음");
  });

  it("reads negative lag as clock skew", () => {
    expect(lagText(-4.4)).toBe("노드 시계가 4초 앞섬(시계 차이)");
    expect(lagText(0.2)).toBe("1초 미만");
    expect(lagText(-0.3)).toBe("1초 미만");
    expect(lagText(75)).toBe("75초");
  });
});

describe("node detail (S7-04c)", () => {
  const digest = "d".repeat(64);
  const now = Date.parse("2026-10-15T01:00:00Z");
  const base = (over: Partial<NodeStatus> = {}): NodeStatus => ({
    id: n1, name: "edge-1", proxy_generation: 3, last_seen_at: "2026-10-15T00:59:58Z", ready: true, assigned_site_ids: [siteA],
    active_versions: [{ policy_id: "p1", version_id: v1, content_hash: "a".repeat(64), bundle_digest: digest }],
    report: { reported_at: "2026-10-15T00:59:58Z", resources: { active_jobs: 2, queue_depth: 1, memory_bytes: 50 * 1048576 },
      versions: [{ policy_id: "p1", version_id: v1, bundle_digest: digest }] },
    deliveries: [], ...over,
  });
  const delivery = (over: Partial<NodeStatus["deliveries"][number]> = {}): NodeStatus["deliveries"][number] => ({
    policy_id: "p1", site_id: siteA, deployment_id: failed.id, deployment_state: "SUCCEEDED", desired_version_id: v1, active_version_id: v1,
    phase: "active", reason_code: null, updated_at: "2026-10-15T00:30:00Z", ...over,
  });
  const label = (n: NodeStatus) => policyRows(n).map((r) => `${r.tone}:${r.label}`);

  it("names each policy's state from the deployment, the ACK, and the engine report", () => {
    expect(label(base({ deliveries: [delivery()] }))).toEqual(["ok:일치"]);
    expect(label(base())).toEqual(["ok:일치(이 노드 배포 기록 없음)"]);
    expect(label(base({ deliveries: [delivery({ deployment_state: "FAILED", desired_version_id: v2, active_version_id: null, phase: "rejected", reason_code: "compile_failed" })] })))
      .toEqual(["fail:거부: 규칙 컴파일 실패"]);
    expect(label(base({ deliveries: [delivery({ deployment_state: "CANARY", desired_version_id: v2, active_version_id: null, phase: "prepared" })] })))
      .toEqual(["wait:적용 중(준비 완료)"]);
    // A stopped deployment that never reached this node is not its failure.
    expect(label(base({ deliveries: [delivery({ deployment_state: "CANCELLED", desired_version_id: v2, active_version_id: null, phase: "pending" })] })))
      .toEqual(["neutral:배포 취소로 목표 미적용, 이전 버전 유지"]);
    expect(label(base({ deliveries: [delivery({ deployment_state: "FAILED" })] }))).toEqual(["ok:일치(멈춘 배포의 목표, 부분 적용)"]);
    expect(label(base({ deliveries: [delivery({ phase: "prepared" })] }))).toEqual(["fail:배포 성공 기록과 노드 단계(준비 완료)가 다름"]);
    expect(label(base({ deliveries: [delivery({ phase: "rejected", reason_code: "brand_new" })] }))).toEqual(["fail:거부: brand_new"]);
    expect(label(base({ deliveries: [delivery({ phase: "rejected" })] }))).toEqual(["fail:거부: 사유 없음"]);
    // The engine runs something else than it acknowledged.
    const other = base();
    other.report!.versions = [{ policy_id: "p1", version_id: v2, bundle_digest: digest }];
    expect(label(other)).toEqual(["fail:불일치: 활성 ACK와 엔진 보고의 버전이 다름"]);
    const missing = base();
    missing.report!.versions = [];
    expect(label(missing)).toEqual(["fail:불일치: 활성 ACK와 엔진 보고의 버전이 다름"]);
    const digestOnly = base();
    digestOnly.report!.versions = [{ policy_id: "p1", version_id: v1, bundle_digest: "e".repeat(64) }];
    expect(label(digestOnly)).toEqual(["fail:불일치: 활성 ACK와 엔진 보고의 번들 digest가 다름"]);
    // A report from before the last acknowledgement is waited for.
    const early = base({ deliveries: [delivery({ desired_version_id: v2, active_version_id: v2, updated_at: "2026-10-15T00:59:59Z" })] });
    early.active_versions[0]!.version_id = v2;
    expect(label(early)).toEqual(["wait:엔진 보고 대기(ACK 이후 보고 전)"]);
    const noDigest = base();
    noDigest.active_versions[0]!.bundle_digest = null;
    expect(label(noDigest)).toEqual(["neutral:버전 일치(ACK digest 기록 없음)"]);
    // A stale node's rows are its last state, never current.
    expect(label(base()).length).toBe(1);
    expect(policyRows(base(), true).map((r) => `${r.tone}:${r.label}`)).toEqual(["stale:마지막 보고: 일치(이 노드 배포 기록 없음)"]);
    expect(label(base({ deliveries: [delivery({ desired_version_id: v2 })] }))).toEqual(["fail:불일치: 최근 배포 목표와 활성 버전이 다름"]);
    // Without a report nothing is called a match.
    expect(label(base({ report: null }))).toEqual(["neutral:엔진 보고 없음, 일치 확인 불가"]);
  });

  it("opens a node's detail with resources, versions, and the refusal cause", async () => {
    setToken("tok");
    const node = base({ deliveries: [delivery({ deployment_state: "FAILED", desired_version_id: v2, active_version_id: null, phase: "rejected", reason_code: "invalid_signature" })] });
    serve((url) => (url.startsWith("/v1/nodes?") ? json({ items: [node], next_cursor: null }) : undefined));
    render(<NodesScreen now={now} />);
    fireEvent.click(await screen.findByRole("button", { name: "보기" }));
    const detail = screen.getByRole("region", { name: "노드 edge-1" });
    expect(detail.textContent).toContain("50 MiB");
    expect(detail.textContent).toContain("거부: 번들 서명 검증 실패");
    expect(detail.textContent).toContain(digest.slice(0, 8));
    expect(detail.textContent).toContain("다른 사이트의 처리도");
    expect(screen.getByRole("button", { name: "보기" }).getAttribute("aria-pressed")).toBe("true");
  });

  it("does not show resources an engine did not measure, or a stale node as current", () => {
    render(<NodeDetail node={base({ last_seen_at: "2026-10-15T00:50:00Z", report: { reported_at: "2026-10-15T00:50:00Z", resources: null, versions: [] } })} now={now} />);
    const detail = screen.getByRole("region", { name: "노드 edge-1" });
    expect(detail.textContent).toContain("엔진이 측정하지 않음");
    expect(detail.textContent).toContain("지금 상태가 아닙니다");
    expect(detail.textContent).not.toContain("MiB");
    cleanup();
    render(<NodeDetail node={base({ report: null, active_versions: [] })} now={now} />);
    expect(screen.getByRole("region", { name: "노드 edge-1" }).textContent).toContain("볼 수 있는 정책 기록이 없습니다");
  });
});

describe("deployment stages (S7-05b)", () => {
  const now = Date.parse("2026-10-15T00:10:00Z");
  const rec = (command: "prepare" | "activate", issued: string, deadline: string, ack: DeliveryRecord["ack"] = null): DeliveryRecord => ({
    command, generation: command === "prepare" ? 1 : 2, issued_at: issued, deadline_at: deadline, ack,
  });

  it("groups nodes by stage with their command and acknowledgement times", async () => {
    setToken("tok");
    const d: Deployment = {
      ...failed, state: "CANARY", failure_reason: null, partially_applied: false,
      nodes: [
        { ...failed.nodes[0]!, phase: "prepared", active_version_id: v1, stage: "canary",
          history: [rec("prepare", "2026-10-15T00:00:00Z", "2026-10-15T00:05:00Z", { phase: "prepared", received_at: "2026-10-15T00:00:03Z", reason_code: null }),
            rec("activate", "2026-10-15T00:01:00Z", "2026-10-15T00:20:00Z")] },
        { ...failed.nodes[1]!, phase: "prepared", reason_code: null, stage: "rollout",
          history: [rec("prepare", "2026-10-15T00:00:00Z", "2026-10-15T00:05:00Z", { phase: "prepared", received_at: "2026-10-15T00:00:04Z", reason_code: null })] },
      ],
    };
    serve((url) => (url === `/v1/deployments/${d.id}` ? json(d) : url.startsWith("/v1/deployments?") ? json({ items: [d], next_cursor: null }) : undefined));
    render(<DeploymentScreen deploymentId={d.id} now={now} />);
    const canary = await screen.findByRole("region", { name: /1단계 카나리/ });
    expect(canary.textContent).toContain(short(n1));
    expect(canary.textContent).toContain("준비 ACK");
    expect(canary.querySelector(".badge-ok")).not.toBeNull();
    expect(canary.textContent).toContain("ACK 대기");
    const rollout = screen.getByRole("region", { name: /2단계 확대/ });
    expect(rollout.textContent).toContain(short(n2));
    expect(rollout.textContent).toContain("보내지 않음");
    expect(document.body.textContent).toContain("확대 일시정지는 지원하지 않습니다");
  });

  it("marks an overdue command and a refusal with its reason, never as acknowledged", () => {
    render(<CommandCell records={[rec("activate", "2026-10-15T00:00:00Z", "2026-10-15T00:05:00Z")]} command="activate" now={now} open />);
    expect(document.body.textContent).toContain("기한 지남, ACK 없음");
    expect(document.body.textContent).not.toMatch(/(준비|활성) ACK/);
    cleanup();
    // An ended deployment withdrew the command: not the node's failure.
    render(<CommandCell records={[rec("activate", "2026-10-15T00:00:00Z", "2026-10-15T00:05:00Z")]} command="activate" now={now} open={false} />);
    expect(document.body.textContent).toContain("배포 종료로 명령 철회");
    expect(document.body.textContent).not.toContain("기한 지남");
    cleanup();
    // An acknowledgement after the deadline did not count.
    render(
      <CommandCell
        records={[rec("prepare", "2026-10-15T00:00:00Z", "2026-10-15T00:05:00Z", { phase: "prepared", received_at: "2026-10-15T00:05:01Z", reason_code: null })]}
        command="prepare"
        now={now}
        open={false}
      />,
    );
    expect(document.body.textContent).toContain("기한 후 준비 ACK, 배포에 반영 안 됨");
    expect(document.body.querySelector(".badge-ok")).toBeNull();
    cleanup();
    render(
      <CommandCell
        records={[rec("activate", "2026-10-15T00:01:00Z", "2026-10-15T00:05:00Z", { phase: "rejected", received_at: "2026-10-15T00:01:02Z", reason_code: null })]}
        command="activate"
        now={now}
        open
      />,
    );
    expect(document.body.textContent).toContain("거부 ACK");
    expect(document.body.textContent).toContain("사유 없음");
    cleanup();
    render(<CommandCell records={[]} command="activate" now={now} open />);
    expect(document.body.textContent).toContain("보내지 않음");
    cleanup();
    render(
      <CommandCell
        records={[rec("prepare", "2026-10-15T00:00:00Z", "2026-10-15T00:05:00Z"), rec("prepare", "2026-10-15T00:06:00Z", "2026-10-15T00:11:00Z",
          { phase: "rejected", received_at: "2026-10-15T00:06:02Z", reason_code: "self_test_failed" })]}
        command="prepare"
        now={now}
        open
      />,
    );
    expect(document.body.textContent).toContain("거부 ACK");
    expect(document.body.textContent).toContain("정상 요청 자체 시험 실패");
    expect(document.body.textContent).toContain("(2회)");
    cleanup();
    render(<CommandCell records={undefined} command="prepare" now={now} open />);
    expect(document.body.textContent).toContain("기록 없음");
  });

  it("says a single-node deployment has no canary judgement", async () => {
    setToken("tok");
    const d: Deployment = { ...failed, nodes: [{ ...failed.nodes[0]!, history: [] }] };
    serve((url) => (url === `/v1/deployments/${d.id}` ? json(d) : url.startsWith("/v1/deployments?") ? json({ items: [d], next_cursor: null }) : undefined));
    render(<DeploymentScreen deploymentId={d.id} now={now} />);
    expect((await screen.findByRole("region", { name: /1단계 카나리/ })).textContent).toContain("카나리 효과가 없습니다");
    expect(screen.queryByRole("region", { name: /2단계 확대/ })).toBeNull();
  });
});
