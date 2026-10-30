import { useState } from "react";
import type { NodeStatus, Page, SecurityEvent, Site } from "../api/types";
import { useApi } from "../api/useApi";
import { Badge, Link, LoadView, short, Time } from "../ui/common";
import { CollectionStatus } from "./Collection";
import { decisionLabel } from "./Events";
import { nodeHealth, useTicking } from "./Nodes";
import { TrafficPanels } from "./Traffic";

export function OverviewScreen({ now: fixedNow }: { now?: number }) {
  const [sites] = useApi<Page<Site>>("/v1/sites?limit=200");
  const [nodes, reloadNodes] = useApi<Page<NodeStatus>>("/v1/nodes?limit=200");
  const now = useTicking(reloadNodes, fixedNow);
  const [picked, setPicked] = useState("");
  const siteList = sites.kind === "data" ? sites.data.items : [];
  const siteId = picked || siteList[0]?.id || "";
  return (
    <section className="screen">
      <div className="screen-head">
        <h2>개요</h2>
        {siteList.length > 1 ? (
          <label className="inline">
            사이트
            <select value={siteId} onChange={(e) => setPicked(e.target.value)}>
              {siteList.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>
        ) : null}
      </div>
      {siteId ? <TrafficPanels key={siteId} siteId={siteId} now={fixedNow} /> : null}
      <div className="row">
        <section className="panel wide" aria-labelledby="ov-nodes">
          <div className="panel-head">
            <h3 id="ov-nodes">정책 적용 상태</h3>
            <Link to="/ui/nodes">노드 보기</Link>
          </div>
          <LoadView load={nodes}>
            {(page) => {
              if (page.items.length === 0) return <p>볼 수 있는 노드가 없습니다. 노드 상태는 배정 사이트의 operator 이상만 봅니다.</p>;
              const states = page.items.map((n) => nodeHealth(n, now));
              const ready = states.filter((s) => !s.stale && s.label === "준비").length;
              const stale = states.filter((s) => s.stale).length;
              return (
                <>
                  <p>
                    노드 {page.items.length}개 중 준비 {ready}개, 응답 없음 {stale}개, 준비 안 됨 {page.items.length - ready - stale}개입니다.
                  </p>
                  <ul className="tiles" aria-label="노드">
                    {page.items.map((n, i) => {
                      const h = states[i]!;
                      const tone = h.stale ? "stale" : h.label === "준비" ? "ok" : "wait";
                      return (
                        <li key={n.id} className={`tile tile-${tone}`}>
                          <span className="tile-name">{n.name}</span>
                          <span className="tile-meta">{n.active_versions.map((v) => short(v.version_id)).join(", ") || "실행 중인 버전 없음"}</span>
                          <Badge tone={tone}>{h.label}</Badge>
                        </li>
                      );
                    })}
                  </ul>
                </>
              );
            }}
          </LoadView>
        </section>
        <section className="panel narrow" aria-labelledby="ov-sites">
          <h3 id="ov-sites">사이트</h3>
          <LoadView load={sites}>
            {(page) =>
              page.items.length === 0 ? (
                <p>역할이 있는 사이트가 없습니다.</p>
              ) : (
                <ul className="stream">
                  {page.items.map((s) => (
                    <li key={s.id}>
                      <span className="grow">
                        <Link to={`/ui/sites/${s.id}`}>{s.name}</Link> <small>{s.hostname}</small>
                      </span>
                      <Link to={`/ui/sites/${s.id}/deployments`}>배포</Link>
                      <Link to={`/ui/sites/${s.id}/events`}>탐지 이벤트</Link>
                    </li>
                  ))}
                </ul>
              )
            }
          </LoadView>
        </section>
      </div>
      {siteId ? <RecentEvents key={siteId} siteId={siteId} /> : null}
      {siteId ? <CollectionStatus key={`c-${siteId}`} siteId={siteId} now={fixedNow} /> : null}
    </section>
  );
}

// RecentEvents is the stream panel of the design: the latest events of one
// site in the last 24 hours, read from the same API as the events screen.
function RecentEvents({ siteId }: { siteId: string }) {
  const [to] = useState(() => new Date());
  const q = new URLSearchParams({ site_id: siteId, from: new Date(to.getTime() - 24 * 3600_000).toISOString(), to: to.toISOString(), limit: "8" });
  const [load] = useApi<Page<SecurityEvent>>(`/v1/security-events?${q}`);
  return (
    <section className="panel" aria-labelledby="ov-events">
      <div className="panel-head">
        <h3 id="ov-events">최근 탐지 이벤트(24시간)</h3>
        <Link to={`/ui/sites/${siteId}/events`}>전체 보기</Link>
      </div>
      <LoadView load={load}>
        {(page) =>
          page.items.length === 0 ? (
            <p>조회된 이벤트가 없습니다. 공격이 없었다는 뜻은 아닙니다. 아래 이벤트 수집 상태를 함께 확인하세요.</p>
          ) : (
            <ol className="stream">
              {page.items.map((e) => (
                <li key={e.event_id}>
                  <Time value={e.occurred_at} />
                  {decisionLabel(e)}
                  <span className="grow">{e.matched_rules.map((m) => `${m.rule_id} ${m.target_name}`).join(", ") || e.reason_code}</span>
                  <span className="muted">{e.policy_version_id ? short(e.policy_version_id) : "-"}</span>
                </li>
              ))}
            </ol>
          )
        }
      </LoadView>
    </section>
  );
}
