import { useEffect, useState } from "react";
import type { NodeStatus, Page } from "../api/types";
import { useApi } from "../api/useApi";
import { Badge, LoadView, short, Time } from "../ui/common";

// A node whose heartbeat is older than this shows its last report as
// stale and is never called healthy (docs/08 section 3, docs/12 alert).
export const staleAfterMs = 30_000;

export function nodeHealth(n: NodeStatus, now: number): { label: string; stale: boolean } {
  if (!n.last_seen_at) return { label: "보고 없음", stale: true };
  if (now - Date.parse(n.last_seen_at) > staleAfterMs) return { label: `응답 없음(마지막 보고: ${n.ready ? "준비" : "준비 안 됨"})`, stale: true };
  return { label: n.ready ? "준비" : "준비 안 됨", stale: false };
}

// useTicking refetches and re-evaluates staleness every few seconds, so a
// node that stops reporting while the page is open turns stale.
export function useTicking(reload: () => void, fixedNow?: number): number {
  const [now, setNow] = useState(() => fixedNow ?? Date.now());
  useEffect(() => {
    if (fixedNow !== undefined) return;
    const t = setInterval(() => {
      setNow(Date.now());
      reload();
    }, 10_000);
    return () => clearInterval(t);
  }, [reload, fixedNow]);
  return fixedNow ?? now;
}

export function NodesScreen({ now: fixedNow }: { now?: number }) {
  const [load, reload] = useApi<Page<NodeStatus>>("/v1/nodes?limit=200");
  const now = useTicking(reload, fixedNow);
  return (
    <section className="screen">
      <div className="screen-head">
        <h2>노드</h2>
        <p className="muted">응답 없음은 이 브라우저의 시계로 마지막 보고가 30초 넘게 지난 노드입니다. 마지막 상태만 회색으로 보여줍니다.</p>
      </div>
      <section className="panel">
        <LoadView load={load}>
          {(page) =>
            page.items.length === 0 ? (
              <p>볼 수 있는 노드가 없습니다. 노드 상태는 배정 사이트의 operator 이상만 봅니다.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">이름</th>
                      <th scope="col">상태</th>
                      <th scope="col">마지막 보고</th>
                      <th scope="col">프록시 세대</th>
                      <th scope="col">실행 중인 정책 버전</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((n) => {
                      const h = nodeHealth(n, now);
                      return (
                        <tr key={n.id} className={h.stale ? "stale" : undefined}>
                          <td className="mono">{n.name}</td>
                          <td>
                            <Badge tone={h.stale ? "stale" : n.ready ? "ok" : "wait"}>{h.label}</Badge>
                          </td>
                          <td>
                            <Time value={n.last_seen_at} />
                          </td>
                          <td>{n.proxy_generation}</td>
                          <td className="mono">{n.active_versions.map((v) => `${short(v.policy_id)}: ${short(v.version_id)}`).join(", ") || "없음"}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )
          }
        </LoadView>
      </section>
    </section>
  );
}
