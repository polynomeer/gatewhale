import { useEffect, useState } from "react";
import type { NodeStatus, Page } from "../api/types";
import { useApi } from "../api/useApi";
import { Badge, Link, LoadView, short, Time, type Tone } from "../ui/common";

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

// rejectLabels names the reasons a node refuses a delivery
// (specs/node-protocol.md section 3).
export const rejectLabels: Record<string, string> = {
  invalid_signature: "번들 서명 검증 실패",
  compile_failed: "규칙 컴파일 실패",
  self_test_failed: "정상 요청 자체 시험 실패",
  incompatible_generation: "명령 세대가 활성 버전보다 낮음",
  deadline_exceeded: "적용 기한 초과",
};

const phaseLabels: Record<string, string> = { pending: "명령 대기", prepared: "준비 완료", active: "활성", rejected: "거부" };
const running = new Set(["CREATED", "PREPARING", "CANARY", "ROLLING_OUT"]);

// PolicyRow is one policy on a node: what the latest deployment asked
// for, what the node acknowledged, and what its engine says it runs.
export interface PolicyRow {
  policyId: string;
  desired: string | null;
  acked: string | null;
  ackedDigest: string | null;
  reported: string | null;
  reportedDigest: string | null;
  delivery: NodeStatus["deliveries"][number] | null;
  tone: Tone;
  label: string;
}

// policyState names one policy's state. A value the API does not have is
// never assumed to match, a stopped deployment that never reached this
// node is not this node's failure, and a report older than the last
// acknowledgement is waited for rather than called a mismatch.
function policyState(n: NodeStatus, r: Omit<PolicyRow, "tone" | "label">): [Tone, string] {
  const d = r.delivery;
  if (d?.phase === "rejected") return ["fail", `거부: ${d.reason_code ? (rejectLabels[d.reason_code] ?? d.reason_code) : "사유 없음"}`];
  if (d && running.has(d.deployment_state) && d.phase !== "active") return ["wait", `적용 중(${phaseLabels[d.phase] ?? d.phase})`];
  if (n.report === null) return ["neutral", "엔진 보고 없음, 일치 확인 불가"];
  const versionDiffers = r.acked !== r.reported;
  if (versionDiffers || (r.ackedDigest !== null && r.reportedDigest !== null && r.ackedDigest !== r.reportedDigest)) {
    if (d && Date.parse(n.report.reported_at) < Date.parse(d.updated_at)) return ["wait", "엔진 보고 대기(ACK 이후 보고 전)"];
    return ["fail", `불일치: 활성 ACK와 엔진 보고의 ${versionDiffers ? "버전이" : "번들 digest가"} 다름`];
  }
  if (d && d.phase !== "active") {
    if (d.deployment_state === "SUCCEEDED") return ["fail", `배포 성공 기록과 노드 단계(${phaseLabels[d.phase] ?? d.phase})가 다름`];
    return ["neutral", `배포 ${d.deployment_state === "CANCELLED" ? "취소" : "실패"}로 목표 미적용, 이전 버전 유지`];
  }
  if (d && d.desired_version_id !== r.acked) return ["fail", "불일치: 최근 배포 목표와 활성 버전이 다름"];
  if (r.ackedDigest === null) return ["neutral", "버전 일치(ACK digest 기록 없음)"];
  if (d && (d.deployment_state === "FAILED" || d.deployment_state === "CANCELLED")) return ["ok", "일치(멈춘 배포의 목표, 부분 적용)"];
  return ["ok", d ? "일치" : "일치(이 노드 배포 기록 없음)"];
}

// policyRows joins the three views of each policy and names the state. A
// node that stopped reporting shows each state as its last one.
export function policyRows(n: NodeStatus, stale = false): PolicyRow[] {
  const ids = new Set([...n.active_versions.map((v) => v.policy_id), ...(n.report?.versions ?? []).map((v) => v.policy_id), ...n.deliveries.map((d) => d.policy_id)]);
  return [...ids].sort().map((policyId) => {
    const a = n.active_versions.find((v) => v.policy_id === policyId);
    const r = n.report?.versions.find((v) => v.policy_id === policyId);
    const row = { policyId, desired: null as string | null, acked: a?.version_id ?? null, ackedDigest: a?.bundle_digest ?? null,
      reported: r?.version_id ?? null, reportedDigest: r?.bundle_digest ?? null, delivery: n.deliveries.find((x) => x.policy_id === policyId) ?? null };
    row.desired = row.delivery?.desired_version_id ?? null;
    const [tone, label] = policyState(n, row);
    return stale ? { ...row, tone: "stale" as Tone, label: `마지막 보고: ${label}` } : { ...row, tone, label };
  });
}

const mib = (b: number) => `${(b / (1 << 20)).toLocaleString("ko-KR", { maximumFractionDigits: 1 })} MiB`;
const v = (id: string | null) => (id ? <Link to={`/ui/versions/${id}`}>{short(id)}</Link> : <span className="muted">없음</span>);

// NodeDetail shows one node's last report and each policy's desired,
// acknowledged, and reported version with the cause of any difference.
export function NodeDetail({ node: n, now }: { node: NodeStatus; now: number }) {
  const h = nodeHealth(n, now);
  const rows = policyRows(n, h.stale);
  return (
    <section className="panel" aria-labelledby="node-detail">
      <div className="panel-head">
        <h3 id="node-detail">노드 {n.name}</h3>
        <Badge tone={h.stale ? "stale" : n.ready ? "ok" : "wait"}>{h.label}</Badge>
      </div>
      {h.stale ? <p className="muted">응답 없는 노드입니다. 아래 값은 마지막 보고이며 지금 상태가 아닙니다.</p> : null}
      <dl className="kv">
        <div>
          <dt>마지막 보고</dt>
          <dd>
            <Time value={n.report?.reported_at ?? n.last_seen_at} />
          </dd>
        </div>
        {n.report?.resources ? (
          <>
            <div>
              <dt>실행 중인 검사</dt>
              <dd>{n.report.resources.active_jobs}</dd>
            </div>
            <div>
              <dt>슬롯 대기</dt>
              <dd>{n.report.resources.queue_depth}</dd>
            </div>
            <div>
              <dt>엔진 메모리(메모리 상한 기준)</dt>
              <dd>{mib(n.report.resources.memory_bytes)}</dd>
            </div>
          </>
        ) : (
          <div>
            <dt>자원</dt>
            <dd>
              <Badge tone="stale">{n.report ? "엔진이 측정하지 않음" : "보고 없음"}</Badge>
            </dd>
          </div>
        )}
        <div>
          <dt>프록시 세대</dt>
          <dd>{n.proxy_generation}</dd>
        </div>
      </dl>
      <p className="muted">자원은 노드 전체 값이므로 여러 사이트를 맡은 노드에서는 다른 사이트의 처리도 들어 있습니다.</p>
      {rows.length === 0 ? (
        <p>이 노드에 볼 수 있는 정책 기록이 없습니다.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <caption className="muted">정책별 버전: 최근 배포 목표, 활성 ACK, 엔진 보고</caption>
            <thead>
              <tr>
                <th scope="col">정책</th>
                <th scope="col">상태</th>
                <th scope="col">목표(최근 배포)</th>
                <th scope="col">활성 ACK</th>
                <th scope="col">엔진 보고</th>
                <th scope="col">번들 digest</th>
                <th scope="col">배포</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.policyId}>
                  <td className="mono">{short(r.policyId)}</td>
                  <td>
                    <Badge tone={r.tone}>{r.label}</Badge>
                  </td>
                  <td className="mono">{v(r.desired)}</td>
                  <td className="mono">{v(r.acked)}</td>
                  <td className="mono">{n.report ? v(r.reported) : <span className="muted">보고 없음</span>}</td>
                  <td className="mono">
                    {r.ackedDigest ? short(r.ackedDigest) : "-"}
                    {r.reportedDigest && r.reportedDigest !== r.ackedDigest ? ` / 보고 ${short(r.reportedDigest)}` : ""}
                  </td>
                  <td>
                    {r.delivery ? (
                      <>
                        <Link to={`/ui/deployments/${r.delivery.deployment_id}`}>{short(r.delivery.deployment_id)}</Link>{" "}
                        <small>
                          {r.delivery.deployment_state}, <Time value={r.delivery.updated_at} />
                        </small>
                      </>
                    ) : (
                      "-"
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted">
        거부 사유는 노드가 보낸 거부 원인입니다. 통과한 검사 항목별 기록은 노드 프로토콜에 없어 보여주지 않습니다. 엔진 보고는 노드가 보낸 값이며 배포 판단에 쓰지
        않습니다.
      </p>
    </section>
  );
}

export function NodesScreen({ now: fixedNow }: { now?: number }) {
  const [load, reload] = useApi<Page<NodeStatus>>("/v1/nodes?limit=200");
  const now = useTicking(reload, fixedNow);
  const [picked, setPicked] = useState<string | null>(null);
  const selected = load.kind === "data" ? load.data.items.find((n) => n.id === picked) : undefined;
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
                      <th scope="col">활성 ACK 버전</th>
                      <th scope="col">상세</th>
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
                          <td>
                            <button className="small" aria-pressed={n.id === picked} onClick={() => setPicked(n.id)}>
                              보기
                            </button>
                          </td>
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
      {selected ? (
        <NodeDetail node={selected} now={now} />
      ) : picked && load.kind === "data" ? (
        <p className="muted">고른 노드가 더 이상 목록에 없습니다.</p>
      ) : null}
    </section>
  );
}
