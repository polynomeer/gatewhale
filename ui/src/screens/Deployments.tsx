import { useState } from "react";
import { APIError, newIdempotencyKey, send, type Problem } from "../api/client";
import type { Deployment, DeploymentNode, Page, Policy } from "../api/types";
import { useApi } from "../api/useApi";
import { Badge, Link, LoadView, ProblemMessage, short, Time, type Tone } from "../ui/common";

const running = new Set(["CREATED", "PREPARING", "CANARY", "ROLLING_OUT"]);

// StateLabel never shows success before the deployment really succeeded
// (docs/07: 202 is acceptance, success needs every node's active ACK).
export function StateLabel({ d }: { d: Deployment }) {
  if (d.state === "SUCCEEDED")
    return (
      <strong className="badge badge-ok">
        <span aria-hidden="true">●</span>성공(모든 노드 active ACK)
      </strong>
    );
  if (d.state === "FAILED")
    return (
      <strong className="badge badge-fail">
        <span aria-hidden="true">✕</span>실패({d.failure_reason}){d.partially_applied ? ", 일부 노드에 적용됨" : ""}
      </strong>
    );
  if (running.has(d.state)) return <Badge tone="wait">진행 중({d.state})</Badge>;
  return <Badge tone="neutral">{d.state}</Badge>;
}

const stepOrder = ["CREATED", "PREPARING", "CANARY", "ROLLING_OUT", "SUCCEEDED"];
const stepNames = ["생성", "준비", "카나리", "전체 확대", "완료"];

// Steps marks the steps a running or succeeded deployment has passed. A
// failed or cancelled deployment does not say where it stopped, so no step
// is claimed for it (S7-05).
export function Steps({ state }: { state: string }) {
  const at = stepOrder.indexOf(state);
  if (at < 0) return <p className="muted">이 배포가 어느 단계에서 멈췄는지는 API가 알려주지 않습니다. 노드별 상태를 확인하세요.</p>;
  return (
    <ol className="steps" aria-label="배포 단계">
      {stepNames.map((name, i) => {
        const done = i < at || state === "SUCCEEDED";
        const current = i === at && !done;
        return (
          <li key={name} className={done ? "done" : current ? "current" : "todo"} aria-current={current ? "step" : undefined}>
            <span className="step-state">{done ? "✓ 지남" : current ? "◐ 진행 중" : "대기"}</span>
            {i + 1} {name}
          </li>
        );
      })}
    </ol>
  );
}

export function DeploymentsScreen({ siteId }: { siteId: string }) {
  const [load] = useApi<Page<Deployment>>(`/v1/deployments?site_id=${siteId}&limit=100`);
  return (
    <section className="screen">
      <h2>배포</h2>
      <section className="panel">
        <LoadView load={load}>
          {(page) =>
            page.items.length === 0 ? (
              <p>배포가 없습니다.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">배포</th>
                      <th scope="col">종류</th>
                      <th scope="col">상태</th>
                      <th scope="col">목표 버전</th>
                      <th scope="col">생성</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((d) => (
                      <tr key={d.id}>
                        <td>
                          <Link to={`/ui/deployments/${d.id}`}>{short(d.id)}</Link>
                        </td>
                        <td>{d.kind === "rollback" ? `롤백(${short(d.rollback_of ?? "")})` : "배포"}</td>
                        <td>
                          <StateLabel d={d} />
                        </td>
                        <td>
                          <Link to={`/ui/versions/${d.version_id}`}>{short(d.version_id)}</Link>
                        </td>
                        <td>
                          <Time value={d.created_at} />
                        </td>
                      </tr>
                    ))}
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

// nodeState states whether a node runs the desired version, is still
// applying it, or failed, without hiding what it actually runs.
export function nodeState(n: DeploymentNode): string {
  if (n.phase === "rejected") return `거부(${n.reason_code ?? "사유 없음"})`;
  if (n.phase === "active" && n.active_version_id === n.desired_version_id) return "active";
  if (n.active_version_id && n.active_version_id !== n.desired_version_id) return "불일치";
  return `적용 중(${n.phase})`;
}

function nodeTone(n: DeploymentNode): Tone {
  if (n.phase === "rejected") return "fail";
  if (n.phase === "active" && n.active_version_id === n.desired_version_id) return "ok";
  return "wait";
}

// rollbackCandidate is the version of the policy's latest successful
// deployment other than this deployment's target: what a rollback returns
// to (docs/08 section 2).
export function rollbackCandidate(d: Deployment, history: Deployment[]): Deployment | undefined {
  return history.find((h) => h.state === "SUCCEEDED" && h.version_id !== d.version_id && h.created_at <= d.created_at);
}

function DeploymentContext({ deployment: d }: { deployment: Deployment }) {
  const [policy] = useApi<Policy>(`/v1/policies/${d.policy_id}`);
  const [history] = useApi<Page<Deployment>>(`/v1/deployments?site_id=${d.site_id}&policy_id=${d.policy_id}&limit=50`);
  const lastSucceeded = history.kind === "data" ? history.data.items.find((h) => h.state === "SUCCEEDED") : undefined;
  const back = history.kind === "data" ? rollbackCandidate(d, history.data.items) : undefined;
  return (
    <dl className="kv">
      <div>
        <dt>목표 버전</dt>
        <dd>
          <Link to={`/ui/versions/${d.version_id}`}>{short(d.version_id)}</Link>
        </dd>
      </div>
      <div>
        <dt>마지막 성공 배포의 버전</dt>
        <dd>{lastSucceeded ? <Link to={`/ui/versions/${lastSucceeded.version_id}`}>{short(lastSucceeded.version_id)}</Link> : "없음"}</dd>
      </div>
      <div>
        <dt>영향 라우트</dt>
        <dd>{policy.kind === "data" ? <code>{policy.data.route_id}</code> : "불러오는 중"}</dd>
      </div>
      <div>
        <dt>카나리 노드</dt>
        <dd>{d.nodes[0] ? <code>{short(d.nodes[0].node_id)}</code> : "없음"}</dd>
      </div>
      <div>
        <dt>실패 시 되돌릴 버전</dt>
        <dd>{back ? <Link to={`/ui/versions/${back.version_id}`}>{short(back.version_id)}</Link> : "이전 성공 배포 없음"}</dd>
      </div>
    </dl>
  );
}

export function DeploymentScreen({ deploymentId }: { deploymentId: string }) {
  const [load, reload] = useApi<Deployment>(`/v1/deployments/${deploymentId}`);
  const policyQuery = load.kind === "data" ? `/v1/deployments?site_id=${load.data.site_id}&policy_id=${load.data.policy_id}&limit=50` : null;
  const [history] = useApi<Page<Deployment>>(policyQuery);
  return (
    <section className="screen">
      <LoadView load={load}>
        {(d) => (
          <>
            <div className="screen-head">
              <h2>
                배포 {short(d.id)} <StateLabel d={d} />
              </h2>
              <button onClick={reload}>새로 고침</button>
            </div>
            <Steps state={d.state} />
            {d.state === "FAILED" && d.partially_applied ? (
              <p className="note">
                <strong>부분 실패</strong> 일부 노드에 적용되었습니다. 성공한 노드의 상태는 아래에 그대로 보여줍니다.
              </p>
            ) : null}
            <section className="panel">
              <DeploymentContext deployment={d} />
              <p>사유: {d.reason}</p>
            </section>
            <section className="panel">
              <div className="table-wrap">
                <table>
                  <caption>노드(첫 노드가 카나리)</caption>
                  <thead>
                    <tr>
                      <th scope="col">노드</th>
                      <th scope="col">상태</th>
                      <th scope="col">목표 버전</th>
                      <th scope="col">실행 중인 버전</th>
                      <th scope="col">갱신</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.nodes.map((n, i) => (
                      <tr key={n.node_id}>
                        <td>
                          <code>{short(n.node_id)}</code>
                          {i === 0 ? " (카나리)" : ""}
                        </td>
                        <td>
                          <Badge tone={nodeTone(n)}>{nodeState(n)}</Badge>
                        </td>
                        <td>{short(n.desired_version_id)}</td>
                        <td>{n.active_version_id ? short(n.active_version_id) : "보고 없음"}</td>
                        <td>
                          <Time value={n.updated_at} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
            <RollbackForm deployment={d} candidate={rollbackCandidate(d, history.kind === "data" ? history.data.items : [])} />
          </>
        )}
      </LoadView>
    </section>
  );
}

function RollbackForm({ deployment, candidate }: { deployment: Deployment; candidate?: Deployment }) {
  const [key] = useState(newIdempotencyKey);
  const [target, setTarget] = useState("");
  const [validation, setValidation] = useState("");
  const useCandidate = () => {
    if (candidate) {
      setTarget(candidate.version_id);
      setValidation(candidate.validation_id);
    }
  };
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<Problem | null>(null);
  const [created, setCreated] = useState<Deployment | null>(null);
  const submit = async () => {
    setProblem(null);
    try {
      setCreated(
        await send<Deployment>(`/v1/deployments/${deployment.id}/rollback`, { target_version_id: target, validation_id: validation, reason }, key),
      );
    } catch (e) {
      if (e instanceof APIError) setProblem(e.problem);
      else setProblem({ status: 0, title: String(e) });
    }
  };
  return (
    <form
      className="panel"
      aria-label="롤백"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <h3>롤백</h3>
      <p className="muted">롤백은 이전 버전을 대상으로 하는 새 배포이며, 진행 중인 배포는 rollback_requested로 끝납니다.</p>
      {candidate ? (
        <button type="button" className="small" onClick={useCandidate}>
          마지막 성공 버전 {short(candidate.version_id)}으로 채우기
        </button>
      ) : null}
      <div className="fields">
        <label>
          되돌릴 버전 ID <input value={target} onChange={(e) => setTarget(e.target.value)} required />
        </label>
        <label>
          그 버전의 통과한 검증 ID <input value={validation} onChange={(e) => setValidation(e.target.value)} required />
        </label>
      </div>
      <label>
        사유 <input value={reason} onChange={(e) => setReason(e.target.value)} required minLength={10} />
      </label>
      <div className="actions">
        <button type="submit" className="danger">
          롤백 배포 만들기
        </button>
      </div>
      {created ? (
        <p role="status">
          롤백 배포가 접수되었습니다. 접수는 성공이 아닙니다. <Link to={`/ui/deployments/${created.id}`}>진행 상황 보기</Link>
        </p>
      ) : null}
      {problem ? <ProblemMessage problem={problem} /> : null}
    </form>
  );
}
