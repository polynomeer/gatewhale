import { useState } from "react";
import { APIError, newIdempotencyKey, send, type Problem } from "../api/client";
import type { NodeStatus, Page, Policy, PolicyVersion, Validation } from "../api/types";
import { useApi } from "../api/useApi";
import { Link, LoadView, ModeBadge, ProblemMessage, short, Time } from "../ui/common";
import { diffPolicy } from "../ui/diff";
import { nodeHealth, useTicking } from "./Nodes";

// VersionStrip lists a policy's versions oldest first with how many of the
// site's nodes report running each one. Nodes past the stale limit are
// counted apart and never as running (docs/08 section 3). Node status needs
// an operator role on the site, so a viewer sees the versions without counts.
export function VersionStrip({ versions, current, now: fixedNow }: { versions: PolicyVersion[]; current?: string; now?: number }) {
  const siteId = versions[0]?.site_id;
  const [nodes, reload] = useApi<Page<NodeStatus>>(siteId ? `/v1/nodes?site_id=${siteId}&limit=200` : null);
  const now = useTicking(reload, fixedNow);
  const fresh = new Map<string, number>();
  const stale = new Map<string, number>();
  if (nodes.kind === "data")
    for (const n of nodes.data.items) {
      const into = nodeHealth(n, now).stale ? stale : fresh;
      for (const a of n.active_versions) into.set(a.version_id, (into.get(a.version_id) ?? 0) + 1);
    }
  const ordered = [...versions].sort((a, b) => a.version_no - b.version_no);
  const count = (id: string) => {
    const f = fresh.get(id) ?? 0;
    const st = stale.get(id) ?? 0;
    const parts = [f > 0 ? `● 노드 ${f}` : "", st > 0 ? `○ 응답 없음 ${st}(마지막 보고)` : ""].filter(Boolean);
    return ` · ${parts.join(" · ") || "실행 노드 없음"}`;
  };
  const noRole = nodes.kind === "problem" && (nodes.problem.status === 403 || nodes.problem.status === 404);
  return (
    <div className="panel">
      <h3>버전 이력</h3>
      <ol className="strip">
        {ordered.map((v) => (
          <li key={v.id} className={(fresh.get(v.id) ?? 0) > 0 ? "running" : undefined} aria-current={v.id === current ? "true" : undefined}>
            <Link to={`/ui/versions/${v.id}`}>v{v.version_no}</Link>
            {nodes.kind === "data" ? count(v.id) : ""}
            {v.id === current ? " · 이 버전" : ""}
          </li>
        ))}
      </ol>
      {noRole ? <p className="muted">이 사이트의 노드 상태를 볼 역할이 없어 버전별 실행 노드 수를 보여주지 않습니다.</p> : null}
      {nodes.kind === "problem" && !noRole ? <ProblemMessage problem={nodes.problem} /> : null}
      {nodes.kind === "data" && nodes.data.next_cursor ? <p className="muted">노드가 200개를 넘어 앞의 200개만 셉니다.</p> : null}
    </div>
  );
}

export function PoliciesScreen({ siteId }: { siteId: string }) {
  const [load] = useApi<Page<Policy>>(`/v1/sites/${siteId}/policies?limit=200`);
  return (
    <section className="screen">
      <h2>정책</h2>
      <section className="panel">
        <LoadView load={load}>
          {(page) =>
            page.items.length === 0 ? (
              <p>정책이 없습니다.</p>
            ) : (
              <ul className="stream">
                {page.items.map((p) => (
                  <li key={p.id}>
                    <span className="grow">
                      <Link to={`/ui/policies/${p.id}`}>{p.name}</Link>
                    </span>
                    <span className="muted">route {short(p.route_id)}</span>
                  </li>
                ))}
              </ul>
            )
          }
        </LoadView>
      </section>
    </section>
  );
}

export function PolicyScreen({ policyId }: { policyId: string }) {
  const [policy] = useApi<Policy>(`/v1/policies/${policyId}`);
  const [versions] = useApi<Page<PolicyVersion>>(`/v1/policies/${policyId}/versions?limit=200`);
  return (
    <section className="screen">
      <LoadView load={policy}>{(p) => <h2>정책 {p.name}</h2>}</LoadView>
      <LoadView load={versions}>
        {(page) => (
          <>
            <VersionStrip versions={page.items} />
            <section className="panel">
              <div className="table-wrap">
                <table>
                  <caption>버전(최신순)</caption>
                  <thead>
                    <tr>
                      <th scope="col">버전</th>
                      <th scope="col">모드</th>
                      <th scope="col">예외</th>
                      <th scope="col">해시</th>
                      <th scope="col">작성</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((v) => (
                      <tr key={v.id}>
                        <td>
                          <Link to={`/ui/versions/${v.id}`}>v{v.version_no}</Link>
                        </td>
                        <td>
                          <ModeBadge mode={v.content.mode} />
                        </td>
                        <td>{v.content.exceptions?.length ?? 0}</td>
                        <td>
                          <code>{v.content_hash.slice(0, 12)}</code>
                        </td>
                        <td>
                          {v.created_by}, <Time value={v.created_at} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}
      </LoadView>
    </section>
  );
}

export function VersionScreen({ versionId }: { versionId: string }) {
  const [version] = useApi<PolicyVersion>(`/v1/policy-versions/${versionId}`);
  return (
    <section className="screen">
      <LoadView load={version}>{(v) => <VersionDetail version={v} />}</LoadView>
    </section>
  );
}

function VersionDetail({ version }: { version: PolicyVersion }) {
  const [versions] = useApi<Page<PolicyVersion>>(`/v1/policies/${version.policy_id}/versions?limit=200`);
  const previous = versions.kind === "data" ? versions.data.items.find((v) => v.version_no === version.version_no - 1) : undefined;
  const changes = previous ? diffPolicy(previous.content, version.content) : [];
  return (
    <>
      <div className="screen-head">
        <h2>
          버전 v{version.version_no} <ModeBadge mode={version.content.mode} />
        </h2>
        <Link to={`/ui/policies/${version.policy_id}`}>정책 보기</Link>
      </div>
      <p className="muted">
        해시 <code>{version.content_hash}</code>, {version.created_by}, <Time value={version.created_at} />
      </p>
      {versions.kind === "data" ? <VersionStrip versions={versions.data.items} current={version.id} /> : null}
      <div className="row">
        <section className="panel wide">
          <h3>이전 버전과의 차이</h3>
          {version.version_no === 1 ? (
            <p>첫 버전입니다.</p>
          ) : !previous ? (
            <p role="status">이전 버전을 불러오는 중이거나 찾지 못했습니다.</p>
          ) : changes.length === 0 ? (
            <p>바뀐 필드가 없습니다.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">필드</th>
                    <th scope="col">이전</th>
                    <th scope="col">이후</th>
                  </tr>
                </thead>
                <tbody>
                  {changes.map((c) => (
                    <tr key={c.path} className="changed">
                      <td>
                        <code>{c.path}</code>
                      </td>
                      <td>{c.before === undefined ? "(없음)" : JSON.stringify(c.before)}</td>
                      <td>{c.after === undefined ? "(없음)" : JSON.stringify(c.after)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        <ValidateForm version={version} />
      </div>
    </>
  );
}

function ValidateForm({ version }: { version: PolicyVersion }) {
  const [key] = useState(newIdempotencyKey);
  const [reason, setReason] = useState("");
  const [result, setResult] = useState<Validation | null>(null);
  const [problem, setProblem] = useState<Problem | null>(null);
  const submit = async () => {
    setProblem(null);
    try {
      setResult(await send<Validation>(`/v1/policy-versions/${version.id}/validations`, { reason }, key));
    } catch (e) {
      if (e instanceof APIError) setProblem(e.problem);
      else throw e;
    }
  };
  return (
    <form
      className="panel narrow"
      aria-label="검증"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <h3>검증</h3>
      <p className="muted">검증은 지원 범위, 엔진 컴파일, 정상 요청 회귀를 검사합니다. 접수만으로는 통과가 아닙니다.</p>
      <label>
        사유 <input value={reason} onChange={(e) => setReason(e.target.value)} required minLength={10} />
      </label>
      <div className="actions">
        <button type="submit">검증 요청</button>
      </div>
      {result ? (
        <p role="status">
          검증이 접수되었습니다(<code>{short(result.id)}</code>, {result.status}). 접수는 통과가 아닙니다.
        </p>
      ) : null}
      {problem ? <ProblemMessage problem={problem} /> : null}
    </form>
  );
}
