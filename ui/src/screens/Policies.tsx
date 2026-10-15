import { useState } from "react";
import { APIError, newIdempotencyKey, send, type Problem } from "../api/client";
import type { Page, Policy, PolicyVersion, Validation } from "../api/types";
import { useApi } from "../api/useApi";
import { Link, LoadView, ModeBadge, ProblemMessage, short, Time } from "../ui/common";
import { diffPolicy } from "../ui/diff";

export function PoliciesScreen({ siteId }: { siteId: string }) {
  const [load] = useApi<Page<Policy>>(`/v1/sites/${siteId}/policies?limit=200`);
  return (
    <section>
      <h2>정책</h2>
      <LoadView load={load}>
        {(page) =>
          page.items.length === 0 ? (
            <p>정책이 없습니다.</p>
          ) : (
            <ul>
              {page.items.map((p) => (
                <li key={p.id}>
                  <Link to={`/ui/policies/${p.id}`}>{p.name}</Link> (route <code>{short(p.route_id)}</code>)
                </li>
              ))}
            </ul>
          )
        }
      </LoadView>
    </section>
  );
}

export function PolicyScreen({ policyId }: { policyId: string }) {
  const [policy] = useApi<Policy>(`/v1/policies/${policyId}`);
  const [versions] = useApi<Page<PolicyVersion>>(`/v1/policies/${policyId}/versions?limit=200`);
  return (
    <section>
      <LoadView load={policy}>{(p) => <h2>정책 {p.name}</h2>}</LoadView>
      <LoadView load={versions}>
        {(page) => (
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
        )}
      </LoadView>
    </section>
  );
}

export function VersionScreen({ versionId }: { versionId: string }) {
  const [version] = useApi<PolicyVersion>(`/v1/policy-versions/${versionId}`);
  return (
    <section>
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
      <h2>
        버전 v{version.version_no} <ModeBadge mode={version.content.mode} />
      </h2>
      <p>
        해시 <code>{version.content_hash}</code>, {version.created_by}, <Time value={version.created_at} />
      </p>
      <h3>이전 버전과의 차이</h3>
      {version.version_no === 1 ? (
        <p>첫 버전입니다.</p>
      ) : !previous ? (
        <p role="status">이전 버전을 불러오는 중이거나 찾지 못했습니다.</p>
      ) : changes.length === 0 ? (
        <p>바뀐 필드가 없습니다.</p>
      ) : (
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
              <tr key={c.path}>
                <td>
                  <code>{c.path}</code>
                </td>
                <td>{c.before === undefined ? "(없음)" : JSON.stringify(c.before)}</td>
                <td>{c.after === undefined ? "(없음)" : JSON.stringify(c.after)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <ValidateForm version={version} />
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
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <h3>검증</h3>
      <label>
        사유 <input value={reason} onChange={(e) => setReason(e.target.value)} required minLength={10} />
      </label>
      <button type="submit">검증 요청</button>
      {result ? (
        <p role="status">
          검증이 접수되었습니다(<code>{short(result.id)}</code>, {result.status}). 접수는 통과가 아닙니다.
        </p>
      ) : null}
      {problem ? <ProblemMessage problem={problem} /> : null}
    </form>
  );
}
