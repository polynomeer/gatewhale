import { useMemo, useState } from "react";
import { api, APIError, newIdempotencyKey, send, type Problem } from "../api/client";
import type { Exception, MatchedRule, Page, Policy, PolicyVersion, SecurityEvent } from "../api/types";
import { useApi } from "../api/useApi";
import { Badge, Link, LoadView, ModeBadge, ProblemMessage, short, Time } from "../ui/common";
import { CollectionStatus } from "./Collection";

const hour = 3600_000;

// decisionLabel names the decision in text with a glyph. A detect-only
// request that would have been blocked says so; it was still allowed.
export function decisionLabel(e: Pick<SecurityEvent, "decision" | "would_block">) {
  if (e.decision === "block")
    return (
      <span className="badge mode-block">
        <span aria-hidden="true">⊘</span>차단
      </span>
    );
  if (e.decision === "allow" && e.would_block) return <span className="badge mode-detect_only">허용(탐지 전용: 차단 대상)</span>;
  if (e.decision === "allow") return <Badge tone="neutral">허용</Badge>;
  if (e.decision === "error") return <Badge tone="fail">오류(거부)</Badge>;
  if (e.decision === "cancelled") return <Badge tone="stale">취소</Badge>;
  return <Badge tone="neutral">{e.decision}</Badge>;
}

export function EventsScreen({ siteId, now }: { siteId: string; now?: number }) {
  const [to] = useState(() => new Date());
  const from = new Date(to.getTime() - 24 * hour);
  const [decision, setDecision] = useState("");
  const query = new URLSearchParams({ site_id: siteId, from: from.toISOString(), to: to.toISOString(), limit: "100" });
  if (decision) query.set("decision", decision);
  const [load] = useApi<Page<SecurityEvent>>(`/v1/security-events?${query}`);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  return (
    <section className="screen">
      <div className="screen-head">
        <h2>탐지 이벤트(최근 24시간)</h2>
        <label className="inline">
          판정
          <select value={decision} onChange={(e) => setDecision(e.target.value)}>
            <option value="">전체</option>
            <option value="block">차단</option>
            <option value="allow">허용</option>
            <option value="error">오류</option>
            <option value="cancelled">취소</option>
          </select>
        </label>
      </div>
      <section className="panel">
        <LoadView load={load}>
          {(page) =>
            page.items.length === 0 ? (
              // No events is not proof of no attacks (docs/08 section 3).
              <p className="empty">
                이 기간에 조회된 이벤트가 없습니다. 공격이 없었다는 뜻은 아닙니다. 아래 이벤트 수집 상태와 개요의 요청 수를 함께 확인하세요.
              </p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">시각</th>
                      <th scope="col">판정</th>
                      <th scope="col">검사 범위</th>
                      <th scope="col">모드</th>
                      <th scope="col">규칙</th>
                      <th scope="col">정책 버전</th>
                      <th scope="col">상세</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((e) => (
                      <tr key={e.event_id}>
                        <td>
                          <Time value={e.occurred_at} />
                        </td>
                        <td>
                          {decisionLabel(e)} <code>{e.decision}</code>
                        </td>
                        <td>
                          {e.inspection} / {e.reason_code}
                        </td>
                        <td>
                          <ModeBadge mode={e.mode} />
                        </td>
                        <td className="mono">{e.matched_rules.map((m) => m.rule_id).join(", ") || "-"}</td>
                        <td>{e.policy_version_id ? <Link to={`/ui/versions/${e.policy_version_id}`}>{short(e.policy_version_id)}</Link> : "-"}</td>
                        <td>
                          <button className="small" onClick={() => setSelected(e)}>
                            보기
                          </button>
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
      {selected ? <EventDetail key={selected.event_id} event={selected} siteId={siteId} /> : null}
      <CollectionStatus siteId={siteId} now={now} />
    </section>
  );
}

// targetOf splits a matched target like ARGS:json.title. A masked (*) or
// collection-only target names no field, and no draft is made from it.
export function targetOf(m: MatchedRule): { collection: string; name: string } | null {
  const [collection, name] = m.target_name.split(":");
  if (!collection || !name || name === "*") return null;
  if (!["ARGS", "ARGS_GET", "ARGS_POST", "REQUEST_HEADERS", "REQUEST_COOKIES"].includes(collection)) return null;
  return { collection, name };
}

function EventDetail({ event, siteId }: { event: SecurityEvent; siteId: string }) {
  const [rule, setRule] = useState<MatchedRule | null>(null);
  return (
    <div className="row">
      <section className="panel half" aria-label="이벤트 상세">
        <div className="panel-head">
          <h3>이벤트 {short(event.event_id)}</h3>
          {decisionLabel(event)}
          <ModeBadge mode={event.mode} />
        </div>
        <dl className="kv">
          <div>
            <dt>발생 시각</dt>
            <dd>
              <Time value={event.occurred_at} />
            </dd>
          </div>
          <div>
            <dt>request_id</dt>
            <dd>{event.request_id}</dd>
          </div>
          <div>
            <dt>route</dt>
            <dd>{event.route_id ?? "-"}</dd>
          </div>
          <div>
            <dt>검사 범위와 사유</dt>
            <dd>
              {event.inspection} / {event.reason_code}
            </dd>
          </div>
          <div>
            <dt>정책 버전</dt>
            <dd>{event.policy_version_id ? <Link to={`/ui/versions/${event.policy_version_id}`}>{short(event.policy_version_id)}</Link> : "-"}</dd>
          </div>
        </dl>
        <div className="table-wrap">
          <table>
            <caption>일치한 규칙</caption>
            <thead>
              <tr>
                <th scope="col">규칙</th>
                <th scope="col">분류</th>
                <th scope="col">대상</th>
                <th scope="col">예외 초안</th>
              </tr>
            </thead>
            <tbody>
              {event.matched_rules.map((m) => (
                <tr key={`${m.rule_id}-${m.target_name}`}>
                  <td>{m.rule_id}</td>
                  <td>{m.category}</td>
                  <td>
                    <code>{m.target_name}</code>
                  </td>
                  <td>
                    {targetOf(m) && event.route_id ? (
                      <button className="small" onClick={() => setRule(m)}>
                        예외 초안
                      </button>
                    ) : (
                      <span className="muted">대상 필드가 확인되지 않아 초안을 만들지 않습니다</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="muted">원문 요청 본문과 민감 헤더는 표시하지 않습니다.</p>
      </section>
      {rule && event.route_id && event.matched_rules.includes(rule) ? (
        // A new key per event and rule: nothing typed for one draft carries
        // over to another.
        <ExceptionDraft key={`${event.event_id}|${rule.rule_id}|${rule.target_name}`} siteId={siteId} routeId={event.route_id} rule={rule} />
      ) : null}
    </div>
  );
}

// ExceptionDraft fills only what the event confirms: site, route, rule,
// and target. Path, method, reason, owner, and expiry are entered by the
// operator; request values are never copied (docs/08 section 2). Saving
// creates a new policy version, not an activation.
export function ExceptionDraft({ siteId, routeId, rule }: { siteId: string; routeId: string; rule: MatchedRule }) {
  const target = useMemo(() => targetOf(rule), [rule]);
  const [key] = useState(newIdempotencyKey);
  const [path, setPath] = useState("");
  // The event does not confirm the method; the operator chooses it.
  const [method, setMethod] = useState("");
  const [reason, setReason] = useState("");
  const [owner, setOwner] = useState("");
  const [expires, setExpires] = useState("");
  const [problem, setProblem] = useState<Problem | null>(null);
  const [created, setCreated] = useState<string | null>(null);
  // The request is built once; a retry sends the same body with the same
  // idempotency key, so the server answers with the version it created.
  const [request, setRequest] = useState<{ policyId: string; body: unknown } | null>(null);
  if (!target) return null;
  const expiresUTC = expires ? new Date(expires).toISOString().replace(/\.\d{3}Z$/, "Z") : "";
  const save = async () => {
    setProblem(null);
    try {
      if (request) {
        const v = await send<PolicyVersion>(`/v1/policies/${request.policyId}/versions`, request.body, key);
        setCreated(v.id);
        return;
      }
      const policies = await api<Page<Policy>>(`/v1/sites/${siteId}/policies?limit=200`);
      const policy = policies.items.find((p) => p.route_id === routeId);
      if (!policy) throw new APIError({ status: 404, title: "no policy for the route" });
      const versions = await api<Page<PolicyVersion>>(`/v1/policies/${policy.id}/versions?limit=1`);
      const latest = versions.items[0];
      if (!latest) throw new APIError({ status: 404, title: "the policy has no version" });
      const exception: Exception = {
        id: crypto.randomUUID(),
        exact_path: path,
        method,
        rule_id: rule.rule_id,
        target,
        reason,
        owner,
        expires_at: expiresUTC,
      };
      const content = { ...latest.content, exceptions: [...(latest.content.exceptions ?? []), exception] };
      const body = { content, reason };
      setRequest({ policyId: policy.id, body });
      const v = await send<PolicyVersion>(`/v1/policies/${policy.id}/versions`, body, key);
      setCreated(v.id);
    } catch (e) {
      if (e instanceof APIError) setProblem(e.problem);
      else setProblem({ status: 0, title: String(e) });
    }
  };
  return (
    <form
      className="panel panel-accent half"
      aria-label="예외 초안"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <h4>예외 초안</h4>
      <p className="muted">
        규칙 {rule.rule_id}, 대상 {target.collection}:{target.name}, route <code>{short(routeId)}</code>
      </p>
      <p className="muted">저장하면 새 정책 버전이 생깁니다. 즉시 적용되지 않습니다.</p>
      <div className="fields">
        <label>
          정확한 경로 <input value={path} onChange={(e) => setPath(e.target.value)} required disabled={request !== null} placeholder="/api/articles" />
        </label>
        <label>
          메서드{" "}
          <select value={method} onChange={(e) => setMethod(e.target.value)} required disabled={request !== null}>
            <option value="">선택하세요</option>
            {["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map((m) => (
              <option key={m}>{m}</option>
            ))}
          </select>
        </label>
      </div>
      <label>
        사유 <input value={reason} onChange={(e) => setReason(e.target.value)} required minLength={10} disabled={request !== null} />
      </label>
      <div className="fields">
        <label>
          담당자 <input value={owner} onChange={(e) => setOwner(e.target.value)} required disabled={request !== null} />
        </label>
        <label>
          만료 <input type="datetime-local" value={expires} onChange={(e) => setExpires(e.target.value)} required disabled={request !== null} />
        </label>
      </div>
      {expiresUTC ? <p className="muted">만료(UTC): {expiresUTC}</p> : null}
      <p className="note">요청 값과 Authorization 헤더는 초안에 복사하지 않습니다.</p>
      {request && !created ? <p>보낸 초안을 같은 내용으로 다시 보냅니다. 바꾸려면 새 초안을 여세요.</p> : null}
      <div className="actions">
        <button type="submit">새 정책 버전 만들기</button>
      </div>
      {created ? (
        <p role="status">
          새 버전을 만들었습니다. 아직 적용되지 않았으며 검증과 배포가 필요합니다. <Link to={`/ui/versions/${created}`}>버전 보기</Link>
        </p>
      ) : null}
      {problem ? <ProblemMessage problem={problem} /> : null}
    </form>
  );
}
