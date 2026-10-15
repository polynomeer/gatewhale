import { useMemo, useState } from "react";
import { api, APIError, newIdempotencyKey, send, type Problem } from "../api/client";
import type { Exception, MatchedRule, Page, Policy, PolicyVersion, SecurityEvent } from "../api/types";
import { useApi } from "../api/useApi";
import { Link, LoadView, ModeBadge, ProblemMessage, short, Time } from "../ui/common";

const hour = 3600_000;

export function EventsScreen({ siteId }: { siteId: string }) {
  const [to] = useState(() => new Date());
  const from = new Date(to.getTime() - 24 * hour);
  const [decision, setDecision] = useState("");
  const query = new URLSearchParams({ site_id: siteId, from: from.toISOString(), to: to.toISOString(), limit: "100" });
  if (decision) query.set("decision", decision);
  const [load] = useApi<Page<SecurityEvent>>(`/v1/security-events?${query}`);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  return (
    <section>
      <h2>탐지 이벤트(최근 24시간)</h2>
      <label>
        판정{" "}
        <select value={decision} onChange={(e) => setDecision(e.target.value)}>
          <option value="">전체</option>
          <option value="block">차단</option>
          <option value="allow">허용</option>
          <option value="error">오류</option>
          <option value="cancelled">취소</option>
        </select>
      </label>
      <LoadView load={load}>
        {(page) =>
          page.items.length === 0 ? (
            // No events is not proof of no attacks (docs/08 section 3).
            <p>
              이 기간에 조회된 이벤트가 없습니다. 공격이 없었다는 뜻은 아닙니다. 수집 지연, 엔진 요청 수(gatewhale_requests_total), 이벤트 손실(gatewhale_event_dropped_total)을
              함께 확인하세요.
            </p>
          ) : (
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
                      {e.decision}
                      {e.would_block ? "(탐지 전용: 차단 대상)" : ""}
                    </td>
                    <td>
                      {e.inspection} / {e.reason_code}
                    </td>
                    <td>
                      <ModeBadge mode={e.mode} />
                    </td>
                    <td>{e.matched_rules.map((m) => m.rule_id).join(", ") || "-"}</td>
                    <td>{e.policy_version_id ? <Link to={`/ui/versions/${e.policy_version_id}`}>{short(e.policy_version_id)}</Link> : "-"}</td>
                    <td>
                      <button onClick={() => setSelected(e)}>보기</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        }
      </LoadView>
      {selected ? <EventDetail key={selected.event_id} event={selected} siteId={siteId} /> : null}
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
    <div>
      <h3>이벤트 {short(event.event_id)}</h3>
      <p>
        request_id <code>{event.request_id}</code>, route <code>{event.route_id ?? "-"}</code>
      </p>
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
                  <button onClick={() => setRule(m)}>예외 초안</button>
                ) : (
                  <span>대상 필드가 확인되지 않아 초안을 만들지 않습니다</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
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
      aria-label="예외 초안"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <h4>예외 초안</h4>
      <p>
        규칙 {rule.rule_id}, 대상 {target.collection}:{target.name}, route <code>{short(routeId)}</code>
      </p>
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
      <label>
        사유 <input value={reason} onChange={(e) => setReason(e.target.value)} required minLength={10} disabled={request !== null} />
      </label>
      <label>
        담당자 <input value={owner} onChange={(e) => setOwner(e.target.value)} required disabled={request !== null} />
      </label>
      <label>
        만료 <input type="datetime-local" value={expires} onChange={(e) => setExpires(e.target.value)} required disabled={request !== null} />
      </label>
      {expiresUTC ? <p>만료(UTC): {expiresUTC}</p> : null}
      {request && !created ? <p>보낸 초안을 같은 내용으로 다시 보냅니다. 바꾸려면 새 초안을 여세요.</p> : null}
      <button type="submit">새 정책 버전 만들기</button>
      {created ? (
        <p role="status">
          새 버전을 만들었습니다. 아직 적용되지 않았으며 검증과 배포가 필요합니다. <Link to={`/ui/versions/${created}`}>버전 보기</Link>
        </p>
      ) : null}
      {problem ? <ProblemMessage problem={problem} /> : null}
    </form>
  );
}
