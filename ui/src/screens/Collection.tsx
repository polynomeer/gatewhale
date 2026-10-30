import type { EventCollection } from "../api/types";
import { useApi } from "../api/useApi";
import { Badge, LoadView, Time } from "../ui/common";
import { staleAfterMs, useTicking } from "./Nodes";

const n = (v: number) => v.toLocaleString("ko-KR");

// dropLabels names the engine's event loss reasons (ADR028).
export const dropLabels: Record<string, string> = {
  queue_full_pass: "큐 가득 참(허용 이벤트)",
  queue_full_priority: "큐 가득 참(차단·오류 등 우선 이벤트)",
  evicted_pass: "우선 이벤트 자리를 위해 밀려난 허용 이벤트",
  encode_error: "인코딩 오류",
  build_error: "이벤트 생성 오류",
  write_error: "출력 쓰기 오류",
  output_stalled: "종료 시 멈춘 출력",
};

// lagText says how late the most recently received event arrived; the
// occurrence time is the node's clock, so a negative value is clock skew.
export function lagText(lag: number): string {
  if (lag <= -1) return `노드 시계가 ${n(Math.round(-lag))}초 앞섬(시계 차이)`;
  return lag < 1 ? "1초 미만" : `${n(Math.round(lag))}초`;
}

// ageText is how long before the check the last event arrived, both on
// the database clock.
export function ageText(checkedAt: string, at: string): string {
  const s = Math.max(0, Math.round((Date.parse(checkedAt) - Date.parse(at)) / 1000));
  if (s < 60) return `${s}초 전`;
  if (s < 3600) return `${Math.floor(s / 60)}분 전`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간 전`;
  return `${Math.floor(s / 86400)}일 전`;
}

// CollectionStatus shows whether security events reach the control plane
// and how many the nodes lost, so an empty event list is not read as no
// attacks (docs/08 section 3). Nothing received or reported is said in
// words, never as zero.
export function CollectionStatus({ siteId, now: fixedNow }: { siteId: string; now?: number }) {
  const [load, reload] = useApi<EventCollection>(`/v1/sites/${siteId}/event-collection`);
  const now = useTicking(reload, fixedNow);
  return (
    <section className="panel" aria-labelledby="collection-head">
      <div className="panel-head">
        <h3 id="collection-head">이벤트 수집 상태</h3>
        {load.kind === "data" ? (
          <small>
            확인 <Time value={load.data.checked_at} />
          </small>
        ) : null}
      </div>
      <LoadView load={load}>
        {(c) => {
          const l = c.event_loss;
          const silent = l.nodes_assigned - l.nodes_reporting;
          const staleReport = l.oldest_report_at !== null && now - Date.parse(l.oldest_report_at) > staleAfterMs;
          const reasons = Object.entries(l.dropped).filter(([, v]) => v > 0);
          return (
            <>
              <dl className="kv">
                <div>
                  <dt>마지막 수신</dt>
                  <dd>
                    {c.last_received_at ? (
                      <>
                        <Time value={c.last_received_at} /> ({ageText(c.checked_at, c.last_received_at)})
                      </>
                    ) : (
                      <Badge tone="stale">수신 기록 없음</Badge>
                    )}
                  </dd>
                </div>
                <div>
                  <dt>수집 지연(가장 최근 이벤트)</dt>
                  <dd>{c.lag_seconds === null ? "-" : lagText(c.lag_seconds)}</dd>
                </div>
                <div>
                  <dt>이벤트 손실(엔진 기동 이후)</dt>
                  <dd>
                    {l.dropped_total === null ? (
                      <Badge tone="stale">보고 없음</Badge>
                    ) : l.dropped_total > 0 ? (
                      <Badge tone="fail">{n(l.dropped_total)}건 손실</Badge>
                    ) : silent > 0 || staleReport ? (
                      // Zero from some nodes is not zero for the site.
                      <Badge tone="neutral">보고된 노드 기준 0건(일부 미보고·오래된 보고)</Badge>
                    ) : (
                      <Badge tone="ok">보고된 손실 0건</Badge>
                    )}
                  </dd>
                </div>
                <div>
                  <dt>출력 대기</dt>
                  <dd>{l.queued === null ? "-" : `${n(l.queued)}건`}</dd>
                </div>
                <div>
                  <dt>보고한 노드</dt>
                  <dd>
                    {l.nodes_reporting} / {l.nodes_assigned}
                    {staleReport ? (
                      <>
                        {" "}
                        <Badge tone="stale">오래된 보고 포함</Badge>
                      </>
                    ) : null}
                  </dd>
                </div>
              </dl>
              {reasons.length > 0 ? (
                <ul className="legend" aria-label="손실 사유">
                  {reasons.map(([k, v]) => (
                    <li key={k}>
                      {dropLabels[k] ?? k} <code>{k}</code> <span className="mono">{n(v)}</span>
                    </li>
                  ))}
                </ul>
              ) : null}
              {c.last_received_at === null ? (
                <p className="muted">
                  이 사이트의 이벤트가 관리 영역에 적재된 기록이 없습니다. 엔진은 이벤트를 표준 출력이나 파일에 쓰며, 이를 적재하는 수집기가 없으면 이벤트 화면은
                  비어 있습니다. 비어 있다고 공격이 없었다는 뜻은 아닙니다.
                </p>
              ) : null}
              {l.nodes_assigned === 0 ? (
                <p className="muted">이 사이트에 배정된 노드가 없습니다.</p>
              ) : l.nodes_reporting === 0 ? (
                <p className="muted">손실을 보고한 노드가 없습니다. 0건이라는 뜻이 아닙니다.</p>
              ) : silent > 0 ? (
                <p className="muted">보고하지 않은 노드 {silent}개의 손실은 합계에 없습니다. 0건이라는 뜻이 아닙니다.</p>
              ) : null}
              {staleReport && l.oldest_report_at ? (
                <p className="muted">
                  가장 오래된 보고: <Time value={l.oldest_report_at} />. 응답 없는 노드의 마지막 보고가 합계에 들어 있습니다.
                </p>
              ) : null}
              <p className="muted">
                손실 수는 노드마다 엔진 기동 이후 누적값의 합이며, 여러 사이트를 맡은 노드는 다른 사이트의 이벤트도 함께 셉니다. 수집 지연은 노드 시계로 잰 발생 시각을
                쓰므로 시계 차이가 섞입니다. 출력 정지(output_stalled)는 엔진이 종료할 때만 세므로 운영 중의 출력 정지는 이 수에 없습니다.
              </p>
            </>
          );
        }}
      </LoadView>
    </section>
  );
}
