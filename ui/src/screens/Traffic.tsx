import { useEffect, useState } from "react";
import type { TrafficCounts, TrafficSummary } from "../api/types";
import { useApi } from "../api/useApi";
import { LoadView, Time } from "../ui/common";

const hour = 3600_000;

const n = (v: number) => v.toLocaleString("ko-KR");

// kpis are the overview tiles; every figure names what it counts.
function kpis(t: TrafficCounts): { label: string; value: number; note: string; tone?: string }[] {
  return [
    { label: "요청", value: t.requests, note: "서명 정책으로 판정한 요청" },
    { label: "차단", value: t.blocked, note: "판정 block", tone: "block" },
    { label: "탐지 전용 차단 대상", value: t.would_block, note: "허용되었지만 서명 일치" },
    { label: "거부", value: t.refused, note: "fail_closed 판정 error" },
    { label: "검사 미완료", value: t.incomplete, note: "모두 원본에 보내지 않음" },
    { label: "엔진 오류", value: t.engine_errors, note: "엔진 오류·시간 초과·프로토콜 오류·정책 없음, 거부에 포함" },
  ];
}

// HourBars draws one bar pair per hour of the period: the other outcomes
// and the blocked part. An hour without records draws a dashed stub, not
// a zero bar. Heights are SVG attributes because the CSP forbids inline
// styles.
export function HourBars({ summary }: { summary: TrafficSummary }) {
  const from = Date.parse(summary.from);
  const hours = Math.round((Date.parse(summary.to) - from) / hour);
  const byStart = new Map(summary.series.map((s) => [Date.parse(s.start), s]));
  const max = Math.max(1, ...summary.series.map((s) => s.requests));
  const w = 10;
  const h = 120;
  return (
    <svg
      className="hour-bars"
      viewBox={`0 0 ${hours * w} ${h}`}
      preserveAspectRatio="none"
      role="img"
      aria-label={`시간별 요청 ${hours}구간: 요청 ${n(summary.totals.requests)}, 차단 ${n(summary.totals.blocked)}`}
    >
      {Array.from({ length: hours }, (_, i) => {
        const s = byStart.get(from + i * hour);
        const x = i * w + 1;
        if (!s) return <rect key={i} className="bar-missing" x={x} y={h - 2} width={w - 2} height={2} />;
        const total = (s.requests / max) * (h - 4);
        const blocked = (s.blocked / max) * (h - 4);
        return (
          <g key={i}>
            <title>{`${new Date(s.start).toLocaleString()} 요청 ${n(s.requests)}, 차단 ${n(s.blocked)}`}</title>
            <rect className="bar-other" x={x} y={h - total} width={w - 2} height={total - blocked} />
            <rect className="bar-block" x={x} y={h - blocked} width={w - 2} height={blocked} />
          </g>
        );
      })}
    </svg>
  );
}

// Ratio splits the requests into outcomes; the rest is allowed or
// cancelled, which the summary does not separate.
export function Ratio({ totals: t }: { totals: TrafficCounts }) {
  const rest = Math.max(0, t.requests - t.blocked - t.would_block - t.refused);
  const parts = [
    { key: "other", label: "허용·취소", v: rest },
    { key: "detect", label: "탐지 전용 차단 대상", v: t.would_block },
    { key: "block", label: "차단", v: t.blocked },
    { key: "refused", label: "거부", v: t.refused },
  ];
  const total = Math.max(1, t.requests);
  let x = 0;
  const pct = (v: number) => (t.requests ? `${((v / t.requests) * 100).toFixed(2)}%` : "-");
  return (
    <>
      <svg className="ratio" viewBox="0 0 1000 14" preserveAspectRatio="none" aria-hidden="true">
        {parts.map((p) => {
          const width = (p.v / total) * 1000;
          const r = <rect key={p.key} className={`ratio-${p.key}`} x={x} y={0} width={width} height={14} />;
          x += width;
          return r;
        })}
      </svg>
      <ul className="legend">
        {parts.map((p) => (
          <li key={p.key}>
            <span className={`swatch ratio-${p.key}`} aria-hidden="true" />
            {p.label} <span className="mono">{n(p.v)}</span> <span className="muted">({pct(p.v)})</span>
          </li>
        ))}
      </ul>
    </>
  );
}

// window24 is 24 whole UTC hours ending at the next hour boundary; the
// last one is still in progress.
export function window24(now: number): { from: string; to: string } {
  const to = Math.ceil(now / hour) * hour;
  return { from: new Date(to - 24 * hour).toISOString(), to: new Date(to).toISOString() };
}

// TrafficPanels shows a site's last 24 hours from heartbeat counters and
// moves the window every minute.
export function TrafficPanels({ siteId, now: fixedNow }: { siteId: string; now?: number }) {
  const [now, setNow] = useState(() => fixedNow ?? Date.now());
  useEffect(() => {
    if (fixedNow !== undefined) return;
    const t = setInterval(() => setNow(Date.now()), 60_000);
    return () => clearInterval(t);
  }, [fixedNow]);
  const q = new URLSearchParams({ ...window24(fixedNow ?? now), bucket: "hour" });
  const [load] = useApi<TrafficSummary>(`/v1/sites/${siteId}/traffic?${q}`);
  return (
    <LoadView load={load}>
      {(s) =>
        s.last_recorded_at === null ? (
          <p className="empty">
            이 사이트의 트래픽 기록이 아직 없습니다. 노드가 서명 정책으로 판정한 요청을 보고하면 표시합니다. 0건이라는 뜻은 아닙니다.
          </p>
        ) : s.series.length === 0 ? (
          <p className="empty">
            최근 24시간에는 트래픽 기록이 없습니다. 0건이라는 뜻은 아닙니다. 노드 보고와 수집 상태를 확인하세요. 마지막 기록: <Time value={s.last_recorded_at} />
          </p>
        ) : (
          <>
            <section className="kpis" aria-label="최근 24시간 요청 결과">
              {kpis(s.totals).map((k) => (
                <div key={k.label} className="panel kpi">
                  <span className="muted">{k.label}</span>
                  <span className={`kpi-value${k.tone ? ` kpi-${k.tone}` : ""}`}>{n(k.value)}</span>
                  <small>{k.note}</small>
                </div>
              ))}
            </section>
            <div className="row">
              <section className="panel wide" aria-labelledby="ov-hours">
                <div className="panel-head">
                  <h3 id="ov-hours">시간별 요청과 차단(24시간)</h3>
                  <small>
                    마지막 기록 <Time value={s.last_recorded_at} />
                  </small>
                </div>
                <HourBars summary={s} />
                <ul className="legend legend-row">
                  <li>
                    <span className="swatch ratio-block" aria-hidden="true" />
                    차단
                  </li>
                  <li>
                    <span className="swatch ratio-other" aria-hidden="true" />
                    그 밖의 판정
                  </li>
                  <li>
                    <span className="swatch swatch-missing" aria-hidden="true" />
                    점선: 기록 없음(0건이라는 뜻이 아님)
                  </li>
                </ul>
                <p className="muted">마지막 막대는 진행 중인 시간입니다.</p>
              </section>
              <section className="panel narrow" aria-labelledby="ov-ratio">
                <h3 id="ov-ratio">판정 비율(24시간)</h3>
                <Ratio totals={s.totals} />
              </section>
            </div>
            <p className="muted">
              노드 heartbeat 계수로 만든 근사치입니다. 엔진이 실행 중인 서명 정책 버전으로 판정한 요청만 세며, 정책을 찾기 전에 거부된 요청은 엔진 메트릭에만
              있습니다.
            </p>
          </>
        )
      }
    </LoadView>
  );
}
