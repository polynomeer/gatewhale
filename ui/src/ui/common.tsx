import type { ReactNode } from "react";
import type { Problem } from "../api/client";
import type { Load } from "../api/useApi";
import { navigate } from "../router";

// ProblemMessage distinguishes the states docs/08 section 3 requires.
export function ProblemMessage({ problem }: { problem: Problem }) {
  let text: string;
  switch (problem.status) {
    case 404:
      text = "대상이 없거나 조회 권한이 없습니다.";
      break;
    case 403:
      text = "이 사이트에서 이 동작을 할 역할이 없습니다.";
      break;
    case 401:
      text = "세션이 만료되었습니다. 다시 로그인하세요.";
      break;
    case 409:
      text = "충돌했습니다. 진행 중인 배포가 있거나 같은 요청이 다른 내용으로 다시 왔습니다.";
      break;
    case 422:
      text = "검증에 실패했습니다.";
      break;
    case 0:
      text = "관리 API에 연결하지 못했습니다.";
      break;
    default:
      text = "관리 API 오류입니다.";
  }
  return (
    <div role="alert">
      <p>
        {text} ({problem.status || "연결 실패"}
        {problem.code ? `, ${problem.code}` : ""})
      </p>
      {problem.detail ? <p>{problem.detail}</p> : null}
      {problem.validation_errors?.length ? (
        <ul>
          {problem.validation_errors.map((v) => (
            <li key={v.path + v.code}>
              {v.path}: {v.code}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

// LoadView renders loading and problems, and children for data.
export function LoadView<T>({ load, children }: { load: Load<T>; children: (data: T) => ReactNode }) {
  if (load.kind === "loading") return <p role="status">불러오는 중입니다</p>;
  if (load.kind === "problem") return <ProblemMessage problem={load.problem} />;
  return <>{children(load.data)}</>;
}

// Time shows local time with the UTC original (docs/08 section 4).
export function Time({ value }: { value: string | null }) {
  if (!value) return <span>없음</span>;
  const d = new Date(value);
  return (
    <time dateTime={value} title={`UTC ${value}`}>
      {d.toLocaleString()} <small>(UTC {d.toISOString().replace(".000Z", "Z")})</small>
    </time>
  );
}

// ModeBadge states the mode in text, never by colour alone.
export function ModeBadge({ mode }: { mode: string | null }) {
  const label = mode === "block" ? "차단 모드" : mode === "detect_only" ? "탐지 전용" : "모드 없음";
  const known = mode === "block" || mode === "detect_only";
  return (
    <span className={`badge mode-${known ? mode : "none"}`}>
      {mode === "block" ? <span aria-hidden="true">⊘</span> : null}
      {label}
    </span>
  );
}

export type Tone = "ok" | "wait" | "fail" | "stale" | "neutral";

const glyphs: Record<Tone, string> = { ok: "●", wait: "◐", fail: "✕", stale: "○", neutral: "" };

// Badge states a status with a glyph and text; the tone only adds colour.
export function Badge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span className={`badge badge-${tone}`}>
      {glyphs[tone] ? <span aria-hidden="true">{glyphs[tone]}</span> : null}
      {children}
    </span>
  );
}

export function Link({ to, children, className, current }: { to: string; children: ReactNode; className?: string; current?: boolean }) {
  return (
    <a
      href={to}
      className={className}
      aria-current={current ? "page" : undefined}
      onClick={(e) => {
        e.preventDefault();
        navigate(to);
      }}
    >
      {children}
    </a>
  );
}

export function short(id: string): string {
  return id.slice(0, 8);
}
