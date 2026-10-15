import { getToken, setToken } from "../auth/session";

// Problem is an RFC 9457 problem+json error from the management API.
export interface Problem {
  status: number;
  title: string;
  code?: string;
  detail?: string;
  validation_errors?: { path: string; code: string }[];
}

export class APIError extends Error {
  constructor(readonly problem: Problem) {
    super(problem.title);
  }
}

// api calls the management API on the same origin with the in-memory
// bearer token. Redirects are never followed, so the token cannot be sent
// elsewhere, and a 401 drops the token so the user signs in again.
export async function api<T>(path: string, init: RequestInit = {}, fetchImpl: typeof fetch = fetch): Promise<T> {
  if (!path.startsWith("/v1/")) throw new Error("api paths start with /v1/");
  const headers = new Headers(init.headers);
  const t = getToken();
  if (t) headers.set("Authorization", `Bearer ${t}`);
  headers.set("Accept", "application/json, application/problem+json");
  const resp = await fetchImpl(path, { ...init, headers, credentials: "omit", redirect: "error" });
  if (resp.status === 401) setToken(null);
  if (!resp.ok) {
    let problem: Problem = { status: resp.status, title: resp.statusText || "request failed" };
    if ((resp.headers.get("Content-Type") ?? "").startsWith("application/problem+json")) {
      const p = (await resp.json()) as Partial<Problem>;
      problem = {
        status: resp.status,
        title: typeof p.title === "string" ? p.title : problem.title,
        code: typeof p.code === "string" ? p.code : undefined,
        detail: typeof p.detail === "string" ? p.detail : undefined,
        validation_errors: Array.isArray(p.validation_errors) ? p.validation_errors : undefined,
      };
    }
    throw new APIError(problem);
  }
  return (await resp.json()) as T;
}

// newIdempotencyKey returns a key for one user action; a retry of the same
// action reuses it so the server returns the same result (docs/07).
export function newIdempotencyKey(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return "ui-" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

// send posts JSON with an idempotency key.
export function send<T>(path: string, body: unknown, key: string, fetchImpl?: typeof fetch): Promise<T> {
  return api<T>(path, { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": key }, body: JSON.stringify(body) }, fetchImpl);
}
