import { useState } from "react";
import type { AuditEvent, Page } from "../api/types";
import { useApi } from "../api/useApi";
import { LoadView, short, Time } from "../ui/common";

export function AuditScreen({ siteId }: { siteId: string }) {
  const [to] = useState(() => new Date());
  const from = new Date(to.getTime() - 7 * 24 * 3600_000 + 60_000);
  const q = new URLSearchParams({ site_id: siteId, from: from.toISOString(), to: to.toISOString(), limit: "100" });
  const [load] = useApi<Page<AuditEvent>>(`/v1/audit-events?${q}`);
  return (
    <section className="screen">
      <h2>감사 기록(최근 7일)</h2>
      <section className="panel">
        <LoadView load={load}>
          {(page) =>
            page.items.length === 0 ? (
              <p>이 기간에 기록이 없습니다.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">시각</th>
                      <th scope="col">주체</th>
                      <th scope="col">동작</th>
                      <th scope="col">대상</th>
                      <th scope="col">사유</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((a) => (
                      <tr key={a.id}>
                        <td>
                          <Time value={a.occurred_at} />
                        </td>
                        <td>{a.actor}</td>
                        <td>{a.action}</td>
                        <td>
                          <code>{short(a.resource_id)}</code>
                        </td>
                        <td>{typeof a.detail.reason === "string" ? a.detail.reason : "-"}</td>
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
