import type { Page, Site } from "../api/types";
import { useApi } from "../api/useApi";
import { Link, LoadView, Time } from "../ui/common";

export function SitesScreen() {
  const [load] = useApi<Page<Site>>("/v1/sites?limit=200");
  return (
    <section className="screen">
      <h2>사이트</h2>
      <section className="panel">
        <LoadView load={load}>
          {(page) =>
            page.items.length === 0 ? (
              <p>역할이 있는 사이트가 없습니다.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">이름</th>
                      <th scope="col">호스트</th>
                      <th scope="col">프록시 세대</th>
                      <th scope="col">등록</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.items.map((s) => (
                      <tr key={s.id}>
                        <td>
                          <Link to={`/ui/sites/${s.id}`}>{s.name}</Link>
                        </td>
                        <td>{s.hostname}</td>
                        <td>{s.proxy_generation}</td>
                        <td>
                          <Time value={s.created_at} />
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

export function SiteScreen({ siteId }: { siteId: string }) {
  const [load] = useApi<Site>(`/v1/sites/${siteId}`);
  return (
    <section className="screen">
      <LoadView load={load}>
        {(s) => (
          <>
            <div className="screen-head">
              <h2>
                사이트 {s.name} ({s.hostname})
              </h2>
              <span className="badge badge-neutral">프록시 세대 {s.proxy_generation}</span>
            </div>
            <nav aria-label="사이트 화면" className="row">
              <Link to={`/ui/sites/${s.id}/policies`}>정책</Link> <Link to={`/ui/sites/${s.id}/events`}>탐지 이벤트</Link>{" "}
              <Link to={`/ui/sites/${s.id}/deployments`}>배포</Link> <Link to={`/ui/sites/${s.id}/audit`}>감사 기록</Link>
            </nav>
            <section className="panel">
              <div className="table-wrap">
                <table>
                  <caption>라우트</caption>
                  <thead>
                    <tr>
                      <th scope="col">경로 유형</th>
                      <th scope="col">경로</th>
                      <th scope="col">원본 참조</th>
                      <th scope="col">route_id</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.routes.map((r) => (
                      <tr key={r.id}>
                        <td>{r.path_type}</td>
                        <td>{r.path_value}</td>
                        <td>{r.origin_ref}</td>
                        <td>
                          <code>{r.id}</code>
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
