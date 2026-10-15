import type { NodeStatus, Page, Site } from "../api/types";
import { useApi } from "../api/useApi";
import { Link, LoadView } from "../ui/common";
import { nodeHealth, useTicking } from "./Nodes";

export function OverviewScreen({ now: fixedNow }: { now?: number }) {
  const [sites] = useApi<Page<Site>>("/v1/sites?limit=200");
  const [nodes, reloadNodes] = useApi<Page<NodeStatus>>("/v1/nodes?limit=200");
  const now = useTicking(reloadNodes, fixedNow);
  return (
    <section>
      <h2>개요</h2>
      <p>
        요청, 차단, 오류, 검사 미완료 수는 엔진 메트릭(gatewhale_requests_total, gatewhale_inspection_incomplete_total 등)에서 확인합니다. 이 화면은 아직 메트릭
        저장소에 연결되지 않아 그 수를 보여주지 않습니다.
      </p>
      <h3>정책 적용 상태</h3>
      <LoadView load={nodes}>
        {(page) => {
          if (page.items.length === 0) return <p>볼 수 있는 노드가 없습니다. 노드 상태는 배정 사이트의 operator 이상만 봅니다.</p>;
          const states = page.items.map((n) => nodeHealth(n, now));
          const ready = states.filter((s) => !s.stale && s.label === "준비").length;
          const stale = states.filter((s) => s.stale).length;
          return (
            <p>
              노드 {page.items.length}개 중 준비 {ready}개, 응답 없음 {stale}개, 준비 안 됨 {page.items.length - ready - stale}개입니다. <Link to="/ui/nodes">노드 보기</Link>
            </p>
          );
        }}
      </LoadView>
      <h3>사이트</h3>
      <LoadView load={sites}>
        {(page) => (
          <ul>
            {page.items.map((s) => (
              <li key={s.id}>
                <Link to={`/ui/sites/${s.id}`}>{s.name}</Link> · <Link to={`/ui/sites/${s.id}/deployments`}>배포</Link> ·{" "}
                <Link to={`/ui/sites/${s.id}/events`}>탐지 이벤트</Link>
              </li>
            ))}
          </ul>
        )}
      </LoadView>
    </section>
  );
}
