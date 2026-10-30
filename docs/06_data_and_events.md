# GateWhale 데이터와 이벤트 설계서

PostgreSQL은 정책과 배포 및 감사 이력의 권위 있는 저장소입니다. 개별 HTTP 요청은 이 DB를 조회하지 않습니다. 보안 이벤트는 비동기로 적재하며 관리 변경과 다른 보존 및 손실 정책을 적용합니다. 초기 DDL은 `specs/schema.sql`에 제공합니다.

## 1 주요 엔터티

| 테이블 | 핵심 필드 | 주요 제약 |
|---|---|---|
| sites | id, name, hostname, proxy_generation, topology | hostname 고유입니다 |
| routes | id, site_id, path_type, path_value | 같은 사이트에서 경로 중복을 금지합니다 |
| site_memberships | site_id, subject, role | 사이트와 주체 조합이 고유합니다 |
| policies | id, site_id, route_id, name | 라우트에 정책 하나를 연결합니다 |
| policy_versions | id, policy_id, site_id, version_no, content, content_hash | 정책별 버전과 해시를 관리합니다 |
| validations | id, version_id, status, content_hash, report | 버전과 검증 결과를 연결합니다 |
| nodes | id, name, proxy_generation, last_seen_at | 노드 인증 주체와 연결합니다 |
| node_sites | node_id, site_id | 노드가 담당할 사이트를 제한합니다 |
| deployments | id, site_id, policy_id, version_id, validation_id, state | 정책별 진행 중 배포 하나입니다 |
| deployment_nodes | deployment_id, node_id, desired_version_id, active_version_id | 명령과 실제 적용 상태를 구분합니다 |
| node_policy_state | node_id, policy_id, active_version_id, generation | 배포 이력과 별도로 현재 상태를 보관합니다 |
| node_acks | delivery_id, deployment_id, node_id, request_hash | 같은 명령 확인의 중복과 충돌을 구분합니다 |
| audit_events | id, site_id, actor, action, resource_id, request_id, detail | 변경 트랜잭션에서 함께 추가합니다 |
| outbox | id, aggregate_id, kind, payload, delivered_at | 배포 작업 전달을 재시도합니다 |
| idempotency_keys | subject, method, path, key, request_hash, response | 중복 쓰기 결과를 재사용합니다 |
| security_events | event_id, occurred_at, site_id, request_id, payload | event_id 중복 적재를 제거합니다 |

단일 조직 설치가 v0.1 범위이므로 조직 간 SaaS 격리는 구현하지 않습니다. 여러 사이트 간 권한 분리는 반드시 구현합니다. 후속 SaaS에서는 tenant_id를 모든 키와 쿼리 및 번들 검증에 추가하는 별도 마이그레이션이 필요합니다.

## 2 일관성 경계

정책 버전 생성은 정책 행 잠금, 다음 version_no 할당, 불변 내용 저장, audit_events 추가를 한 트랜잭션에서 수행합니다. 배포 생성은 유효한 validation 참조 확인, 진행 중 배포 충돌 확인, deployments 및 대상 노드 삽입, 감사 기록, outbox 기록을 한 번에 커밋합니다.

작업자는 outbox를 재시도할 수 있으며 노드 명령은 deployment_id와 delivery_id로 중복 적용을 막습니다. 메시지 전달을 정확히 한 번이라고 보장하지 않고 중복 도착에 안전한 상태 전이로 설계합니다. 큐 전달 후 작업자 종료로 delivered_at 갱신이 누락되어도 같은 배포가 두 번 생성되어서는 안 됩니다.

사이트와 정책 및 버전의 관계는 애플리케이션 권한 검사와 복합 외래 키로 함께 보호합니다. 다른 사이트의 version_id를 요청에 넣어도 같은 사이트의 배포에 연결될 수 없어야 합니다. 버전 content와 content_hash의 UPDATE 및 DELETE는 DB 트리거와 애플리케이션 권한으로 막습니다.

## 3 이벤트 계약

`specs/security-event.schema.json`은 이벤트 버전 1을 정의합니다. event_id와 request_id는 서로 다릅니다. event_id는 적재 중복 제거용이고 request_id는 프록시와 원본 로그의 연결용입니다. 클라이언트가 보낸 추적 ID를 내부 request_id로 무조건 채택하지 않습니다.

필수 필드는 발생 시각, 노드, 사이트와 라우트, 정책 버전과 해시, 판정, 검사 범위, 사유, would_block, body_bytes_seen, 처리 시간입니다. 규칙 일치는 rule_id와 category 및 필드 이름까지만 남기고 원문 match_data는 저장하지 않습니다. 원본 응답 상태는 별도의 접근 이벤트로 기록합니다.

서명 번들로 적재한 정책의 이벤트는 번들 매니페스트의 policy_version_id를 그대로 씁니다(S4-03). development 프로필의 로컬 정책 디렉터리에서 읽은 정책만 관리 영역의 버전 레코드가 없으므로 정책 해시에서 유도한 UUID를 넣습니다. 이 값은 UUID 버전 자리가 8이며 policy_versions 테이블의 ID가 아니므로 조인에 쓰지 않습니다. production 프로필은 로컬 정책 디렉터리를 거부하므로 유도 값을 만들지 않습니다. 이벤트 손실 카운터는 메트릭이 생기기 전까지 진단 로그에 사유별로 기록합니다.

inspection=complete는 정책이 요구하는 모든 요청 검사 단계가 완료되었다는 뜻이며 파일 악성코드나 응답 검사까지 수행했다는 뜻이 아닙니다. phase1 조기 차단은 inspection=incomplete, decision=block으로 기록합니다. error_reason과 block_reason은 reason_code 하나로 표준화하고 스키마의 열거값을 사용합니다.

## 4 조회와 보존

보안 이벤트는 occurred_at과 event_id를 함께 쓰는 역순 커서 페이지 조회를 제공합니다. 클라이언트 커서는 서명하거나 서버 저장 상태로 보호하고 site_id 및 필터 해시를 포함합니다. 커서를 다른 사이트나 다른 기간에서 재사용하면 거부합니다. 페이지 크기는 기본 50, 최대 200입니다. 요청 기간은 최대 7일, 조회 가능 보존 기간은 기본 14일로 제안합니다.

초기 인덱스는 site_id, occurred_at DESC, event_id DESC입니다. 대량 운영에서 날짜 파티션으로 바꿀 때는 event_id 고유성을 별도 중복 제거 테이블이나 파티션 키 조합으로 다시 설계합니다. 파티션 없는 초기 DDL을 무조건 대규모 운영에 적합하다고 간주하지 않습니다.

트래픽 요약(traffic_minutes)은 노드 heartbeat 계수의 1분 차이를 사이트와 라우트별로 모은 값이며 8일 보존합니다. 제어 서버가 10분마다 오래된 행을 지우고, 조회는 분 구간 6시간 또는 시간 구간 7일까지입니다. 노드에 배정된 사이트의 라우트만 기록하며 근사치입니다(ADR027).

감사 기록의 기본 보존은 180일, 삭제된 정책 산출물은 최근 정상 버전 5개 이상과 최근 30일분을 유지하는 운영 기준으로 제안합니다. 보존 기간은 제품 기본값이며 법적 보존 의무에 대한 판단이 아닙니다. 원본 IP는 기본 저장하지 않고 필요 시 키가 있는 해시나 축약값만 남깁니다.

## 5 로그 손실과 감사 실패

검사 이벤트 큐는 노드당 10000건 또는 32 MiB 중 먼저 도달하는 상한을 사용합니다. 정상 허용 이벤트를 먼저 샘플링하고 차단 및 오류 이벤트는 우선 보존하지만 무손실을 보장하지는 않습니다. 손실은 reason별 카운터로 기록합니다. 큐가 차서 요청 검사까지 정지하는 구조를 만들지 않습니다.

v0.1의 이벤트 수집 경로는 엔진의 로컬 출력입니다. 엔진은 보안 이벤트를 표준 출력이나 `-event-output` 파일에 JSON 줄로 쓰고, 그 표준 출력이나 파일을 읽는 쪽이 수집기 역할을 합니다. 표준 출력이면 보통 컨테이너 로그 수집기입니다. security_events 테이블로 적재하는 외부 수집기 연동은 v0.1 지원 범위 밖입니다. 출력 쓰기가 실패하면 write_error로, 출력이 멈춰 큐가 차면 queue_full_pass, evicted_pass, queue_full_priority로 셉니다. 멈춘 출력이 이미 가져간 이벤트는 엔진이 종료 시 출력을 포기할 때 output_stalled로 셉니다. 출력 파일은 소유자 전용으로 열고 심볼릭 링크는 따르지 않으며, FIFO는 읽는 쪽이 생길 때까지 기동을 막습니다. 메트릭은 gatewhale_event_dropped_total이고 경보는 GatewhaleEventLoss입니다. 같은 사유별 계수와 큐 대기 수는 heartbeat events로 제어 서버에 보고되며, 제어 서버는 노드별 마지막 보고 한 벌만 node_event_output에 둡니다(ADR028). 큐 크기는 `-event-queue-events`와 `-event-queue-bytes`로 조정합니다(S6-05, T26).

정책 생성과 배포 같은 관리 변경은 감사 기록을 같은 DB 트랜잭션에 저장할 수 없으면 실패시킵니다. 비동기 보안 이벤트 손실 허용과 관리 감사의 원자성 요구를 혼동하지 않습니다. DB 관리자가 기록을 고칠 수 없다는 수준의 변조 방지는 별도 외부 보관 장치가 있어야 주장할 수 있습니다.

## 6 마이그레이션과 복구

DDL은 v0.1 초기 스키마 초안이며 실행용 DB 마이그레이션은 번호를 붙여 작성합니다. 확장 후 축소하는 방식으로 API 및 작업자 호환 기간을 확보합니다. 배포된 정책 버전 레코드를 지우는 down migration은 제공하지 않습니다. 복구 훈련에서는 DB 복원과 번들 해시 및 노드 active 상태를 비교하고 불일치 노드를 준비 상태에서 제외합니다.
