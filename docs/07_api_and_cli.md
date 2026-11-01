# GateWhale API와 CLI 명세서

관리 API는 `/v1` 아래의 JSON HTTPS API입니다. 기계 판독 계약은 `specs/openapi.yaml`이며 정책 요청 내용은 정책 JSON Schema를 참조합니다. 현재 파일은 구현 전 계약이며 실행되는 서버가 제공된다는 의미는 아닙니다.

## 1 공통 규칙

모든 관리 요청은 Bearer 인증을 사용합니다. 서버는 OIDC의 issuer, audience, 만료, 서명 키를 검증하고 토큰 subject와 사이트 권한을 연결합니다. 역할은 owner, operator, analyst, viewer입니다. owner는 사이트 관리와 권한 설정, operator는 정책 및 배포, analyst는 조회 및 예외 초안 검토, viewer는 조회만 수행합니다. v0.1의 권한 등록은 운영 설정으로 관리하며 공개 사용자 초대 API는 제공하지 않습니다. 사설 IdP처럼 시스템 루트에 없는 CA는 제어 서버의 `-oidc-ca-file`로 지정하며, 지정하면 그 CA만 신뢰합니다(ADR025).

외부에 노출하는 ID는 UUID입니다. 시각은 UTC RFC3339 형식이며 화면에서 사용자 시간대로 표시합니다. POST 쓰기에는 Idempotency-Key를 요구합니다. 키 범위는 subject, method, path이며 24시간 유지합니다. 같은 키의 다른 요청 본문은 409이고 같은 키의 같은 요청은 최초 결과를 반환합니다. 실행 중 중복 요청도 별도 작업을 만들지 않습니다.

실패 응답은 application/problem+json이며 type, title, status, code, detail, request_id를 포함합니다. validation_errors에는 공개 가능한 필드 경로와 오류 코드만 담습니다. 토큰, 본문, SQL 오류, 파일 경로를 detail에 넣지 않습니다. 권한이 없는 개체 조회는 404로 통일해 존재 여부를 노출하지 않습니다.

## 2 관리 API 목록

| 메서드와 경로 | 권한 | 결과 |
|---|---|---|
| GET /v1/sites | viewer 이상입니다 | 접근 가능한 사이트 목록입니다 |
| POST /v1/sites | 설치 owner입니다 | 사이트와 초기 라우트 명세를 생성합니다 |
| GET /v1/sites/{site_id} | 해당 사이트 viewer 이상입니다 | 사이트 및 라우트 정보입니다 |
| GET /v1/sites/{site_id}/policies | viewer 이상입니다 | 정책 목록입니다 |
| POST /v1/sites/{site_id}/policies | operator 이상입니다 | 라우트에 정책을 생성합니다 |
| GET /v1/policies/{policy_id} | viewer 이상입니다 | 정책 메타데이터입니다 |
| GET /v1/policies/{policy_id}/versions | viewer 이상입니다 | 불변 버전 목록입니다 |
| POST /v1/policies/{policy_id}/versions | operator 이상입니다 | 새 버전을 생성합니다 |
| GET /v1/policy-versions/{version_id} | viewer 이상입니다 | 내용과 해시를 반환합니다 |
| POST /v1/policy-versions/{version_id}/validations | operator 이상입니다 | 비동기 검증을 시작합니다 |
| GET /v1/validations/{validation_id} | viewer 이상입니다 | 검증 상태와 보고서입니다 |
| POST /v1/deployments | operator 이상입니다 | 검증된 버전 배포를 시작합니다 |
| GET /v1/deployments | 해당 사이트 viewer 이상입니다 | 사이트의 배포 목록이며 policy_id로 좁힐 수 있습니다 |
| GET /v1/deployments/{deployment_id} | viewer 이상입니다 | 단계와 노드별 ACK입니다. S7-05a부터 노드마다 확대 단계(노드 ID 순 첫 노드가 canary, 나머지 rollout)와 보낸 명령 및 ACK의 제어 서버 기준 시각 이력을 담습니다. 목록 조회에는 단계만 있고 이력은 없습니다 |
| POST /v1/deployments/{deployment_id}/rollback | operator 이상입니다 | 명시한 이전 버전으로 새 배포를 만듭니다 |
| GET /v1/security-events | viewer 이상입니다 | 사이트 및 기간별 보안 이벤트입니다 |
| GET /v1/sites/{site_id}/traffic | 해당 사이트 viewer 이상입니다 | heartbeat 계수로 만든 요청, 차단, 탐지 전용 차단 대상, 거부, 검사 미완료, 엔진 오류 수의 합계와 분 또는 시간 구간 계열입니다(ADR027) |
| GET /v1/sites/{site_id}/event-collection | 해당 사이트 viewer 이상입니다 | 마지막 이벤트 수신 시각, 수집 지연, 배정 노드의 이벤트 손실 계수 합계입니다. 여러 사이트를 맡은 노드의 수에는 다른 사이트의 이벤트도 들어 있습니다. 노드 이름과 ID는 담지 않습니다(ADR028) |
| GET /v1/nodes | 설치 owner 또는 배정 사이트 operator입니다 | 권한 범위의 노드 상태입니다. S7-04b부터 마지막 heartbeat의 자원과 보고 버전(노드가 보낸 표시 전용 값, 측정 없음은 null), 활성 ACK의 번들 digest, 정책마다 이 노드를 대상으로 한 가장 최근 배포의 목표 버전과 단계 및 거부 사유를 담으며, 볼 수 없는 사이트의 정책과 버전은 넣지 않습니다. 자원은 노드 전체 값이므로 여러 사이트를 맡은 노드에서는 다른 사이트의 처리도 들어 있습니다 |
| GET /v1/audit-events | 해당 사이트 operator 이상입니다 | 관리 감사 기록입니다 |

버전 생성은 201이며 비동기 검증과 배포 및 롤백 시작은 202입니다. 202는 접수되었다는 뜻이며 적용 성공이 아닙니다. Location 헤더의 리소스를 조회해 상태를 확인합니다. 배포의 succeeded는 대상의 실제 활성화 ACK까지 확인한 결과입니다.

## 3 요청 예제와 오류 구분

`examples/policy.detect-only.json`은 버전 생성에 넣을 content 예제입니다. 서버는 content의 site_id와 route_id가 policy_id의 소속과 같은지 확인합니다. `examples/deployment.request.json`은 배포 요청이며 version_id, validation_id, target_node_ids, reason을 지정합니다. validation이 가리키는 content_hash가 현재 버전과 같아야 합니다.

400은 JSON 형식 오류, 401은 인증 실패, 403은 사이트를 볼 수 있지만 역할이 그 동작을 허용하지 않음(설치 owner가 아닌 사이트 생성 포함), 404는 조회 권한이 없거나 대상 없음, 409는 배포 충돌과 멱등키 충돌, 422는 스키마 또는 의미 검증 실패, 429는 관리 API 요청 제한, 503은 필수 의존 서비스 불능입니다. 정책을 수정해서 409를 피하는 자동 재시도는 하지 않습니다.

배포 재요청은 같은 멱등키를 사용해 결과를 확인합니다. 사용자가 다른 배포를 의도한 경우에만 새 키를 사용합니다. 롤백 요청에는 target_version_id와 validation_id 및 사유를 명시합니다. 서버는 목표 버전이 해당 정책의 이전 정상 배포 버전이며 현재 프록시 세대와 호환되는지 확인합니다.

## 4 노드 제어 계약

노드 API는 `/internal/v1`의 별도 mTLS 리스너를 사용합니다. 공개 관리 API 토큰으로 접근할 수 없습니다. GET `/internal/v1/nodes/{node_id}/desired`는 generation, deployment_id, bundle_digest, 다운로드 경로를 반환합니다. GET `/internal/v1/bundles/{digest}`는 해당 노드의 사이트에 허용된 정확한 번들만 제공합니다.

POST `/internal/v1/nodes/{node_id}/acks`는 delivery_id, deployment_id, 단계인 prepared 또는 active 또는 rejected, 실제 version_id, bundle_digest, proxy_generation, reason_code를 받습니다. ACK는 노드 인증서의 주체와 path의 node_id가 일치해야 합니다. 성공 응답은 204이고 동일 delivery_id의 동일 내용은 멱등합니다. 다른 내용은 409입니다.

POST `/internal/v1/nodes/{node_id}/heartbeat`는 active 버전 목록, 메모리와 작업 수, 준비 상태를 보고합니다. 제어 서버는 수신 시각을 last_seen_at으로 기록하며 노드가 보내는 시각만 신뢰하지 않습니다. 노드 API의 정확한 JSON 필드는 `specs/node-protocol.md`에 정의합니다.

## 5 CLI 사용 계약

CLI 실행 파일은 gatewhalectl로 제안합니다. `gatewhalectl policy validate --file policy.json`은 로컬 스키마 검사만 수행하며 서버 컴파일 검증을 대체하지 않습니다. `gatewhalectl version create`, `gatewhalectl validation run`, `gatewhalectl deploy`, `gatewhalectl rollback`, `gatewhalectl events`는 관리 API를 호출합니다. 구현 전 문서의 명령 예시는 목표 인터페이스입니다.

명령은 자동화용 JSON 출력을 지원하고 성공 0, 입력 오류 2, 인증 및 권한 오류 3, 원격 작업 실패 4, 연결 오류 5로 종료합니다. 비동기 작업은 기본적으로 리소스 ID를 출력하고 종료하며 `--wait`를 지정하면 기한까지 상태를 확인합니다. 토큰은 명령줄 인수와 셸 히스토리에 넣지 않고 환경 또는 자격 증명 저장소에서 읽습니다.
