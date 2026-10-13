# ADR011 신뢰된 라우트 식별자의 검사 서비스 전달

상태는 채택입니다. 작성일은 2026년 10월 13일이며 작성자는 polynomeer와 Claude Code입니다. OQ03을 해소합니다.

## 해결할 문제

INV03과 FR01은 정책 선택이 사용자 헤더가 아니라 프록시가 확정한 사이트와 라우트 및 프록시 세대에 따라야 한다고 요구합니다. docs/03 6절은 라우트 메타데이터에 site_id, route_id, proxy_generation을 넣되, 선택한 버전에서 그 전달이 불가능하면 대안을 S0에서 확정하라고 정합니다. Envoy 라우트의 metadata 필드만으로는 ext_proc 요청에 값이 실리지 않습니다.

## 검토한 대안

| 대안 | 정확성 | 비용 |
|---|---|---|
| ExtProcPerRoute의 overrides.grpc_initial_metadata | 라우트 설정이 ext_proc gRPC 스트림의 초기 메타데이터를 정합니다. 클라이언트는 스트림 메타데이터를 만들 수 없습니다 | 라우트마다 세 값을 반복합니다. 설정 생성기가 채워야 합니다 |
| request_attributes의 xds.route_metadata | 라우트 metadata를 그대로 쓰지만 속성 값의 구조 변환과 전달 형식을 버전별로 추가 확인해야 합니다 | 시험이 더 필요합니다 |
| 요청 헤더로 주입 | 클라이언트 헤더와 같은 경로를 쓰므로 위조 제거 순서에 의존합니다 | 위험이 큽니다 |
| 양쪽이 같은 서명 라우팅 명세로 경로를 다시 계산 | 프록시 결정과 다를 수 있어 별도 일치 검사가 필요합니다 | 구현량이 큽니다 |

## 결정과 근거

라우트마다 ExtProcPerRoute.overrides.grpc_initial_metadata로 x-gatewhale-site-id, x-gatewhale-route-id, x-gatewhale-proxy-generation을 보냅니다. 검사 서비스는 세 값이 각각 정확히 한 번 있고 UUID와 양의 정수 형식인지 확인하며, 자신이 담당하는 proxy_generation과 다르거나 값이 없으면 정책 선택 없이 503 policy_unavailable로 거부합니다. 같은 이름의 요청 헤더는 읽지 않습니다. 라우트 metadata 블록은 두 출처가 어긋나지 않도록 제거했습니다.

검사하지 않는 direct_response 라우트는 ExtProcPerRoute.disabled로 검사를 끄고 식별자를 두지 않습니다. 라우트별 override에 failure_mode_allow 같은 다른 필드를 두지 않으며 설정 가드 시험이 failure_mode_allow true를 거부합니다.

## 검증과 영향

- 실행함: `make test-integration` 3회 연속 통과입니다. HTTP/1.1과 h2c에서 클라이언트가 같은 이름의 헤더로 다른 사이트와 라우트 및 세대 2를 보내도 엔진은 라우트에 설정된 식별자와 세대 1로 판정했습니다. 세대 2 고정 경로와 식별자 없는 고정 경로는 503이고 원본 수신이 0이었습니다.
- 실행함: 엔진 단위 시험에서 누락, 세대 누락, 세대 불일치, 0 세대, 형식 오류, 중복 값을 모두 503으로 거부했습니다.
- 미실행: 다중 노드와 세대 교체 중 혼재는 S4에서 시험합니다. 엔진의 담당 세대는 S0에서 실행 옵션이며 S4에서 서명 번들의 세대 범위로 바꿉니다.

## 되돌리기와 후속 작업

라우트 설정 생성기가 생기면 세 값을 라우팅 명세에서 생성하고 사람이 손으로 쓰지 않습니다. Envoy 버전을 바꾸면 grpc_initial_metadata 전달과 위조 시험을 다시 수행합니다. docs/03 6절과 docs/14 결정 표를 함께 갱신했습니다.
