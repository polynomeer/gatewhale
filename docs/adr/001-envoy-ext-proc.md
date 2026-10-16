# ADR001 Envoy와 별도 Go 검사 서비스 및 ext_proc 연결

상태는 제안입니다. 작성일은 2026년 10월 13일이며 작성자는 polynomeer와 Claude Code입니다. 실행 검증은 S0-06과 S0-07에서 수행하며 그 전까지 채택은 설계 방향의 선택일 뿐입니다.

## 해결할 문제

FR03과 INV01은 최종 허용 판정 전에 원본 서버가 HTTP 헤더와 본문을 받지 않을 것을 요구합니다. HTTP 프레이밍, TLS, 연결 관리는 검증된 프록시에 맡기고 검사와 정책 기능에 집중하려고 합니다. 정확한 버전과 실제 메시지 순서를 고정해야 S0의 원본 미도달 시험을 재현할 수 있습니다. 이는 OQ01의 Envoy 부분입니다.

## 검토한 대안

| 대안 | 정확성 | 지연과 자원 | 운영 비용 |
|---|---|---|---|
| Envoy ext_proc와 별도 Go 서비스 | BUFFERED 모드와 실패 차단 설정으로 판정 전 전달을 막을 수 있다고 기대하며 S0에서 실측합니다 | gRPC 직렬화와 본문 복사 비용이 있습니다 | 두 프로세스를 운영합니다 |
| Envoy ext_authz | 본문 처리와 검사 수명 주기 계약이 요구사항과 맞는지 별도 확인이 필요합니다 | ext_proc와 비슷합니다 | 비슷합니다 |
| Go 역방향 프록시 직접 구현 | 전달 순서를 직접 통제하지만 HTTP 파서 차이와 프레이밍 위험을 모두 떠안습니다 | 프로세스 간 통신이 없습니다 | 프록시 기능 전체를 유지보수해야 합니다 |

## 결정과 근거

Envoy ext_proc와 별도 Go 검사 서비스를 사용합니다. 설정은 examples/envoy-ext-proc.fragment.yaml을 기준으로 요청 헤더 SEND, 요청 본문 BUFFERED, 요청 트레일러 SEND, 응답 단계 SKIP과 NONE이며 failure_mode_allow, observability_mode, allow_mode_override, disable_immediate_response는 모두 false입니다.

고정 버전은 deploy/versions.lock.yaml에 기록합니다.

| 항목 | 값 |
|---|---|
| Envoy | v1.39.4, 빌드 commit 72315c1입니다 |
| Envoy 이미지 | envoyproxy/envoy 다중 아키텍처 index digest sha256:74bd4eb5입니다 |
| Go API 모듈 | github.com/envoyproxy/go-control-plane/envoy v1.39.0이며 Envoy API commit c7c7b0d에서 생성되었습니다 |
| gRPC | google.golang.org/grpc v1.82.0이며 API 모듈의 전이 의존성입니다. S5-06b에서 도달 가능한 취약점 때문에 v1.83.2로 올렸습니다 |
| Go | go1.26.0 toolchain이고 모듈 최소 버전은 go 1.25.0입니다. S5-06b에서 표준 라이브러리 취약점 때문에 go1.26.9 toolchain과 go 1.26.0으로 올렸습니다 |

v1.39 계열은 2026년 10월 13일 기준 최신 안정 계열이며 v1.39.4는 그 최신 패치입니다. API 모듈 v1.39.0은 같은 부 버전의 생성 타입입니다. 패치 버전 사이에 API proto는 바뀌지 않는다고 가정하지 않고, ext_proc 필드를 사용하는 시험을 고정 이미지에서 실행해 확인합니다.

## 검증과 영향

- 실행함: internal/envoyconfig의 TestExtProcFragmentMatchesPinnedAPI가 예제 조각을 고정 모듈의 ExternalProcessor 타입으로 엄격하게 읽고 실패 차단 설정을 확인했습니다. 필드 이름 변경과 BUFFERED_PARTIAL로 바꾼 두 음성 시험이 실패하는 것도 확인했습니다.
- 실행함: 고정 이미지에서 `envoy --version`이 1.39.4와 빌드 commit 72315c1을 출력했습니다.
- 미실행: 전체 Envoy 설정 validate는 S0-05에서 수행합니다.
- 미실행: T01 T03 T04 T13 T14 원본 미도달 시험은 S0-06과 S0-07에서 수행합니다. 통과 전까지 versions.lock의 status는 unverified입니다.

## 되돌리기와 후속 작업

S0 통합 시험에서 판정 전 헤더나 본문이 원본에 도달하면 이 결정을 성공으로 표시하지 않습니다. 버퍼 필터 결합이나 ext_authz를 같은 시험으로 비교하고 이 ADR을 갱신합니다. Envoy 버전을 바꿀 때는 lock 파일, 이 ADR, 예제 조각 시험, S0 통합 시험을 함께 갱신합니다.
