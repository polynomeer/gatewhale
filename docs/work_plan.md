# GateWhale 작업 계획서

이 문서는 docs/13_implementation_guide.md의 S0부터 S7까지를 커밋 단위 작업으로 나눈 실행 계획이자 진행 기록입니다. 작업량과 순서는 초기 추정이며 실행 결과에 따라 갱신합니다. 체크 표시는 작업이 완료 정의를 충족하고 커밋된 뒤에만 합니다. 목표 수치를 결과처럼 기록하지 않습니다.

## 1 진행 규칙

- 작업 하나는 커밋 하나를 원칙으로 합니다. 같은 동작의 코드와 계약 및 시험은 같은 커밋에 넣습니다.
- 작업 완료 커밋에서 해당 항목의 체크 표시와 증거 줄을 함께 갱신합니다.
- 커밋 메시지는 CONTRIBUTING.md의 영문 규칙을 따르고 `Refs:`에 작업 ID와 관련 FR, INV, T ID를 적습니다.
- 앞선 작업의 의존이 끝나지 않으면 시작하지 않습니다.
- 단계 종료 작업은 시험 보고서를 reports 아래에 작성하고 다음 단계로 자동 진행하지 않습니다. 사람 검토 후 다음 단계를 시작합니다.
- 새 의존성과 보호 범위 변경은 해당 작업 안에서 docs/adr에 ADR을 먼저 작성합니다.
- 푸시와 원격 게시 및 운영 배포는 자동 실행 범위가 아닙니다.

## 2 자동 실행 절차

자동 실행은 저장소 루트에서 `claude --permission-mode auto`로 시작한 뒤 `/next-task loop`를 입력합니다. auto 모드는 프로젝트 .claude/settings.json으로 켤 수 없으므로 실행 옵션이나 사용자 설정에서 지정합니다. 프로젝트 설정은 허용 명령과 푸시 확인 및 비밀 파일 읽기 금지와 gofmt 훅을 제공합니다. 한 작업만 실행하려면 인자 없이 `/next-task`를 입력합니다.

Claude Code에서 `/next-task`를 실행하면 아래 절차를 수행합니다. 절차의 원문은 .claude/skills/next-task/SKILL.md입니다.

1. 이 문서에서 의존이 충족된 첫 번째 미완료 작업을 고릅니다. 차단 기록이 있으면 먼저 보고하고 멈춥니다.
2. 작업의 참조 문서와 명세를 읽고 변경 범위를 확정합니다.
3. 구현과 시험을 함께 작성하고 `make check` 및 작업에 지정한 시험을 실제로 실행합니다.
4. 데이터 경로나 보안 동작을 바꾼 경우 invariant-reviewer 서브에이전트로 변경을 검토합니다.
5. 이 문서의 체크 표시와 증거 줄을 갱신하고 커밋합니다.
6. 단계 종료 작업이거나 아래 중단 조건에 해당하면 멈추고 요약을 보고합니다.

중단 조건은 다음과 같습니다.

- 단계 통과 기준 시험이 실패하고 같은 작업 안에서 해결하지 못한 경우입니다.
- 보안 불변조건을 지키려면 범위나 요구사항을 바꿔야 하는 경우입니다.
- 계획에 없는 새 의존성, 외부 계정, 비밀값, 사람의 판단이 필요한 경우입니다.
- 고정한 버전의 실제 API가 문서 가정과 다른 경우입니다. 이때 추측 구현을 하지 않고 차단 기록에 남깁니다.

## 3 준비 작업

- [x] P-01 설계 문서 묶음을 저장소에 가져옵니다.
- [x] P-02 영문 커밋 규칙과 commit-msg 훅을 추가합니다.
- [x] P-03 작업 계획서를 작성합니다.
- [x] P-04 Claude Code 프로젝트 설정과 자동 실행 스킬 및 검토 에이전트를 구성합니다.

## 4 S0 의존성 고정과 원본 미도달 증명

목표는 선택한 Envoy 구성과 Go ext_proc 서비스로 INV01을 구현할 수 있음을 실제 통합 환경에서 증명하는 것입니다. 통과 기준은 T01 T03 T04 T13 T14이며 OQ01부터 OQ03을 해소합니다. 관리 UI와 정책 DB는 포함하지 않습니다.

- [x] S0-01 Go 모듈과 저장소 골격 및 Makefile을 만듭니다.
  - 범위: go.mod, 13번 문서 1절의 디렉터리, `make fmt vet test check`, 검사 패키지의 관리와 DB import 금지 검사입니다.
  - 완료: `make check`가 통과합니다.
  - 증거: `make check` 통과, 검사 패키지에 storage import를 넣은 음성 시험에서 check-imports가 exit 1로 거부했습니다. 스키마 검사는 JSON 형식 검사까지이며 JSON Schema 검증은 S3-01에서 추가합니다.
- [x] S0-02 Envoy 이미지와 ext_proc 프로토콜 모듈 버전을 고정합니다.
  - 범위: deploy/versions.lock.yaml, ADR001 갱신, 선택 버전의 ExternalProcessor 필드 존재 확인입니다.
  - 완료: 이미지 digest와 모듈 버전이 null 없이 기록되고 status는 시험 전까지 unverified입니다. OQ01 일부입니다.
  - 증거: Envoy v1.39.4 index digest와 go-control-plane/envoy v1.39.0(API commit c7c7b0d)을 deploy/versions.lock.yaml에 기록했습니다. 예제 조각을 고정 타입으로 읽는 시험이 통과하고 두 음성 변형은 실패합니다. `make check` 통과, 전체 설정 validate와 통합 시험은 미실행입니다. docs/adr/001-envoy-ext-proc.md입니다.
- [x] S0-03 기록용 원본 서버를 만듭니다.
  - 범위: tests/origin에서 request_id별 헤더 수신 시각, 본문 바이트, 본문 해시, 핸들러 실행 횟수를 따로 기록하고 조회 API를 제공합니다.
  - 완료: 헤더 수신과 핸들러 실행을 분리 기록하는 단위 시험이 통과합니다.
  - 증거: tests/origin 단위 시험 6개가 race 검사와 함께 통과했습니다. 헤더만 도착하고 본문이 끊긴 요청은 headers_received 1, handler_completed 0으로 기록되고 파싱 전 원시 바이트와 연결 수도 따로 집계됩니다. `make check` 통과입니다.
- [x] S0-04 최소 ext_proc 검사 서비스를 만듭니다.
  - 범위: cmd/gatewhale-engine, 요청 상태 기계 NEW부터 CLOSED, 메시지당 응답 한 번, 중복과 미지 메시지의 프로토콜 오류, 트레일러 거부, S0 전용 고정 차단 표식입니다.
  - 완료: 인메모리 gRPC 단위 시험이 통과합니다. 차단 표식은 운영 프로필에서 비활성입니다.
  - 증거: inspection 상태 기계와 extproc 어댑터 단위 시험이 race 검사와 함께 통과했습니다. 프로토콜 위반, EOF, 취소, 엔진 오류는 모두 비전달 판정이고 finalize는 한 번만 실행됩니다. Trailer 선언 헤더, 1 MiB 엔진 본문 상한, BUFFERED 외 프록시 모드와 관찰 모드 거부를 포함합니다. invariant-reviewer 지적 4건을 반영했습니다. bufconn 시험이며 T01 T03 T04 T13 T14 원본 미도달은 미실행입니다.
- [x] S0-05 개발용 Docker Compose와 전체 Envoy 설정을 만듭니다.
  - 범위: deploy/dev의 Envoy, 엔진, 원본 구성, 외부 미노출 내부 네트워크, 라우트 메타데이터 site_id route_id proxy_generation, 버퍼와 타이머 상한입니다.
  - 완료: 고정 이미지에서 Envoy 설정 validate가 통과합니다.
  - 증거: `make envoy-validate`가 고정 이미지에서 경고 없이 OK입니다. 수동 확인에서 차단 표식 요청은 403이고 원본 수신이 없었으며, 클라이언트 X-Request-Id는 원본과 접근 로그에 채택되지 않았습니다. 미등록 호스트는 421이고 엔진을 거치지 않았으며, testctl 망에서 원본 데이터 포트 직접 연결은 거부되었습니다. 기동 직후 첫 요청이 gRPC 연결 지연으로 200 ms 메시지 기한을 넘겨 504로 실패 차단되는 현상을 확인했습니다. 과부하 관리와 연결 상한은 S2-05로 미룹니다.
- [x] S0-06 통합 시험 하네스와 T01 T03 T04를 작성합니다.
  - 범위: `integration` 빌드 태그, Compose 기동과 정리, 원본 기록 대조입니다. 고정 Envoy가 첫 메시지에 protocol_config를 항상 보내는지 확인하고, 보내면 엔진에서 필수로 바꿉니다. 기동 직후 첫 요청의 504를 피하도록 엔진 연결 예열 또는 준비 확인 후 시험합니다.
  - 완료: 정상 요청은 원본이 한 번 수신하고 차단 요청은 원본 헤더와 본문 수신이 모두 0입니다. INV01과 OQ02입니다.
  - 증거: `make test-integration` 3회 연속 통과(시험 함수 6개, 하위 사례 19개)입니다. HTTP/1.1과 h2c, content-length와 chunked, 1 KiB와 900 KiB 본문의 T03 T04 차단 사례 12개에서 원본 원시 바이트, 파싱 요청, 연결 수 증가가 모두 0이고 원본 기록이 없습니다. T01과 허용 본문은 원본이 한 번 수신하고 본문 해시와 프록시 요청 ID가 일치합니다. 고정 Envoy가 관측한 모든 스트림에서 protocol_config BUFFERED를 보내 엔진에서 필수로 바꿨습니다. 증거 파일은 tests/integration/out/s0-evidence.json이며 커밋하지 않습니다.
- [x] S0-07 T13 트레일러와 T14 엔진 장애 시험을 작성합니다.
  - 범위: 무본문 트레일러, 본문 후 트레일러, 엔진 미기동, 중간 종료입니다.
  - 완료: 모든 경우 원본 수신이 0이고 실제 외부 응답 코드를 기록합니다.
  - 증거: `make test-integration` 3회 연속 통과입니다. T13은 HTTP/1.1과 HTTP/2의 선언 및 미선언, 본문 전후 트레일러 7가지 모두 400과 엔진 block이며 원본 수신이 0입니다. 이를 위해 Envoy에 enable_trailers를 켰고, 끄면 미선언 HTTP/1.1 트레일러가 버려지고 요청이 전달되는 것을 관측했습니다. T14는 헤더 단계와 본문 단계 엔진 종료가 500, 엔진 정지가 500 또는 504이며 원본 수신이 0이고 엔진 재시작 횟수 증가로 실제 종료를 확인했습니다. 이전 실행에서 트레일러 요청 일부와 900 KB 허용 요청 1건이 200 ms 메시지 기한 초과로 504가 된 비결정 동작을 관측했으며 모두 원본 미도달입니다. S0-09 보고서의 남은 위험으로 기록합니다.
- [x] S0-08 신뢰된 라우트 메타데이터 전달을 검증합니다.
  - 범위: 클라이언트가 보낸 동일 이름 헤더 무시, proxy_generation 불일치 거부입니다.
  - 완료: 위조와 세대 불일치 시험이 통과하거나 대안을 ADR로 확정합니다. OQ03입니다.
  - 증거: 라우트별 ExtProcPerRoute gRPC 초기 메타데이터로 식별자를 전달하도록 ADR011에서 확정했습니다. `make test-integration` 3회 연속 통과이며 HTTP/1.1과 h2c에서 클라이언트가 같은 이름의 헤더로 다른 사이트, 라우트, 세대를 보내도 엔진은 라우트 설정 식별자와 세대 1로 판정했습니다. 세대 불일치와 식별자 없는 고정 경로는 503 policy_unavailable이며 원본 수신이 0입니다. 엔진 단위 시험과 설정 가드 시험을 포함해 `make check` 통과입니다.
- [x] S0-09 S0 시험 보고서를 작성하고 단계를 종료합니다.
  - 범위: reports/s0_test_report.md, versions.lock status 갱신, 남은 위험과 다음 작업입니다.
  - 완료: 사람 검토를 위해 멈춥니다.
  - 증거: reports/s0_test_report.md와 reports/s0/s0-evidence.json입니다. 커밋 db3f669에서 `make test-integration` 최종 실행이 결과 44개 모두 통과했고 차단 및 오류 사례 27건의 원본 원시 바이트 증가 합계가 0입니다. versions.lock status를 s0_verified로 바꿨습니다. 사람 검토를 기다립니다.

S0 시험 중 본문 판정 전에 헤더나 본문이 원본에 전달되면 성공으로 표시하지 않습니다. 대안 필터 구성을 시험하고 ADR001을 갱신한 뒤 같은 시험을 다시 수행합니다.

## 5 S1 Coraza와 CRS 연결

통과 기준은 T01부터 T04와 T16 및 T31입니다.

- [x] S1-01 Coraza v3 모듈과 CRS commit을 고정하고 API 적합성 시험을 작성합니다. ADR002를 갱신합니다.
  - 증거: Coraza v3.8.1과 CRS v4.25.2(commit b9818c37, 서명 태그 확인)를 고정하고 CRS를 third_party/coreruleset에 원본 그대로 넣었습니다. 적합성 시험 7개가 통과했고 규칙 파일 변조 시 트리 해시 시험이 실패합니다. CRS만으로는 JSON 처리기가 선택되지 않고 잘린 JSON에도 중단이 없음을 관측해 ADR002와 어댑터 과제로 기록했습니다. `make check` 통과, 의존성 갱신 후 `make test-integration` 결과 44개 통과입니다. docs/adr/002-coraza-crs.md입니다.
- [x] S1-02 Envoy protobuf와 분리된 판정 도메인 타입을 정의합니다. decision, inspection, reason_code, would_block입니다.
  - 증거: 판정 도메인에 스키마 전체 사유 코드, mode, would_block, 규칙 일치 요약을 넣고 Verdict.Validate가 이벤트 스키마와 응답 계약을 검사합니다. 검사기 결과를 통과, 서명, 거부로 나눠 탐지 전용은 서명만 would_block으로 바꾸고 거부와 오류는 모든 모드에서 거부합니다. 스키마 열거값 동기화 시험을 포함해 `make check` 통과, `make test-integration` 결과 44개 통과, invariant-reviewer 차단 지적 없음이며 낮은 등급 2건을 반영했습니다.
- [x] S1-03 Coraza 어댑터의 트랜잭션 수명과 단일 finalize 경로를 구현합니다. WriteRequestBody의 interruption과 바이트 수 및 error를 모두 확인합니다.
  - 추가 범위: 규칙 일치의 TargetName에 클라이언트가 정한 필드 이름이 들어가므로 허용 목록 또는 정제 규칙을 정하고 시험한 뒤 로그와 이벤트에 넣습니다(S1-02 검토).
  - 증거: 요청별 Inspector와 단일 Close 경로를 도메인에 넣고 Coraza 어댑터를 구현했습니다. 본문 처리기 명시 선택, 처리기 불일치와 부분 기록의 오류 처리, REQBODY_ERROR와 인자 한도 초과의 invalid_input 거부, Content-Type 중복 거부, 클라이언트 필드 이름 정제, attack 태그 규칙만 일치로 기록을 포함합니다. invariant-reviewer가 찾은 인자 한도 우회, 멀티파트 오류 통과, Content-Type 중복 우회, 기록 규칙 노출 4건을 고치고 재검토로 확인했습니다. `make check` 통과이며 실제 CRS 통합 시험은 S1-07에서 수행합니다.
- [x] S1-04 파일에서 읽는 불변 정책 스냅샷과 참조 계수를 구현합니다. 요청 시작 시 고정하고 종료 시 정확히 한 번 해제합니다.
  - 증거: internal/policy에 엄격한 정책 로더(대소문자 다른 키와 중복 키 거부 포함), 경로별 컴파일 스냅샷, 요청 단위 임대와 교체 및 드레인 저장소를 구현했습니다. 엔진은 스트림 시작에 임대를 잡고 신뢰된 route_id와 같은 사이트의 정책만 적용하며 종료 처리 뒤 한 번 해제합니다. 정책의 mode, 본문 상한, 메서드, 콘텐츠 유형, PL과 임계값이 판정에 쓰이고 -policy-dir 없이는 기동하지 않습니다. invariant-reviewer 중간 2건(스냅샷 재활성화 시 이중 close, 중복 및 대소문자 키 허용)을 고쳤습니다. race 검사 포함 `make check` 통과, `make test-integration` 결과 44개 통과입니다.
- [x] S1-05 탐지 전용과 차단 모드를 구현하고 CRS 이상 점수로 would_block을 계산합니다.
  - 증거: Coraza를 두 모드 모두 On으로 실행하고 모드는 판정 도메인에서 적용합니다. 서명 결과는 2단계 끝에 차단 평가 규칙 949110 또는 949111의 중단과 inbound 이상 점수 임계값 도달이 함께 성립할 때만 내며 불일치는 엔진 오류입니다. 같은 JSON SQL 주입이 두 모드에서 같은 일치 규칙을 갖고 차단은 403, 탐지 전용은 complete allow와 would_block임을 시험했습니다. docs/05 3절과 ADR002를 갱신했고 `make check` 통과, invariant-reviewer 지적 없음입니다. 실제 Envoy 시험은 S1-07입니다.
- [x] S1-06 보안 이벤트 버전 1을 요청당 한 번 생성하고 유한 큐에 넣습니다. 필드 허용 목록을 적용합니다.
  - 증거: internal/telemetry에 스키마 속성과 정확히 같은 필드만 가진 이벤트, 막히지 않는 유한 큐(10000건 또는 32 MiB, 정상 허용 먼저 버림, 사유별 손실 계수), 표준 출력 배출기를 구현했습니다. 엔진은 요청 종료 처리에서 검사기 해제 뒤 이벤트를 한 번 넣습니다. 실제 스택에서 종료 처리된 요청 수와 이벤트 수가 같고 request_id 집합이 일치하며 중복과 표식 문자열이 없습니다. invariant-reviewer의 메모리 보존 결함과 낮은 등급 4건을 반영했습니다. `make check` 통과, `make test-integration` 결과 44개 통과입니다.
- [x] S1-07 T01부터 T04를 실제 CRS로 재실행하고 T16 취소 회수와 T31 모드 비교 시험을 작성합니다.
  - 추가 범위: T31은 조기 차단(tx.early_blocking)이 꺼진 기본 CRS 설정을 전제로 하며, 켜면 탐지 전용에서 헤더 단계 서명이 엔진 오류가 되는 차이를 별도로 다룹니다(S1-05 검토).
  - 추가 확인: HTTP/2 본문 요청은 Content-Length 없이 올 수 있어 CRS 920180이 정상 요청에 점수를 줄 수 있습니다. 실제 Envoy가 엔진에 보내는 헤더로 오탐 여부를 확인합니다(S1-03 관측).
  - 증거: 실제 Coraza와 CRS 엔진으로 S1 T01, T03, T04(4 KB 본문 끝 공격), T31(탐지 전용과 차단의 같은 일치 규칙, 탐지 전용 잘못된 JSON 400), T16(중단 및 재설정 40건 모두 cancelled, 스트림과 임대 회수, 원본 미수신)을 통과했습니다. 300 KB 본문은 메시지 예산을 넘겨 504이고 원본 미수신이며 엔진도 timeout으로 기록합니다. Coraza를 no_fs_access 태그로만 빌드해 본문이 디스크에 남지 않게 했습니다. 두 묶음 전체 실행 3회 중 1회 전부 통과, 2회는 무관한 컨테이너로 부하 평균이 100을 넘은 상태에서 per-message timeout 504만 실패했고 모두 원본 미수신입니다. 이후 S1 묶음 단독 실행 통과입니다.
- [x] S1-08 S1 시험 보고서를 작성하고 단계를 종료합니다.
  - 증거: reports/s1_test_report.md와 reports/s1의 두 묶음 증거 파일입니다. 커밋 eedf777에서 `make test-integration` 최종 실행이 통과 72개, 실패 0개, 재시도 0회입니다. versions.lock status를 s1_verified로 바꿨습니다. S2-05의 메시지 예산과 본문 상한 결정이 필요하며 사람 검토를 기다립니다.

## 6 S2 본문 검증과 자원 상한

통과 기준은 T05부터 T15와 T27 및 T30입니다.

- [x] S2-01 토큰 단위 JSON 검증기를 구현합니다. 중복 키와 이스케이프 동일 키, 깊이, 키 수, 문자열 길이, UTF 8, 단일 최상위 값과 fuzz 대상을 포함합니다.
  - 증거: internal/inspection/jsoncheck에 RFC 8259 토큰 단위 검증기를 구현하고 판정 도메인에서 application/json 본문을 검사기보다 먼저 두 모드 모두 검증합니다. 빈 JSON 본문, 중복 키(이스케이프 해제 후 비교), 깊이, 키 수, 키와 문자열 길이(디코딩 후), 잘못된 UTF-8, 짝 없는 서로게이트, BOM, 둘 이상의 최상위 값을 거부합니다. 퍼즈 60초 약 222만 회 실패 없음, `make check` 통과, `make test-integration` 통과 72개(예산 초과 재시도 1회, 원본 미수신)입니다. invariant-reviewer 낮은 등급 2건을 반영했습니다.
- [x] S2-02 순서와 중복을 보존하는 URL 인코딩 폼 파서와 한도 및 fuzz 대상을 구현합니다.
  - 증거: internal/inspection/formcheck에 순서와 중복을 보존하는 엄격한 폼 파서를 구현하고 쿼리와 폼 본문에 두 모드 모두 검사기보다 먼저 적용합니다. 잘못된 퍼센트 이스케이프, ';', 빈 이름과 빈 쌍, 디코딩 후 잘못된 UTF-8, 한도 초과와 경로의 '#'을 거부합니다. 퍼즈 60초 약 276만 회와 수정 후 30초에서 net/url과 불일치나 실패가 없고, 거부되는 1 MiB 입력의 할당이 필드 한도에 묶입니다. `make check` 통과, `make test-integration` 통과 72개(예산 초과 재시도 1회, 원본 미수신)입니다. invariant-reviewer 2건(선분할 메모리 비용, '#' 경로)을 반영했습니다.
- [x] S2-03 파일 파트를 금지하는 멀티파트 검증과 파트 및 헤더 한도를 구현합니다.
  - 증거: internal/inspection/multipartcheck에 RFC 7578 엄격 검증기를 구현하고 멀티파트 본문을 두 모드 모두 검사기보다 먼저 검증합니다. 프리앰블과 에필로그, 맨 LF, 파일 파트, 허용되지 않은 파트 헤더와 중복, 모호한 이름 따옴표, 값 안의 경계, 파트 수와 헤더 합계 한도 초과를 거부합니다. boundary는 원본 Content-Type에서 매개변수 하나와 따옴표 없는 토큰만 받아 Go, Python, PHP의 해석 차이를 이용한 파일 파트 밀반입을 막습니다. 정책의 멀티파트 거부를 풀고 Coraza MULTIPART 처리기와 MULTIPART_* 오류 확인을 켰습니다. 퍼즈 90초 약 1,886만 회(앞서 찾은 불일치 2건은 회귀 시드로 보관), `make check` 통과, `make test-integration` 통과 72개입니다. invariant-reviewer 높음 1건을 고치고 재검토로 확인했습니다.
  - 추가 범위: 어댑터는 S1-03부터 멀티파트를 unsupported_media로 거부합니다. MULTIPART_* 오류 변수 검사와 함께 MULTIPART 처리기를 다시 허용합니다(ADR002).
- [x] S2-04 콘텐츠 유형과 매개변수, 압축, 메서드 검사 및 2번 문서 4절의 응답 계약 매핑을 구현합니다.
  - 추가 범위: 엔진이 Coraza에 항상 HTTP/1.1을 넘겨 HTTP/2 본문 요청에 CRS 920180이 점수를 줍니다(S1-07 관측). Envoy request_attributes의 request.protocol을 받아 실제 프로토콜을 전달합니다.
  - 추가 범위: 폼 본문의 charset 매개변수는 utf-8 외에는 거부합니다. UTF-16 같은 선언은 백엔드가 다르게 디코딩합니다(S2-02 검토).
  - 진행: Content-Encoding이 identity가 아니면 415, JSON과 폼은 원본 Content-Type에서 charset=utf-8 하나만 허용(charset*= 우회 차단), Envoy request.protocol 속성을 받아 Coraza에 실제 프로토콜 전달을 구현했습니다. `make check` 통과, invariant-reviewer 중간 1건(charset*= 우회)을 반영했습니다. 실제 Envoy가 관측한 200개 스트림 모두 request.protocol을 보냈습니다. 통합 시험은 장비 부하로 S0 묶음이 per-message timeout 504(모두 원본 미전달)에서 멈춰 S1 묶음의 T11을 아직 통과시키지 못했으므로 완료로 표시하지 않습니다. 차단 기록을 보세요.
  - 증거: `make check` 통과, `make test-integration GW_MESSAGE_TIMEOUT=1s`(B-01 결정) 두 묶음 통과 80개, 실패 0개, 묶음별 per-message timeout 재시도 1회(원본 미전달 확인 후)입니다. T11에서 gzip 본문과 무본문 gzip, utf-16 폼은 415로 원본 미도달, Transfer-Encoding gzip은 Envoy 코덱이 501로 거부하고 원본 계수가 변하지 않았으며, HTTP/2 Content-Length 없는 본문은 920180 없이 전달됐습니다. 메시지 예산 200 ms에서의 통합 통과는 미실행입니다.
- [x] S2-05 엔진 세마포어와 유한 대기 큐 및 Envoy 본문과 헤더와 타이머와 HTTP 2와 과부하 상한을 맞춥니다.
  - 결정 필요: S1-07에서 CRS PL1 검사 비용이 이 장비에서 KB당 약 4~6 ms였고 엔진 p90이 200 ms 메시지 예산에 가까웠습니다. 수십 KB 이상 본문은 504로 실패 차단됩니다. 정책 본문 상한, 메시지 예산, 규칙 조정 중 무엇으로 맞출지 정하고, Envoy가 포기한 뒤에도 계속되는 엔진 CPU 작업을 실행 슬롯 상한으로 묶습니다.
  - 결정 자료: S2-04에서 표식 검사기(검사 비용 거의 0)의 평범한 GET도 이 장비에서 0~4%가 200 ms 메시지 예산을 넘겨 504가 됐습니다. Envoy request_attributes를 켜고 끈 400건 비교 두 번에서 차이가 없었습니다. 개발 장비 부하가 크면 예산 초과가 잦으므로 통합 시험은 원본 미전달을 확인한 뒤 한 번만 재시도합니다. 사용자 결정: S2-05에서 측정 후 ADR로 제안하고 확정 전 멈춥니다.
  - 진행: 측정과 제안을 docs/adr/012-inspection-budget-and-body-limit.md(상태 제안)에 기록했습니다. CRS PL1 검사 비용은 KB당 약 5.4~5.8 ms이고 원시 결과는 reports/s2입니다. ADR012 채택 결정 전에는 슬롯, 예산, 상한 구현을 시작하지 않습니다.
  - 증거: 사용자가 ADR012를 제안대로 채택했습니다. `make check` 통과, invariant-reviewer 위반 없음(문서 표현 2건 반영), `make test-integration`을 GW_MESSAGE_TIMEOUT 0.200s와 1s로 각각 실행해 모두 통과 86개, 실패 0개입니다(200 ms 실행에서 per-message timeout 재시도 1회). 200 ms 기본 예산에서 약 48 KB 폼이 260 ms 뒤 허용되어 고정 Envoy의 override_message_timeout 적용을 확인했고, 256 KiB 초과 본문은 HTTP/1.1과 h2c 모두 Envoy request_payload_too_large 413이며 원본 미도달입니다. 약 252 KB 본문은 두 실행 모두 확장된 기한 안에 검사되어 시간 초과 경로는 이번 실행에서 확인되지 않았습니다(T15는 S2-09).
- [x] S2-06 JSON 필드와 Coraza 변수의 매핑 적합성 시험을 작성합니다. OQ04입니다.
  - 증거: `make check` 통과, `go test -run '^$' -fuzz FuzzJSONMapping -fuzztime 60s ./internal/inspection/corazaadapter/` 통과(약 38만 실행, 실패 없음)입니다. 중첩 객체와 배열, 최상위 배열과 스칼라, 이스케이프와 서로게이트, 점이 든 키와 중첩 경로의 이름 충돌, 대소문자만 다른 키, 숫자와 불리언과 null, 6만 바이트 값이 모두 예측한 ARGS_POST 이름과 값으로 들어갔고, 중첩 배열 값과 이스케이프 값과 키 이름의 공격은 어댑터 판정에서 서명으로 나왔습니다. 시험만 추가한 작업이라 통합 시험과 invariant-reviewer는 미실행입니다.
- [x] S2-07 큐 투입 전 마스킹과 Coraza 감사 및 디버그 로그 원문 차단을 구현하고 T27을 작성합니다.
  - 추가 범위: 규칙 일치 대상의 클라이언트 키는 32자 이하, 숫자 4개 이하만 남기고 나머지는 *로 가립니다(S1-06). 정책에 선언한 필드 이름 허용 목록으로 바꿀지 판단합니다.
  - 증거: `make check` 통과, `make test-integration GW_MESSAGE_TIMEOUT=1s` 두 묶음 통과 88개, 실패 0개입니다. T27은 HTTP/1.1과 h2c에서 쿼리와 경로, Authorization, Cookie, 사용자 헤더, JSON과 폼 본문, 필드 이름에 실행마다 다른 비밀 문자열을 심은 허용과 차단 및 형식 오류 요청을 보낸 뒤 debug 수준 엔진 로그와 보안 이벤트, Envoy 로그 전체에서 원문을 찾지 못했습니다. Coraza는 검사 중 표준 출력과 오류에 아무것도 쓰지 않았습니다. invariant-reviewer 불변조건 위반 없음, 지적 3건을 반영했습니다. 필드 이름 허용 목록 전환은 정책 스키마 변경이 필요하므로 S3-04로 옮기고 잔여 위험을 docs/09 6절에 기록했습니다. 반영 후 재실행에서도 `make check`와 통합 시험 88개가 모두 통과했고(재시도 1회), Coraza 묶음의 T27은 비밀 문자열을 필드 이름으로 쓴 요청의 보안 이벤트에서 그 이름이 `*`로 가려진 것을 확인했습니다.
- [x] S2-08 CPU 점유 작업의 감시와 준비 상태 철회 및 재시작 절차를 구현합니다. OQ05입니다.
  - 증거: `make check` 통과, `make test-integration GW_MESSAGE_TIMEOUT=1s` 두 묶음 통과 89개, 실패 0개(S0 묶음 per-message timeout 재시도 4회, 모두 원본 미전달 확인 후)입니다. 끝나지 않는 검사(s0 spin 표식)는 5xx로 원본 미도달이었고, 엔진은 10초 기한 뒤 stall 기록을 남기고 종료해 요청 후 약 13초에 재시작되었으며 이후 정상 요청이 전달되었습니다. 엔진 gRPC health와 Envoy health_check 및 panic 임계 0은 envoyconfig 시험이 고정합니다. invariant-reviewer 위반 없음, 종료 전 이벤트 비우기와 손실 기록 누락 1건을 반영했고 잔여 위험은 docs/14 OQ05에 적었습니다.
- [x] S2-09 T05부터 T15와 T30 통합 시험 및 백엔드 해석 차등 비교를 작성합니다.
  - 추가 범위: 대소문자만 다른 JSON 키({"a":1,"A":2})와 NUL을 포함한 키를 백엔드가 다르게 묶는지 비교합니다. jsoncheck는 RFC 8259대로 허용하고 Coraza는 두 값을 모두 검사합니다(S2-01 검토).
  - 추가 범위: 폼과 쿼리의 %00 바이트와 PHP의 이름 변형('.'과 공백을 '_'로 바꿈)을 백엔드와 비교합니다(S2-02 검토).
  - 증거: `make check` 통과, `make test-differential` 통과(Python 3.14, Node 23, Ruby 3.2가 WAF가 받아들인 폼 21개와 JSON 14개를 WAF와 같은 이름과 값으로 읽음. 대소문자만 다른 키, NUL 키와 %00, '.'과 공백 이름 포함), `make test-integration GW_MESSAGE_TIMEOUT=1s` 두 묶음 통과 115개, 실패 0개입니다. T05에서 Coraza 본문 상한이 배타적이라 정확히 상한인 본문이 413이 되는 결함을 찾아 Coraza에 상한+1을 주고 도메인이 포함 상한을 먼저 검사하도록 고쳤습니다. T15 폭주 150건은 1.1초 안에 모두 끝났고 140건이 503 overloaded, 나머지는 504 또는 완전 검사 후 200이었으며 거부된 요청은 원본 미도달입니다. FuzzFormMapping 60초(약 15만 실행)로 formcheck와 Coraza ARGS_POST의 일치를 고정했습니다. PHP는 이 장비에 없어 이름 변형 비교는 미실행입니다. invariant-reviewer 위반 없음, 시험 지적 5건 반영(작성 도구가 \u 이스케이프를 풀어 버린 시험 문자열 복구 포함)입니다.
- [x] S2-10 S2 시험 보고서를 작성하고 단계를 종료합니다.
  - 증거: reports/s2_test_report.md와 reports/s2의 두 묶음 증거 파일 및 S2-05 측정 파일입니다. 9e0e238와 같은 코드에서 `make test-integration GW_MESSAGE_TIMEOUT=1s` 최종 실행이 통과 115개, 실패 0개, 재시도 4회(원본 미전달 확인 후)이고 `make check`와 `make test-differential`이 통과했습니다. versions.lock status를 s2_verified로 바꿨습니다. PHP 비교와 최종 커밋의 200 ms 예산 통합 실행은 미실행이며 사람 검토를 기다립니다.

## 7 S3 정책 버전과 관리 API

통과 기준은 T17 T21 T22 T23 T24 T32입니다. 시작 전 OQ06의 정상 요청 데이터셋 범위를 정합니다.

- [x] S3-01 정책 JSON Schema 검증과 의미 검증을 구현합니다. fail_open, 임의 SecLang, include, 외부 URL을 거부합니다. T32입니다.
  - 증거: `make check` 통과(T32 거부 25가지, 예외 의미 검증, 스키마 사본 일치, 예제 정책 검증, 오류에 값 미포함, CRS 탐지 규칙 281개 고정)입니다. 스키마 라이브러리는 ADR013입니다. `make test-integration GW_MESSAGE_TIMEOUT=1s`는 검토 반영 전 코드에서 통과 115개, 실패 0개였고 반영 후에는 미실행입니다(반영은 예외 검증과 오류 문구만 바꾸며 개발 정책에는 예외가 없습니다). invariant-reviewer 위반 없음, 지적 4건(경로 문자, 카운터 규칙, 대소문자 중복, 오류의 값 반복)을 반영했습니다. OQ06은 합성 요청으로 정했습니다.
- [x] S3-02 정규화 JSON 바이트와 SHA 256 해시를 단일 서버 구현으로 고정합니다.
  - 증거: `make check` 통과(서식 변형 불변, UTF-16 키 순서, 정수 규칙, 모호한 입력 거부, 멱등성, 예제 해시 고정 시험), 예제 해시 8d2eb6a9는 Python 표준 json 정렬 직렬화와 같습니다. `make test-integration GW_MESSAGE_TIMEOUT=1s RUN='TestT01NormalRequests|TestS1T01NormalRequests|TestS1T31'` 통과 10개, 실패 0개이고 엔진 policy_hash가 정규화 해시로 바뀌었습니다. 전체 통합 시험은 미실행입니다. invariant-reviewer 위반 없음, Validate와 Canonical의 입력 차이 1건을 반영했습니다.
- [x] S3-03 호스트 정확 일치와 exact 및 segment_prefix 라우트 선택과 fuzz 대상을 구현합니다.
  - 증거: `make check` 통과(docs/05 1절 사례, 등록 거부, 개발 Envoy 사이트 라우트의 YAML 파싱 기반 순서와 정합 시험), `go test -fuzz FuzzSelect -fuzztime 60s` 통과(Select, 문서 기준 구현, Ordered 첫 일치가 일치)입니다. Envoy 설정은 바뀌지 않아 통합 시험은 미실행입니다. invariant-reviewer 위반 없음, 지적 3건(순서 시험의 느슨한 파싱, 계약 차이, 경로 패턴의 역추적 위험)을 반영했습니다.
- [x] S3-04 경로와 메서드와 규칙과 대상으로 제한한 예외 생성과 만료 집합 사전 컴파일을 구현합니다. T21과 T22입니다.
  - 추가 범위: 보안 이벤트의 필드 이름 마스킹을 정책에 선언한 필드 이름 허용 목록으로 바꿉니다. 현재 길이와 숫자 수 기준은 숫자가 적은 짧은 토큰을 남길 수 있습니다(S2-07 검토, docs/09 6절).
  - 증거: `make check` 통과(도메인의 경로, 질의, 메서드, 시작 시각 고정과 만료 경계 및 이름이 겹치는 질의와 폼 제외, 실제 Coraza에서 규칙 하나와 필드 하나만 제외, RemoveRuleTargetByID 적합성, 규칙이 검사하는 컬렉션만 허용, 이벤트 허용 목록 시험)입니다. 검토 반영 전 `make test-integration GW_MESSAGE_TIMEOUT=1s` 두 묶음 통과 116개, 실패 0개, 반영 후 `RUN='TestS3T21|TestS1T31|TestT27'` 통과 4개, 실패 0개입니다. T21은 제외 경로만 전달되고 인접 경로, 끝 슬래시, 다른 메서드, 다른 필드, 같은 이름의 질의와 폼은 403이며 원본 미도달입니다. 만료 집합 사전 컴파일 대신 요청 시작 시각으로 활성 예외를 고릅니다(ADR014). T22는 도메인 단위 시험만 있고 통합 시험은 미실행입니다. invariant-reviewer 위반 없음, ARGS 이름 겹침 1건을 반영했습니다.
- [x] S3-05 번호 붙은 PostgreSQL 마이그레이션과 불변 트리거 및 복합 외래 키를 구현합니다.
  - 추가 범위: routes.path_value와 sites.hostname에 routing.NewTable과 같은 문자, 길이, 소문자 CHECK를 둡니다. 지금 DDL 초안은 앞의 `/`만 확인합니다(S3-03 검토).
  - 증거: `make check` 통과, `make test-postgres` 통과(고정 PostgreSQL 17.11 이미지에서 시험 9개: 새 DB 적용과 재적용, 바뀐 마이그레이션과 모르는 버전 거부, 버전 불변과 정규화 바이트 해시 CHECK, 복합 외래 키의 사이트 분리, 정책당 진행 배포 하나, 완료 검증과 감사와 ACK 추가 전용, 호스트와 경로 CHECK가 routing.NewTable과 같은 판정)입니다. 드라이버와 방식은 ADR015입니다. 운영 역할 분리는 미실행입니다. 데이터 경로를 바꾸지 않아 통합 시험과 invariant-reviewer는 미실행입니다.
- [x] S3-06 사이트와 정책 및 버전 유스케이스와 같은 트랜잭션의 감사 기록 및 멱등키를 구현합니다.
  - 증거: `make check` 통과, `make test-postgres` 통과(storage 9개, control 7개)입니다. 사이트, 정책, 버전 생성이 변경과 감사 기록과 멱등키 기록을 한 트랜잭션에 커밋하고, 같은 키의 같은 요청은 최초 결과(만료된 예외가 든 버전도), 다른 요청은 409, 동시 중복 8건은 사이트 하나만 만들었습니다. 다른 사이트의 라우트는 404, 정책과 다른 사이트를 가리키는 내용은 422, 동시 버전 생성 10건은 1부터 10으로 번호가 붙었습니다. 잘못된 ID와 키는 DB에 닿지 않고, DB 오류는 SQLSTATE만, 충돌은 고정 문구만 내보냅니다. 역할 검사는 S3-07입니다. invariant-reviewer 위반 없음, 지적 5건을 반영했습니다. 통합 시험은 데이터 경로 변경이 없어 미실행입니다.
- [x] S3-07 OIDC Bearer 인증과 사이트 역할 및 problem+json 오류를 구현합니다. T23의 관리 API 부분입니다.
  - 증거: `make check` 통과, `make test-postgres` 통과(storage 9개, control 7개, api 3개)입니다. 서명 키가 다르거나 만료, 다른 audience와 issuer, subject 없음, JWT 아님, 토큰 없음은 모두 401 problem+json이고 아무것도 만들지 않았습니다. T23 관리 API 부분은 다른 사이트의 라우트를 자기 사이트 경로로, 다른 사이트의 정책 ID를 직접 넣어도 404이며 숨긴 사이트와 없는 사이트의 응답이 같습니다. viewer는 403, operator는 201입니다. 400, 409, 422 problem 응답에 DB 세부가 없습니다. 의존성은 ADR016입니다. invariant-reviewer 위반 없음, 지적 4건(위조 토큰의 키 재다운로드, 정책 존재 타이밍, 오류 문구의 값, NUL 입력의 500)을 반영하고 alg none, HS256, 만료 없음, 미래 nbf, 소문자 스킴, 중복 헤더 시험을 더했습니다. validation_errors의 필드 경로 세분화와 실제 IdP 연동은 미실행입니다.
- [x] S3-08 비동기 검증과 배포 생성 및 outbox와 진행 중 배포 단일 제약을 구현합니다. T24입니다.
  - 증거: `make check` 통과, `make test-postgres` 통과(storage 9개, control 13개, api 5개)입니다. 검증 요청은 queued와 outbox를 한 트랜잭션에 만들고, 작업자는 메시지 하나를 SKIP LOCKED로 잡아 정규화 해시, 현재 시각의 스키마와 의미, 실제 Coraza 컴파일을 확인하고 보고서와 그 정규화 해시를 저장합니다. 작업자 5개 동시 실행에서 한 번만 처리했고, 패닉한 실행은 아무 효과 없이 시도 횟수만 늘었으며 다음 실행이 완료했고, 10번 실패한 메시지는 internal_error로 끝났습니다(T24 작업자 재시작). 배포는 같은 키 재요청이 같은 배포, 진행 중 두 번째 배포는 409, 다른 사이트 노드와 다른 정책 버전과 미통과 검증은 422였습니다(T24 중복 배포). 보고서는 Coraza 모듈과 CRS 트리 해시를 기록합니다. 배포 진행(PREPARING 이후)은 S4입니다. invariant-reviewer 위반 없음, 지적 5건을 반영했습니다. 통합 시험은 데이터 경로 변경이 없어 미실행입니다.
- [x] S3-09 서명 커서 기반 보안 이벤트와 감사 기록 조회를 구현합니다.
  - 증거: `make check` 통과, `make test-postgres` 통과(storage 9개, control 17개, api 6개)입니다. 커서는 목록 종류, site_id, 기간, decision의 해시를 담아 HMAC-SHA256으로 서명하며 다른 사이트, 기간, 필터, 종류에서 쓰거나 고치면 400입니다. 최신순 키셋 페이지가 같은 시각 행까지 빠짐과 중복 없이 이어지고, 다른 사이트 이벤트와 스키마 밖 필드는 나오지 않습니다. 보안 이벤트는 viewer, 감사 기록은 operator이며 역할 없는 사이트는 404입니다. 기간은 7일, 보존은 이벤트 14일과 감사 180일입니다. 같은 커밋에서 Idempotency-Key 길이를 OpenAPI의 16~128로 맞췄습니다. invariant-reviewer 위반 없음, 지적 3건을 반영했습니다. 보안 이벤트 적재 경로는 아직 없어 미실행입니다.
- [x] S3-10 gatewhalectl의 validate, version, validation, deploy, rollback, events 명령과 종료 코드를 구현합니다.
  - 증거: `make check` 통과(종료 코드 대응, 토큰 미노출, 루프백 아닌 http 거부와 접두사 우회, 리다이렉트 미추종, --wait 폴링), `make test-postgres` 통과(storage 9개, control 18개, api 6개, cli 1개)입니다. cli 종단 시험은 실제 API와 DB와 검증 작업자로 버전 생성, 검증 --wait, 배포, 같은 키 재요청, 진행 중 두 번째 배포 409(종료 4), 이전 버전 없는 롤백 거부(종료 2), events --all을 확인했습니다. 서버 롤백은 같은 정책에서 SUCCEEDED였던 버전과 같은 내용의 통과 검증만 받고 같은 노드로 새 배포를 만듭니다. 배포 --wait 성공은 노드 에이전트(S4)가 없어 미실행입니다. invariant-reviewer 지적 2건(http 루프백 접두사 우회, 리다이렉트의 토큰 전달)을 반영했습니다.
  - 남은 일: docs/07 3절의 롤백 대상과 현재 프록시 세대의 호환성 확인은 노드 에이전트가 세대를 보고하는 S4에서 구현합니다.
- [x] S3-11 엔진의 정책 원자 교체와 T17 장시간 요청 시험을 작성합니다.
  - 증거: `make check` 통과(재적재 단위 시험: 잘못된 파일 거부, 진행 중 임대 유지, 드레인 중 재적재 대기 후 적용), 검토 반영 전 `make test-integration GW_MESSAGE_TIMEOUT=1s` 두 묶음 통과 117개, 실패 0개, 반영 후 s0 묶음 `RUN='TestS3T17|TestT01'` 통과입니다. 엔진은 SIGHUP에 정책 디렉터리를 다시 읽어 스냅샷을 원자 교체하며, 실패하면 활성 스냅샷을 유지하고 이전 스냅샷이 드레인 중이면 끝날 때까지 기다린 뒤 최신 파일로 적용합니다(docs/03). T17은 chunked 요청을 연 채 정책을 바꾸고 재적재해, 그 요청은 시작 정책 해시로 200 완료되고 새 요청은 새 해시이며 드레인 수가 1에서 0으로 돌아오는 것을 확인했습니다. 통합 시험은 정책 사본(GW_POLICY_DIR)을 읽기 전용으로 마운트합니다. invariant-reviewer 위반 없음, 지적 2건을 반영했습니다. 서명 번들 기반 활성화는 S4입니다.
- [x] S3-12 S3 시험 보고서를 작성하고 단계를 종료합니다.
  - 증거: reports/s3_test_report.md와 reports/s3의 두 묶음 증거 파일입니다. 최종 실행에서 `make check` 통과, `make test-postgres` 통과 40개, `make test-differential` 통과, `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과 118개, 실패 0개입니다. 이 작업에서 T22 통합 시험(만료를 사이에 둔 요청)을 더했습니다. versions.lock status를 s3_verified로 바꿨습니다. T23 노드 부분, 배포 진행, 서명 번들은 S4이며 사람 검토를 기다립니다.

## 8 S4 서명 번들과 다중 노드

통과 기준은 T18부터 T20와 T25 및 T29입니다.

- [x] S4-01 번들 매니페스트 형식과 서명 및 노드 측 검증 순서를 구현합니다. 경로 탐색과 심볼릭 링크를 거부합니다.
  - 증거: `make check` 통과(번들 왕복, 거부 사례 전체, 크기와 압축 폭탄과 파일 수와 거대 헤더 크기, tar 뒤 숨긴 바이트, 명령과 다른 사이트와 정책과 버전, 대소문자와 접두 충돌, 키 파일과 신뢰 디렉터리 권한), `go test -fuzz FuzzVerify -fuzztime 60s` 통과입니다. 서명 방식은 사용자 결정(Ed25519와 로컬 키 파일)이며 ADR017입니다. invariant-reviewer 지적 4건(압축 해제 한도 정수 넘침, tar 뒤 비영 바이트, 명령과 매니페스트 결합, 키 파일 권한)을 반영했습니다. 노드 디스크 배치와 컴파일과 자체 시험은 S4-03입니다.
- [x] S4-02 specs/node-protocol.md의 mTLS 노드 API를 구현합니다. desired, bundles, acks, heartbeat입니다.
  - 증거: `make check` 통과, `make test-postgres` 통과 44개 실패 0개입니다. 실제 TLS 1.3과 PostgreSQL로 클라이언트 인증서 없음과 다른 CA 인증서의 핸드셰이크 실패, 다른 노드 경로와 미등록 주체 403, 배달되지 않은 번들 404, 다른 노드 delivery ACK 404(T23 노드 부분), 같은 ACK 204와 다른 ACK 409, 명령과 다른 단계 409, active ACK의 node_policy_state 갱신, 늦거나 대체된 ACK의 무효과, 사이트를 섞은 delivery와 digest가 다른 번들의 DB 거부, heartbeat 기록을 확인했습니다. invariant-reviewer 지적 2건(오래된 ACK의 단계 역행, delivery의 번들과 배포 사이트 결합)을 반영했습니다. delivery가 있는 노드의 사이트 해제 방식은 S4-04에서 정합니다. 노드 에이전트 측 시험은 S4-03입니다.
- [x] S4-03 노드 에이전트의 수신, 검증, 준비, 활성화, ACK와 마지막 정상 정책 캐시를 구현합니다. T18과 T20입니다.
  - 추가 범위: 번들이 실제 policy_version_id를 전달하면 S1-06의 해시 유도 UUIDv8 값을 제거합니다(docs/06 3절).
  - 증거: `make check` 통과(에이전트 단위 시험 11개: T18 신뢰하지 않는 서명, digest 불일치, 다른 버전과 사이트, 다른 엔진과 프록시 세대를 prepare와 activate 모두 거부하고 활성 버전과 캐시 유지, T20 변조 번들, 신뢰 키 제거, 프록시 세대 변경, 기록 변조, 읽을 수 없는 기록에서 준비 안 됨, 새 활성화로 회복, 기한 초과, 컴파일 실패, 큰 번들, 낮은 generation과 오래된 활성화 거부, ACK 재기동 후 재전송, 캐시 권한, 엔진 정책 원천 플래그), `make test-postgres` 통과 45개 실패 0개(실제 mTLS 노드 API와 PostgreSQL에서 prepare, activate, node_policy_state, heartbeat 확인), 검토 반영 전 `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과 118개, 실패 0개, 건너뜀 31개입니다. 번들 정책의 이벤트는 실제 policy_version_id를 쓰고 유도 값은 development 로컬 정책에만 남겼습니다. production은 -policy-dir를 거부합니다. invariant-reviewer 지적 2건(복원 실패 뒤 캐시 번들 삭제와 준비 불가, 명령별 generation 부재)을 반영해 command에 generation을 더했습니다. 엔진 번들 모드의 실제 준비 상태와 두 노드 시험은 S4-06입니다.
- [x] S4-04 배포 작업자의 상태 전이와 generation 단조성 및 재시작 후 재개를 구현합니다.
  - 증거: `make check` 통과, `make test-postgres` 통과 56개 실패 0개입니다. 서명 번들이 사이트 프록시 세대와 버전으로 검증되고, 모든 준비 ACK와 정상 heartbeat 전에는 카나리가 없고 카나리에만 활성화 명령, 관측창과 준비 상태 뒤 확대, 전원 active 뒤 SUCCEEDED, 거부와 기한 초과와 정상이 아닌 카나리의 실패 사유, 실패 뒤 남은 명령 철회, 단일 노드 표시, 새 서비스 인스턴스의 재개와 동시 작업자 5개에서 전이 한 번, 동시 명령 발급 10개의 서로 다른 증가 generation, DB 트리거의 허용되지 않은 전이와 종료 배포 변경 거부를 확인했습니다. invariant-reviewer 지적 4건(실패 배포의 남은 명령, 카나리 관측 기한, 최소 정상 노드, CREATED 경합과 100개 고정 조회)을 반영했습니다. 트래픽 기반 카나리 기준은 S5-01로 이월했습니다. 실제 노드 에이전트와 함께 도는 두 노드 시험은 S4-06입니다. delivery가 있는 노드의 사이트 해제는 노드 관리 기능이 없어 아직 다루지 않습니다.
- [x] S4-05 새 배포 형태의 롤백과 부분 실패 표시를 구현합니다. T25입니다.
  - 증거: `make check` 통과, `make test-postgres` 통과 60개 실패 0개입니다. T25는 v1 성공 뒤 v2에서 카나리 active와 다른 노드 거부로 FAILED node_rejected, partially_applied, 노드별 단계와 사유와 실행 버전이 드러나고, v1 롤백 배포가 두 노드의 실제 v1 active ACK로 SUCCEEDED가 되며 원래 배포 기록이 남는 것을 확인했습니다. 진행 중 배포의 롤백은 정책 행 잠금 아래 같은 트랜잭션에서 원래 배포를 FAILED rollback_requested로 끝내고 남은 명령을 철회합니다. 배포와 롤백은 사이트의 현재 프록시 세대를 보고하지 않은 노드를 거부하며 heartbeat가 노드의 프록시 세대를 기록합니다(S3에서 이월한 롤백 호환성 확인). invariant-reviewer 지적 2건(늦은 활성화가 드러나지 않는 부분 표시, 갱신되지 않는 노드 프록시 세대)을 반영했습니다. 롤백과 작업자와 ACK의 동시 실행 시험은 미실행이며 잠금 순서 분석만 했습니다.
- [x] S4-06 두 노드 Compose 구성과 T19 관리 장애 및 T29 원본 직접 연결 시험을 작성합니다.
  - 증거: `make check` 통과, `make test-postgres` 통과 61개 실패 0개, `make test-multinode GW_MESSAGE_TIMEOUT=1s` 통과(시험 1개와 하위 3개), `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과 118개, 실패 0개, 건너뜀 31개(Envoy 헬스 체크 변경 뒤, 노드 게이트와 다중 노드 시험 보강 전)입니다. deploy/multinode는 PostgreSQL, 제어 서버와 mTLS 노드 API, 기록 원본, production 프로필 엔진과 Envoy로 된 데이터 노드 둘이며 자격 증명은 실행마다 만들고 서비스마다 자기 것만 받습니다. 서명 번들이 카나리를 거쳐 두 노드에 배포되고 이벤트가 실제 policy_version_id를 씁니다. T19는 제어 서버와 PostgreSQL을 멈춘 동안 두 노드가 정상 요청 전달과 공격 403 및 원본 미도달을 유지하고 엔진 A가 캐시로 재기동했습니다. T20은 노드 B 캐시를 비우고 재기동하자 Envoy가 엔진을 failed_active_hc로 보고 요청이 500으로 원본 미도달이었으며 새 배포로 회복했습니다. T29는 upstream 밖 다섯 네트워크의 탐침이 이름과 주소 모두 연결되지 않고 upstream 탐침만 연결됐습니다. 발견한 결함: Envoy가 트래픽 없는 비정상 엔진을 60초마다만 확인해 준비가 늦게 반영되어 확인 간격을 모든 상태에서 1초로 정했고, 정책이 없는 노드는 준비 상태가 될 수 없어 카나리 전 준비 조건에서 정책 0개 노드만 제외하도록 heartbeat의 활성 정책 수를 기록합니다(마이그레이션 0004). invariant-reviewer 지적 6건(정상 노드 조건 완화, T20과 T29와 사전 확인의 공허한 통과 가능성, testctl 설명, 비밀 공유)을 반영했습니다.
- [x] S4-07 S4 시험 보고서를 작성하고 단계를 종료합니다.
  - 증거: reports/s4_test_report.md와 reports/s4의 증거 파일 세 개입니다. 최종 실행에서 `make check` 통과, `make test-postgres` 통과 61개, `make test-differential` 통과, `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과 118개, 실패 0개, 건너뜀 31개, `make test-multinode GW_MESSAGE_TIMEOUT=1s` 통과입니다. versions.lock status를 s4_verified로 바꿨습니다. 트래픽 기반 카나리 기준은 S5-01이며 사람 검토를 기다립니다.

## 9 S5 운영 기능과 출시 검증

통과 기준은 전체 P0 및 P1 요구사항과 출시 조건입니다. 세부 작업은 S4 종료 시 다시 나눕니다.

- [x] S5-01a 12번 문서 2절의 메트릭과 3절의 경보 규칙을 구현합니다.
  - 증거: `make check` 통과(노출 형식, 누적 버킷, 라벨 이스케이프, 엔진 오류 분류, 0으로 미리 노출한 계수기, 진행 중 활성화 시각, 경보 규칙이 읽는 메트릭이 모두 노출되는지 확인하고 이름을 바꾸면 실패함을 확인), `make test-postgres` 통과 62개, `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과 119개, 실패 0개, 건너뜀 32개(실제 Envoy와 Coraza에서 허용과 차단 계수 증가, 지연 히스토그램, 활성 정책 수, 경로와 질의와 시험 ID 비노출), `make test-multinode GW_MESSAGE_TIMEOUT=1s` 통과입니다. 의존성 없이 Prometheus 텍스트 형식을 직접 씁니다(ADR018). 경보 규칙은 deploy/monitoring/gatewhale-alerts.yaml이며 실제 Prometheus 수집과 promtool 검사는 미실행입니다. invariant-reviewer 지적 5건(첫 사건이 증가로 잡히지 않는 계수기, 끝나지 않는 활성화, 제어 서버 수집 실패 경보, 일치하지 않은 식별자의 라벨, 제어 서버 메트릭의 DB 조회 빈도)을 반영했습니다.
- [x] S5-01b docs/05 7절의 카나리 트래픽 기준(최소 1000개 완료 요청, 검사 오류율, p95 지연, 정상 회귀 차단)을 배포 작업자의 카나리 판단에 연결합니다(S4-04에서 이월).
  - 증거: `make check` 통과(엔진 경로와 버전별 계수와 정리, 분위수 추정), `make test-postgres` 통과 75개(충분한 정상 트래픽에서 확대, 최소 요청 수 미달 대기, 오류율 조기 실패, 다른 노드 대비 지연 실패, 기한까지 트래픽 부족 실패, 재기동 시 관측 재시작과 기한 고정, 세 번 넘는 재기동 실패, 다른 버전 트래픽 제외, 관측 중 준비 아님 실패, 기준 끔 기록, heartbeat 계수 검증과 과다 항목 처리), `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과 119개, 실패 0개, 건너뜀 32개, `make test-multinode GW_MESSAGE_TIMEOUT=1s` 통과(카나리에 실제 요청을 보내 -canary-min-requests=50을 채워 두 번 배포)입니다. 노드는 heartbeat에 경로와 정책 버전별 누적 계수를 보내고 배포 작업자는 관측 시작 기준과의 차이로 판단하며 실패는 canary_failed입니다(마이그레이션 0005). 정상 회귀 요청 차단과 승인된 합성 요청은 S5-04로 넘겼습니다. invariant-reviewer 지적 5건(재기동 반복의 무기한 대기, 경로 단위 계수와 활성화 전 기준, 엔진 계수 정리, 기준 0의 통과 기록, 관측 중 준비 아님의 사유)을 반영했습니다.
- [x] S5-02 관리 UI 기술 선택 ADR과 골격을 만듭니다.
  - 증거: `make check` 통과(UI 정적 제공 시험: CSP와 보안 헤더, 설정 JSON, 디렉터리와 경로 탈출 거부, 캐시 정책), `make ui-install`과 `make ui-check` 통과(UI 시험 11개: RFC 7636 예시, 인가 요청과 코드 교환과 state 일회 사용, 위조 state와 다른 issuer와 http 엔드포인트 거부, API 클라이언트의 토큰과 리다이렉트와 401 처리, 콜백 코드의 즉시 제거, 타입 검사, 프로덕션 빌드)입니다. 사용자 결정은 React와 TypeScript와 Vite, Node 24 LTS, 브라우저 PKCE와 메모리 토큰입니다(ADR019). UI 시험은 이 장비의 지원하지 않는 Node v23.10.0에서 실행했고 Node 24 실행과 실제 IdP 로그인은 미실행입니다. invariant-reviewer 지적 3건(http 루프백 예외, 실패 시 주소창의 코드, 설치 스크립트 서술)을 반영했습니다.
- [x] S5-03a 화면이 쓰는 조회 API(사이트, 정책, 버전, 노드, 배포 목록과 조회)를 openapi 계약대로 구현합니다.
  - 증거: `make check` 통과, `make test-postgres` 통과 76개(사이트 목록의 역할 범위와 최신순 페이지, 호출자와 목록에 묶인 서명 커서, 숨긴 사이트의 정책과 버전과 노드와 배포의 404, 정책과 버전 조회, 노드의 다른 사이트 배정과 정책 숨김, viewer의 노드 조회 거부, 사이트의 배포 목록)입니다. openapi에 있던 조회 다섯 개와 GET /v1/nodes를 구현하고, 배포 화면용 GET /v1/deployments를 계약과 docs/07에 더했습니다. 노드 조회는 docs/07대로 설치 owner나 배정 사이트 operator만 합니다. 사이트 조회 응답에 계약의 created_at을 채웠습니다. invariant-reviewer는 위반 없음이었고 지적 2건(계약에 없는 403, 다른 사이트 policy_id 필터)을 반영해 403을 모든 작업의 계약과 docs/07에 적고 다른 사이트 정책은 404로 답합니다.
- [x] S5-03b 개요, 사이트, 정책, 이벤트, 배포, 노드, 감사 화면을 구현합니다.
  - 증거: `make check` 통과, `make ui-check` 통과(UI 시험 25개, 타입 검사, 빌드)입니다. docs/08 5절 시나리오를 모의 서버 응답으로 시험했습니다: 다른 사이트 ID의 사이트와 이벤트와 배포 화면 404 표시, 만료 세션의 401로 다시 로그인, 롤백의 409와 422, 예외 초안의 422와 409와 같은 내용 재전송, 부분 실패의 노드별 상태와 실제 실행 버전, 202 접수를 성공으로 표시하지 않음, 응답 없는 노드의 회색 표시, 빈 이벤트를 공격 없음으로 표시하지 않음, 이벤트를 바꾸면 새 초안(키 제거 시 실패함을 확인), 구조화 diff, UUID 경로만 받는 라우터입니다. 서버의 역할 검사는 서버 시험(S5-03a)이 증명하며 이 시험은 화면 반응만 봅니다. Node v23.10.0에서 실행했고 Node 24와 실제 IdP, 브라우저 수동 확인은 미실행입니다. invariant-reviewer 지적 7건(초안이 다른 이벤트의 규칙을 섞음, 재전송 본문, 개요의 노드 0개, 오래된 노드 판단, 배포 화면 필드, 메서드 기본값과 UTC 표시, 약한 시험)을 반영했습니다.
- [x] S5-04a 고정 CRS 회귀 시험을 go-ftw로 실제 Envoy와 엔진 경로에서 실행하고 결과를 분류합니다.
  - 증거: `make check` 통과(go-ftw 로그 형식과 production 거부, 어댑터의 규칙 ID 추적, 회귀 시험 트리 해시), `make test-crs GW_MESSAGE_TIMEOUT=1s` 실행(4987개 중 제외 770, 통과 3404, 실패 813, 결과 reports/s5/crs-regression.json), `make test-integration GW_MESSAGE_TIMEOUT=1s RUN=TestS5` 통과입니다. 실패 813개 중 786개는 GateWhale 입력 검증이나 프록시가 원본 전에 멈췄고, 원본에 전달된 27개는 Envoy가 지운 잘못된 Referer 16개, 프록시 정규화 6개, 설정하지 않은 CRS 선택 인자 길이 검사 4개, 정규화된 CR 헤더 1개로 분류했습니다. Referer는 16개 값 모두 원본이 받지 않고 유효한 Referer의 공격은 403이며 CR 헤더는 원본에 헤더를 끼워 넣지 않음을 통합 시험으로 확인했습니다. 원본 전달 실패 시험은 검토 목록과 비교해 새 항목이면 `make test-crs`가 실패합니다. 전체 `make test-integration GW_MESSAGE_TIMEOUT=1s`는 통과 122개, 실패 0개, 건너뜀 33개입니다(시험 보강 전 실행). invariant-reviewer는 위반 없음이었고 지적 4건(한 가지 Referer만 시험, CR 시험의 공허한 통과, 회귀 판정 없음, go-ftw 버전 미확인)을 반영했습니다. 다운로드는 사용자 허용이며 go-ftw v2.6.0을 고정하고(ADR020) CRS 회귀 시험 321개를 blob 해시로 확인해 넣었습니다. paranoia level 3과 4, 응답 규칙은 미실행입니다.
- [x] S5-04b 정상 회귀 집합(합성 요청, OQ06)을 만들고 실제 경로에서 모두 전달되는지 시험합니다.
  - 증거: `make check` 통과(집합 형식 시험), `make test-integration GW_MESSAGE_TIMEOUT=1s RUN=TestS5Normal` 통과입니다. internal/normalset의 합성 정상 요청 25개(검색과 페이지, 아포스트로피와 한국어, 이메일과 URL 값, JSON 생성과 수정과 중첩과 마크다운과 긴 글, 폼, 멀티파트 폼 필드)가 dev 루트 정책(PL1 차단)에서 HTTP/1.1과 h2c 모두 원본에 같은 본문으로 전달됨을 확인했습니다. 처음 넣은 파일 파트와 값 안의 단독 LF는 docs/04의 설계대로 거부되어 집합을 브라우저가 실제로 보내는 형태(필드만, CRLF)로 고쳤고 그 이유를 집합 설명에 적었습니다. 실제 서비스 트래픽 표본은 없어 합성 요청입니다(OQ06).
- [x] S5-04c 승인된 정상 요청을 차단하는 정책은 배포 전에 거부합니다(docs/05 7절의 정상 회귀 차단 시 즉시 중단, S5-01b에서 이월).
  - 증거: `make check` 통과(정책 normal_requests 의미 검사, 판정 함수의 차단과 탐지 전용 허용과 거부, 에이전트가 PL2 차단 정책을 self_test_failed로 거부하고 활성 버전 유지, 같은 요청의 탐지 전용 정책 활성화, 재기동 복원 시 재판정 없음), `make test-postgres` 통과 77개(검증이 PL2 차단 버전을 normal_request_blocked로 실패시키고 PL1 버전은 통과)입니다. 처음에는 내장 합성 집합을 노드 전체 스냅샷에 적용했으나, invariant-reviewer가 PL2 정책에서 정상 요청 일부가 차단되어 노드의 모든 배포와 재기동이 막히는 문제를 재현했고 사용자 결정으로 라우트별 승인 목록(정책의 선택 필드 normal_requests, 서명 번들로 전달)으로 바꿨습니다. 노드는 명령의 정책만 판정합니다. 합성 요청을 카나리에 보내는 장치는 v0.1에 두지 않습니다(docs/05 7절). `make test-multinode GW_MESSAGE_TIMEOUT=1s` 통과입니다. 재검토에서 openapi YAML 들여쓰기 오류를 찾아 고쳤고, 그동안 JSON만 보던 check-specs에 YAML 파싱을 더했습니다.
- [x] S5-05 11번 문서의 A부터 E 비교 성능 실험을 수행하고 보고서를 작성합니다.
  - 증거: GW_MESSAGE_TIMEOUT=1s make perf 종료 코드 0, 결과 109줄입니다. 축소 행렬은 A~E, 본문 0/1/16/256 KiB, 100/500 RPS, 3회 반복과 D 램프입니다. 1 KiB 500 RPS에서 A 대비 D의 p95 증가는 약 23 ms로 초기 목표 10 ms 이하를 충족하지 못했습니다. D 1 KiB는 800 RPS까지 무오류였습니다. 보고서는 reports/s5_performance_report.md이고 원시 결과는 reports/s5/perf-results.jsonl입니다.
- [x] S5-06 SBOM, 라이선스 고지, 보안 제보 경로, 릴리스 점검표를 갖춥니다.
  - 증거: `make check` 통과(SBOM 도구 시험: go list 해석과 교체 모듈 거부, npm 무결성 해시, 이미지 digest 요구, 검토 목록에 없는 구성 요소와 바뀐 라이선스 파일과 남은 항목 거부, 같은 입력의 같은 출력), `make sbom`과 `make notices-check` 통과(구성 요소 39개)입니다. `make vulncheck`(govulncheck v1.8.0)는 종료 코드 3으로, 도달 가능한 취약점 42개가 나왔습니다. 표준 라이브러리 go1.26.0이 34개, golang.org/x/net v0.58.0이 5개, google.golang.org/grpc v1.82.0이 3개이며 결과는 reports/s5/govulncheck-s5-06.txt이고 S5-06b에서 해소합니다. 사용자 결정은 Apache-2.0 라이선스(LICENSE, NOTICE, THIRD_PARTY_NOTICES), GitHub 비공개 취약점 제보(SECURITY.md, README), govulncheck 다운로드입니다(ADR021). 릴리스 점검표는 docs/release_checklist.md입니다. 컨테이너 이미지 검사와 npm audit은 미실행이며 저장소의 비공개 제보 설정은 소유자가 켜야 합니다.
- [x] S5-06b govulncheck가 찾은 도달 가능한 취약점을 Go 도구 체인과 모듈의 고정 버전 갱신으로 해소하고 전체 시험을 다시 실행합니다.
  - 증거: Go 도구 체인 go1.26.0에서 go1.26.9로(모듈 go 지시어 1.25.0에서 1.26.0으로), golang.org/x/net v0.58.0에서 v0.60.0으로, google.golang.org/grpc v1.82.0에서 v1.83.2로 올렸고 x/sync, x/sys, x/text, genproto rpc가 전이 갱신되었습니다. `make vulncheck` 통과(No vulnerabilities found), `make check` 통과입니다. 새 go vet이 시험 3곳의 map 인자 %q를 지적해 %v로 고쳤습니다. `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과 123개, 실패 0개, 건너뜀 34개입니다. `make test-postgres` 통과 77개, `make test-multinode GW_MESSAGE_TIMEOUT=1s`와 `make test-differential`과 `make ui-check`(25개)도 통과입니다. `make test-crs GW_MESSAGE_TIMEOUT=1s`는 통과 3404, 실패 813, 원본 전달 27로 S5-04a와 같고 새 전달은 없습니다. `make notices-check` 통과이며 THIRD_PARTY_NOTICES를 갱신했습니다. invariant-reviewer는 위반 없음입니다(grpc 서버 설정과 기본값 비교, :authority 없는 스트림 거부는 Envoy가 보내므로 무관, 표준 라이브러리 파서가 엄격해져도 거부만 늘어남).
- [x] S5-07 전체 필수 시험 보고서와 출시 판정을 작성합니다.
  - 증거: reports/s5_test_report.md입니다. S5-06b 의존성으로 `make check`, `make test-integration GW_MESSAGE_TIMEOUT=1s`(통과 123, 실패 0, 건너뜀 34), `make test-postgres`(통과 77), `make test-multinode GW_MESSAGE_TIMEOUT=1s`, `make test-differential`, `make test-crs GW_MESSAGE_TIMEOUT=1s`(새 원본 전달 없음), `make ui-check`, `make vulncheck`를 다시 실행해 모두 통과했습니다. 필수 시험 32개 중 통과 30, 부분 2(T26 수집기 장애, T28 라우트 재작성 시도), 실패 0입니다. 판정은 v0.1 출시 보류이며 이유는 NF01 미충족과 기준 환경 미측정, 1시간 지속 부하 미실행, T26과 T28 부분, NF03부터 NF05 미측정, 실제 IdP와 이미지 검사 미확인입니다. versions.lock status는 s4_verified로 둡니다. 다음 단계는 사람이 정합니다.

## 10 S6 축소 범위 출시

S5 판정(reports/s5_test_report.md)은 v0.1 출시 보류였습니다. 사람 검토 결과 지원 범위를 줄여 출시합니다(2026-10-16). 사용자 결정은 다음과 같습니다.

- 기준 환경은 같은 장비의 컨테이너 제한으로 근사합니다. 데이터 노드(엔진과 Envoy)는 CPU 4개와 메모리 4 GiB에 고정하고, 부하 발생기와 원본은 나머지 CPU에 고정합니다.
- CRS는 PL1만 지원합니다.
- OIDC는 로컬 IdP로 실제 로그인을 실연합니다.
- 컨테이너 이미지는 검사 도구를 도입해 검사합니다.

통과 기준은 다음과 같습니다.

- 필수 시험 T01부터 T32가 모두 통과합니다. 부분 통과는 인정하지 않습니다.
- 지원 범위(본문 크기, 처리율, PL1, 메시지 예산)가 근사 기준 환경의 측정으로 정해집니다. 그 범위 안에서 NF01부터 NF05를 측정합니다.
- 지원 범위 안의 1시간 지속 부하가 통과합니다.
- docs/release_checklist.md의 모든 항목에 결과나 기한 있는 예외가 있습니다.

지원 범위 밖의 입력은 거부하거나 문서에 지원하지 않는다고 적습니다. 측정하지 않은 구간을 지원한다고 쓰지 않습니다.

- [x] S6-01 지원 범위 축소 ADR022를 쓰고 PL2를 운영 경로에서 거부합니다.
  - ADR022에는 PL1만 지원한다는 결정을 적습니다. 지원 셀을 고르는 규칙도 미리 적습니다. 근사 기준 환경에서 오류율이 0.1% 미만이고 A 대비 p95 증가가 10 ms 이하인 측정 셀을 지원 셀로 하고, 그 셀 처리율의 70%를 공개 용량으로 합니다.
  - 관리 API 검증과 production 엔진은 paranoia_level 2를 거부합니다. 개발 프로필의 실험 경로(go-ftw, 성능 구성 E)는 유지합니다.
  - 계약(specs), 예제, 문서(docs/01 4절, docs/02, docs/05)를 같은 커밋에서 맞춥니다.
  - 증거: `make check` 통과입니다. 정책 범위 검사, production 엔진의 PL2 컴파일 거부와 development 허용, CLI 거부, 범위 검사 팩토리를 쓰는 에이전트의 PL2 번들 compile_failed와 활성 버전 유지, 캐시된 PL2 번들 복원 거부와 준비 아님을 시험합니다.
  - 증거: `make test-postgres` 통과 78개입니다. PL2 버전 생성 422, PL1에서 막히는 승인 요청 normal_request_blocked, DB에 직접 넣은 이전 PL2 버전의 재검증 outside_support_scope, 예전에 통과한 검증으로 만든 배포 422를 확인합니다. `make test-multinode GW_MESSAGE_TIMEOUT=1s`도 통과입니다.
  - 증거: invariant-reviewer는 위반 없음이었습니다. 지적 3건(이전 검증으로 배포와 롤백, 에이전트 수준 시험 부재, 건너뛴 검사 표시)을 반영했습니다. 롤백 대상이 PL2인 경우의 시험은 미실행입니다.
  - 증거: `make test-integration GW_MESSAGE_TIMEOUT=1s` 전체 실행 4회는 매번 서로 다른 시험 1~3개가 실패했습니다. 다른 프로젝트 컨테이너로 부하 평균이 13~19였고, 실패는 모두 실패 차단 응답이었습니다(엔진 헬스 체크 0.5 s 초과로 인한 500 no_healthy_upstream, T17의 408 idle timeout). 실패한 시험을 따로 다시 실행하면 T17을 빼고 모두 통과했고, T17은 따로 3회 통과한 뒤 한 번 더 408로 실패했습니다. 의도적으로 멈추는 요청이 재시도로 두 번 보내지던 시험 결함은 별도 커밋으로 고쳤습니다. 이 작업은 development 프로필 경로를 바꾸지 않습니다.
- [x] S6-02 성능 하네스를 근사 기준 환경으로 바꾸고 지원 범위 후보를 측정합니다.
  - 엔진과 Envoy는 cpuset으로 CPU 4개에 묶고 합계 메모리를 4 GiB로 제한합니다. 부하 발생기와 원본은 다른 CPU에 묶습니다.
  - 메시지 예산은 기본 200 ms에 본문 크기 비례 연장(ADR012)을 씁니다. 1 s로 바꾸면 그 사실과 이유를 기록합니다.
  - 구성 A와 D, 본문 0, 1, 2, 4, 8, 16 KiB, 처리율 단계 증가를 3회 반복합니다.
  - 결과는 reports/s6_performance_report.md에 씁니다.
  - 증거: `make perf-reference`(기본 메시지 예산 200 ms, Envoy와 엔진 cpuset 0-3과 합계 4 GiB, 원본 4-5, 부하 발생기 컨테이너 6-9) 종료 코드 0, 결과 120줄입니다. ADR022 규칙의 후보는 0 B 800 RPS(측정 최고), 1 KiB 200 RPS, 2 KiB 50 RPS이고 4 KiB 이상은 지원 셀이 없습니다. 0 B 800 RPS는 반복 1에서 오류 3.4%였으나 중앙값 규칙으로 지원이라 S6-03의 판단 대상으로 남겼습니다. `make check`와 envelope 규칙 시험이 통과했습니다. 보고서는 reports/s6_performance_report.md이고 원시 결과는 reports/s6입니다.
- [x] S6-03 측정 결과에 ADR022 규칙을 적용해 지원 범위를 확정합니다.
  - 정책의 본문 상한 최댓값, 기본값, 공개 용량을 정합니다.
  - NF01과 NF02는 지원 범위 안의 목표로 다시 적습니다. ADR022, docs/02, docs/04, specs, 예제, 시험을 같이 바꿉니다.
  - 상한을 낮추면 기존 정책 버전이 어떻게 되는지(거부 또는 이전)도 정합니다.
  - 확정 범위는 사람이 확인한 뒤 다음 작업으로 넘어갑니다.
  - 증거: ADR022 규칙을 바꾸지 않고 적용했습니다. 정책 본문 상한의 지원 최댓값은 2048바이트이고, 공개 용량은 GET 560 RPS, 1 KiB JSON 140 RPS, 2 KiB JSON 35 RPS입니다. 폼과 멀티파트의 처리율은 미측정입니다. 0 B 800 RPS 셀은 중앙값으로만 통과해, 세 반복 모두 통과한 280 RPS를 쓸지는 사람 확인 대상입니다. PL2와 같은 운영 경로가 큰 본문 상한을 거부하고, 예제는 2048로 바꿨습니다(예제 해시는 Python 정렬 직렬화로 같은 값임을 확인). `make check` 통과, `make test-postgres` 통과 78개, `make test-multinode GW_MESSAGE_TIMEOUT=1s` 통과입니다. 통합 시험은 development 프로필 경로가 바뀌지 않아 미실행입니다. invariant-reviewer는 코드 위반이 없었고, 문서 지적 2건(폼 처리율을 측정값처럼 쓴 점, 0 B 셀 주의 누락)과 보고서 문장 1건을 반영했습니다.
- [x] S6-04 메모리 상한에서 신규 검사를 제한합니다(NF03).
  - 엔진이 컨테이너 메모리 한도나 플래그로 GOMEMLIMIT과 신규 검사 거부 임계(한도의 80% 전)를 정합니다. 임계를 넘으면 새 검사를 503 overloaded로 실패 차단합니다.
  - 4 GiB 제한 컨테이너에서 최대 상한 본문을 몰아 보내 메모리가 한도 전에서 멈추고 원본에 전달되지 않음을 통합 시험으로 확인합니다.
  - 증거: `make check` 통과입니다. 메모리 게이트의 거절과 회수, cgroup 사용량, 서버의 503 overloaded와 원본 미전달, production 한도 요구와 작은 한도 우선, 경보 규칙의 메트릭 노출을 시험합니다.
  - 증거: `make test-memory` 3회 통과입니다(256 MiB, 슬롯 4개, 소프트 한도 끔, GOGC=200, 200 KiB 240건). 임계 192 MiB에서 52/36/13건을 거절했고, 엔진 메모리 최고치는 206/213/219 MiB였으며, 같은 엔진 프로세스가 끝까지 살아 있었고, 거절된 요청은 원본에 도달하지 않았습니다.
  - 증거: `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과 123개, 실패 0개, 건너뜀 36개이고 `make test-multinode GW_MESSAGE_TIMEOUT=1s`도 통과입니다. production 엔진은 1 GiB 한도로 게이트를 켰습니다.
  - 증거: invariant-reviewer가 첫 시험 중 엔진이 OOM으로 재기동했는데도 통과한 결함을 찾았습니다. 측정을 cgroup 사용량까지 넓히고, 임계 위 회수를 더하고, 시험이 엔진이 한가해질 때까지 기다린 뒤 같은 프로세스인지 확인하게 고쳤습니다. 그 첫 결과는 버렸습니다. 작은 한도 우선과 GOMEMLIMIT 경고도 반영했습니다(ADR023).
- [x] S6-05 T26을 완성합니다.
  - v0.1의 이벤트 수집 경로는 엔진의 로컬 이벤트 출력이고, 외부 수집기 연동은 지원 범위 밖이라고 문서에 적습니다.
  - 실제 엔진으로 출력 장애(쓰기 실패와 멈춤)를 일으킵니다. 그 동안 요청 판정이 계속되고 gatewhale_event_dropped_total이 사유별로 늘며 차단 이벤트가 먼저 보존됨을 통합 시험으로 확인합니다.
  - 증거: `make test-events` 통과입니다. 출력 쓰기 실패(/dev/full)에서 모든 요청이 기대한 판정(정상 200 전달, 차단 403 미전달)을 받았고 220건이 write_error로 세어졌습니다. 출력 정지(대기열 50)에서는 50건이 대기열에 남고 정상 이벤트 190건이 queue_full_pass, 차단 이벤트 20건을 위해 정상 이벤트 20건이 evicted_pass가 되었으며 queue_full_priority는 0입니다. 메트릭 값이 디버그 상태와 같았고 엔진은 재기동하지 않았습니다.
  - 증거: `make check` 통과입니다. 멈춘 출력이 가져간 이벤트를 포기 시 output_stalled로 세는지, 출력 파일 소유자 전용과 심볼릭 링크 거부, 정지 플래그의 production 거부와 대기열 값 검증을 시험합니다. `make test-integration GW_MESSAGE_TIMEOUT=1s`는 통과 123개, 실패 0개, 건너뜀 38개입니다.
  - 증거: 범위는 엔진 이벤트 출력의 실패와 정지입니다. 외부 수집기와 security_events 적재는 v0.1 범위 밖이라고 docs/06에 적었습니다. 멈춘 엔진의 종료 시간 상한은 코드로만 확인했고 통합 시험은 미실행입니다. invariant-reviewer는 위반 없음이었고, 지적 4건(출력이 가져간 이벤트의 미집계 손실, 과장된 문구, 항상 통과하던 메트릭 확인, 출력 파일 권한과 링크)을 반영했습니다.
- [x] S6-06 T28을 완성합니다.
  - 검사 뒤 라우트를 바꾸려는 요청을 실제 Envoy로 보냅니다. 대상은 다음과 같습니다.
    - x-envoy-original-path, x-forwarded-host, x-forwarded-prefix 같은 재작성 관련 헤더입니다.
    - 포트와 대소문자가 다른 :authority와 Host입니다.
    - 점 세그먼트, 중복 슬래시, 퍼센트 인코딩된 슬래시와 세미콜론 같은 경로 정규화 차이입니다.
  - 엔진이 판정한 사이트와 라우트가 원본이 받은 경로와 일치하거나 요청이 거부됨을 확인합니다.
  - 증거: 탐침에서 X-Original-URL, X-Rewrite-URL, X-Forwarded-Prefix, X-Forwarded-Host, X-Original-Host, X-HTTP-Method-Override가 개발 Envoy를 지나 원본까지 전달됨을 확인했습니다. invariant-reviewer는 Forwarded도 전달됨을 찾았습니다. 그래서 엔진이 재지정 헤더 17개와 경로 매개변수(;, %3B)를 헤더 단계에서 모든 모드로 400 거부합니다(ADR024).
  - 증거: `make test-integration GW_MESSAGE_TIMEOUT=1s RUN=TestS6T28`가 s0와 s1에서 통과했고, 전체 `make test-integration GW_MESSAGE_TIMEOUT=1s`는 통과 133개, 실패 0개, 건너뜀 38개입니다. 헤더 17개가 두 라우트에서 400과 원본 미도달이었습니다. 경로 매개변수는 거부되거나 Envoy가 정규화했고, 정규화된 경우에도 판정 라우트와 원본 경로가 일치했습니다. 정규화 경로 9가지도 판정 라우트와 원본 경로가 일치했습니다. Host 대소문자와 포트 변형은 같은 사이트와 원본 호스트였고, 끝 점과 미등록 Host는 421이었습니다. `make check` 통과이며 대조군을 포함합니다.
  - 증거: _method 같은 질의와 본문 재지정, 대소문자를 구분하지 않거나 여러 번 디코딩하는 원본은 범위 밖이라고 ADR024와 docs/04에 적었습니다. CRS 회귀 재분류는 미실행이며 S6-12에서 합니다. invariant-reviewer 지적 5건(Forwarded 누락, 과장된 문구, 원본 해석 전제, 시험의 nil과 421과 호스트 확인, 가용성 영향)을 반영했습니다.
- [x] S6-07 NF04와 NF05를 측정합니다.
  - 두 노드 구성에서 활성화 ACK 시간과 이미 캐시된 버전으로 롤백할 때의 ACK 시간을 각각 20회 이상 기록합니다.
  - 분포와 60초 목표 대비 결과를 보고합니다.
  - 증거: `make test-ack-times` 통과입니다(새 버전 배포 20회, 캐시된 버전 롤백 20회, 노드 2개). activate 명령부터 active ACK까지 활성화는 p50 1.41 s, p95 1.94 s, 최대 2.00 s였고, 롤백은 p50 1.34 s, p95 1.95 s, 최대 1.99 s였습니다. 모두 60 s 목표 안이며 보고서는 reports/s6_performance_report.md, 원시 결과는 reports/s6/ack-times.json입니다.
  - 증거: 처음 실행에서 정상 롤백의 카나리가 3.75 ms 대 2.39 ms로 1.2배 지연 기준에 걸려 실패했습니다. 절대 차이 5 ms 조건을 더하고 docs/05를 고쳤습니다. 2.5 ms 차이는 통과하고 큰 차이는 실패하는 시험을 넣었습니다. `make test-postgres` 통과 79개, `make test-multinode GW_MESSAGE_TIMEOUT=1s` 통과, `make check` 통과입니다. 다중 장비와 많은 노드는 미측정입니다.
- [x] S6-08 로컬 IdP로 관리 로그인을 실연합니다.
  - IdP 선택과 고정 이미지 digest를 ADR로 남깁니다. 다운로드는 그때 버전과 크기를 사용자에게 확인받습니다.
  - Compose에 IdP를 추가합니다.
  - 다음을 통합 시험으로 확인합니다.
    - 실제 토큰으로 관리 API와 CLI가 동작합니다.
    - 다른 audience, 만료, 다른 issuer의 토큰은 거부됩니다.
    - UI의 PKCE 흐름(인가 요청, 로그인, 코드 교환, 메모리 토큰)이 동작합니다.
  - 브라우저 화면의 수동 확인은 사람 점검 항목으로 남깁니다.
  - 증거: 사용자 허용으로 Dex v2.46.0을 digest로 고정했습니다(ADR025). `make test-idp`가 통과했습니다.
    - 실제 Dex 토큰으로 API에서 사이트와 정책을 만들고, gatewhalectl로 버전을 생성하고 검증했습니다.
    - 401 거부 경우는 한 가지만 다르게 만들었습니다: 토큰 없음, 다른 audience, 다른 발급자(두 번째 제어 서버), 다른 서명 키, 위조 클레임, 만료(유효 시 200 확인).
    - UI 인가 코드와 PKCE 흐름을 HTTP 수준에서 확인했습니다: 발견 문서의 발급자 일치와 https, Dex 로그인 양식, code와 state, 검증값 교환, UI 출처에 대한 CORS 허용, 받은 토큰으로 API 호출입니다.
  - 증거: UI와 제어 서버의 https 발급자 규칙은 완화하지 않았습니다. Dex에 실행마다 만든 임시 CA로 HTTPS를 주고, 제어 서버에 `-oidc-ca-file`(지정 CA만 신뢰, TLS 1.2 이상)을 더했으며 단위 시험이 있습니다. `make check` 통과입니다.
  - 증거: 실제 브라우저 확인, 다른 IdP 호환, 토큰 갱신과 로그아웃은 미실행입니다. invariant-reviewer는 제품 코드 위반이 없었고, 지적(다른 발급자 경우 미분리, 발견 단계 누락, Dex CORS 미설정, 만료 대조군, 루트의 빌드 산출물)을 반영했습니다.
- [x] S6-09 컨테이너 이미지 취약점 검사를 도입합니다.
  - 검사 도구와 버전을 ADR로 고정합니다. 다운로드는 그때 사용자에게 확인받습니다.
  - `make imagescan`이 Envoy와 PostgreSQL 이미지와 GateWhale 이미지를 검사합니다.
  - 고칠 수 있는 취약점은 고정 digest를 패치 버전으로 바꿔 해소하고, 남는 항목은 영향과 만료일을 적은 예외로 기록합니다.
  - 증거: 사용자 허용으로 Trivy v0.76.1을 체크섬 고정으로 설치했습니다(ADR026). `make imagescan`은 종료 코드 0입니다.
    - GateWhale 엔진과 제어 서버의 CVE-2026-111943(HIGH)은 Go 도구 체인을 go1.26.10으로 올려 0건이 되었습니다. `make vulncheck`도 없음입니다.
    - PostgreSQL 17-alpine의 수정 가능한 HIGH/CRITICAL 35건은 같은 17.11의 갱신 이미지(sha256:eee6c6e1…, 사용자 허용)로 바꿔 해소했습니다. 남은 gosu의 표준 라이브러리 26건은 도달 불가 설명과 2027-01-31 만료로 예외 처리했습니다.
    - Envoy는 수정판 없는 MEDIUM과 LOW뿐입니다.
    - 예외 파일 없이 검사하면 실패하고 이전 이미지도 실패해, 기준이 공허하지 않음을 확인했습니다.
  - 증거: 바뀐 도구 체인과 이미지로 다시 실행했습니다. `make check` 통과, `make notices-check` 통과(THIRD_PARTY_NOTICES 갱신), `make test-postgres` 통과 79개, `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과 133개·실패 0개·건너뜀 38개, `make test-multinode GW_MESSAGE_TIMEOUT=1s` 통과, `make test-idp` 통과입니다. 이미지 서명 검증은 미실행입니다.
- [x] S6-10 지원 범위 안에서 1시간 지속 부하를 실행합니다.
  - 근사 기준 환경에서 공개 용량으로 정상 요청에 공격 요청 일부를 섞습니다.
  - 중간에 정책 활성화를 한 번 합니다.
  - 다음을 확인합니다. 오류율, 지연 추이, 메모리와 고루틴이 늘지 않는지, 활성 정책 참조와 슬롯이 기준으로 돌아오는지, 원본 미도달입니다.
  - 증거: `make test-soak`를 실행했습니다(1 KiB JSON 133 RPS와 공격 7 RPS, 60분, 30분째 정책 교체, 근사 기준 노드). 미리 정한 기준 10개 가운데 9개가 통과했습니다.
    - 통과: 정상 오류율 0.085%(NF02), 원본 공격 미도달, p95 10.3→9.1 ms, 메모리 76→75 MiB, 유휴 복귀, 고루틴 27→27, 재기동 없음, 정책 교체 1회입니다.
    - 실패: 공격 403이 25187/25200이었습니다. 13건은 첫 2분의 과부하 503(실패 차단, 원본 미도달)입니다.
    - 재측정 여부는 S6-12의 출시 판정에서 정합니다. 보고서는 reports/s6_performance_report.md, 원시 결과는 reports/s6/soak입니다.
  - 증거: 다른 프로젝트 컨테이너 13개를 사용자 지시로 멈췄습니다. 시범 실행에서 시험 장치 결함 4건(메트릭 라벨 grep, 유휴 기준, 고루틴 기준 시점, JSON에 들어간 따옴표)과 시작 시 준비 요청의 실패 중단을 찾아 고쳤습니다. `make check` 통과이며 판정 도구와 loadgen 구간 집계의 단위 시험을 포함합니다.
- [x] S6-11 v0.1.0 릴리스 문서를 준비합니다.
  - 릴리스 노트에 지원 범위, 알려진 제한, 측정값과 측정 환경을 적습니다.
  - 버전 문자열을 정합니다.
  - docs/release_checklist.md를 복사해 reports/release_v0.1.0_checklist.md를 채웁니다.
  - README의 문서 상태를 갱신합니다.
  - 태그와 GitHub 릴리스 게시는 사용자가 합니다.
  - 증거: 릴리스 노트 docs/releases/v0.1.0.md(지원 범위, 공개 용량과 측정 조건, 호환성에 영향을 주는 변경, 고정 구성 요소, 알려진 제한)와 채운 점검표 reports/release_v0.1.0_checklist.md를 썼습니다. README의 문서 상태를 갱신했습니다. 버전 문자열은 buildinfo.Version 0.1.0이고, 엔진과 제어 서버의 `-version`과 gatewhalectl의 `--version`이 출력합니다(단위 시험 있음). 이미지는 모두 digest로 고정되어 null 값이 없고, 시험 compose의 공개 포트는 루프백뿐임을 확인했습니다. `make check` 통과입니다. 태그와 GitHub 릴리스 게시는 사용자가 합니다.
- [x] S6-12 전체 필수 시험을 200 ms 기본 메시지 예산으로 다시 실행하고 S6 보고서와 출시 판정을 작성합니다.
  - 200 ms에서 안정적이지 않으면 B-01처럼 기록하고, 사용한 값과 이유를 판정에 반영합니다.
  - 통과하면 deploy/versions.lock.yaml의 status를 s6_verified로 바꿉니다.
  - 증거: reports/s6_test_report.md입니다. 기본 200 ms 예산으로 다음을 실행해 모두 통과했습니다.
    - check, notices-check, sbom, vulncheck, ui-check
    - test-postgres(79), test-differential, test-integration(133 통과, 실패 0, 재시도 0), test-multinode, test-idp, test-events, test-memory
    - test-crs(통과 3393, 원본 전달 26, 새 전달 없음)
  - 증거: imagescan이 go-jose CVE-2026-116587을 찾아 v4.1.6으로 올렸고(별도 커밋), 관련 묶음을 다시 실행해 통과했습니다. 필수 시험 32개 전부 통과, 지원 범위 안 NF01부터 NF08 충족입니다.
  - 증거: 판정은 v0.1.0 조건부 출시 가능입니다. 사람이 정할 것은 지속 부하 공격 403 기준 실패의 수용 여부, 브라우저 수동 점검, 비공개 제보 설정, 0 B 공개 용량입니다. versions.lock status는 s4_verified로 둡니다.

S6 검토(2026-10-29) 뒤 사용자 결정에 따른 조치입니다.

- [x] S6-13 본문 없는 GET의 공개 용량을 세 반복 모두 통과한 셀 기준인 280 RPS로 정합니다.
  - 증거: docs/02, ADR022, docs/releases/v0.1.0.md를 280 RPS로 바꾸고 결정의 근거(400 RPS 셀의 70%, 560 RPS는 한 반복 오류 3.4%)를 적었습니다. 코드 변경은 없습니다.
- [x] S6-14 조용한 호스트에서 1시간 지속 부하를 다시 측정하고 S6 판정을 갱신합니다.
  - 증거: `make test-soak`(종료 코드 0, 2026-10-29T12:39Z부터 13:40Z) 기준 10개 모두 통과. 정상 오류 9/478800(0.0019%), 공격 25200건 모두 403, 원본 미도달, p95 11.1→10.7 ms, 메모리 69→73 MiB, 고루틴 27→27. reports/s6/soak-rerun, reports/s6_performance_report.md S6-14 절. s6_test_report, 릴리스 노트, 점검표를 갱신하고 versions.lock status를 s6_verified로 올렸습니다. 남은 출시 조건은 브라우저 UI 로그인과 GitHub 비공개 제보 설정 확인입니다.
- [x] S6-15 실제 브라우저로 UI 로그인을 사람이 확인하고 결과를 기록합니다.
  - 증거: 로컬 Dex(토큰 수명 30분), 제어 서버, ui/dist를 tests/idp/out/manual에 띄웠고 Dex 발견 문서, /ui/config.json, 비밀번호 방식 토큰의 sub를 확인했습니다. 사용자가 Chrome 156.0.8078.73에서 로그인이 문제없다고 보고했습니다. 화면별 쓰기 동작은 미실행입니다. 남은 출시 조건은 GitHub 비공개 제보 설정 확인입니다.

## 11 S7 관리 콘솔 디자인 적용

사용자가 디자인 시안 중 V1 다크 관제실과 F4-a 로고를 골랐습니다(2026-10-29). 시안의 화면 요소 가운데 현재 관리 API로 보여줄 수 있는 것은 S7-01에서 적용하고, 계약이나 노드 프로토콜을 바꿔야 하는 것은 아래 작업으로 남깁니다. 시안의 수치는 샘플이며 화면은 API가 주지 않는 값을 지어내지 않습니다.

- [x] S7-01 V1 다크 관제실 테마와 F4-a 로고를 관리 UI의 일곱 화면에 적용합니다.
  - 범위: 색과 상태 표시 토큰, 아이콘 레일 내비게이션, 패널과 표, 상태 배지(기호와 글자를 함께), 개요의 노드 타일과 사이트별 최근 이벤트, 정책 버전 이력의 버전별 실행 노드 수(사이트 operator만, 응답 없는 노드는 따로 셈), 배포 상태 단계 표시입니다. CSP(style-src 'self')를 지키도록 스타일은 styles.css에만 둡니다.
  - 증거: `make check` 통과, `make ui-check` 통과(UI 시험 30개, 타입 검사, 빌드)입니다. 새 시험 5개는 배포 단계 표시(실패한 배포는 단계를 주장하지 않음), 탐지 전용 차단 대상의 허용 표시, 버전별 실행 노드 수(응답 없는 노드는 따로 셈), operator 역할이 없을 때 수를 숨김, 개요의 응답 없는 노드 타일과 빈 이벤트 안내입니다. 기존 시험 25개는 바꾸지 않고 통과했습니다. Node v23.10.0에서 실행했고 Node 24와 브라우저 확인은 미실행입니다(S7-07). invariant-reviewer 지적 3건(사이트 없이 노드를 조회하면 viewer에게 403 대신 빈 목록이 와서 "실행 노드 없음"으로 잘못 보임, 응답 없는 노드를 실행 수에 셈, 준비 안 됨의 기호 범례)을 반영했습니다.
- [x] S7-02 개요에 요청, 차단, 검사 오류, 검사 미완료 수와 시간대별 추이 및 판정 비율을 보여줍니다(ADR027, B-03 결정).
  - [x] S7-02a 엔진이 라우트와 정책 버전별 blocked, would_block, refused, incomplete 누적 계수를 heartbeat traffic에 싣고 제어 서버가 검증해 node_traffic에 저장합니다.
    - 증거: `make check` 통과, `make test-postgres` 통과(heartbeat 결과 계수 저장, 합 초과와 음수와 int64 넘침 거부, 마이그레이션 0006), `make test-integration` 통과(133 통과, 실패 0, 건너뜀 38, T14의 원본 미전달 시간 초과 재시도 1회)입니다. 판정 계수 시험은 Validate를 통과하는 실제 형태의 판정(서명 차단, 탐지 전용 차단 대상, 탐지 전용 한도 거부, 엔진 오류, 클라이언트 취소)으로 겹침 없음을 확인합니다. 통합 시험은 invariant-reviewer 지적 반영(검증의 단계별 뺄셈, 시험 판정 형태, 배포 순서 문서) 전의 엔진 코드로 실행했고, 반영은 제어 서버 검증과 시험과 문서만 바꿨습니다.
  - [x] S7-02b 제어 서버가 heartbeat 차이를 사이트, 라우트, 1분 구간별 합계로 8일 보존하고 GET /v1/sites/{site_id}/traffic으로 제공합니다.
    - 증거: `make check` 통과, `make test-postgres` 통과(82)입니다. 새 시험은 첫 보고의 전체 반영, 같은 기동의 차이, 재기동, 배정되지 않은 사이트의 라우트 제외, 결과 계수가 요청보다 빨리 는 차이, bigint 경계 계수에서도 준비 상태 유지, viewer 조회와 합계와 시간 및 분 구간, 기간 정렬, 기간과 보존 위반 422, 잘못된 bucket 400, 보지 못하는 사이트 404, 기록 없는 사이트의 null, 보존 지난 행 삭제입니다. invariant-reviewer 지적 4건(차이 불변조건 위반의 500과 준비 상태 롤백, bigint 넘침, 버린 계수의 다시 세기, 부분 구간)을 반영했고 다시 세기는 ADR027에 한계로 적었습니다. savepoint 실패 경로 자체를 일으키는 시험은 없습니다. 데이터 경로 변경이 없어 통합 시험은 미실행입니다.
  - [x] S7-02c 개요 화면에 합계, 시간대별 막대, 판정 비율, 마지막 기록 시각을 보여줍니다.
    - 증거: `make check` 통과, `make ui-check` 통과(UI 시험 32개)입니다. 새 시험은 합계 타일과 시간 막대(기록 없는 22개 시간을 점선으로)와 판정 비율의 나머지, 정각에 맞춘 24시간 요청 기간, 사이트 기록 없음과 기간 기록 없음에서 0을 보이지 않음입니다. invariant-reviewer 지적 5건(기간 밖 기록만 있을 때의 0 표시, 25개 구간과 24시간 라벨 불일치, 막대 색의 글자 범례, 엔진 오류 설명, 고정된 기간)을 반영했습니다. Node 24와 브라우저 확인은 미실행입니다(S7-07).
- [x] S7-03 개요와 이벤트 화면에 이벤트 수집 지연, 이벤트 손실 계수, 마지막 수신 시각을 보여줍니다(docs/08 3절, ADR028, B-03 결정).
  - [x] S7-03a 엔진이 이벤트 큐의 사유별 손실 계수와 대기 수를 heartbeat events에 싣고 제어 서버가 검증해 노드별 마지막 보고를 저장합니다.
    - 증거: `make check` 통과, `make test-postgres` 통과(83), `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과(133 통과, 실패 0, 건너뜀 38, 메시지 시간 초과 재시도 0)입니다. 새 시험은 큐 보고의 대기 수와 사유별 손실 및 엔진 사유와 프로토콜 사유의 일치, heartbeat events의 저장과 교체, events 없는 heartbeat의 보고 삭제, 모르는 사유(빈 키 포함)의 heartbeat 수락과 보고 삭제, boot_id 없음과 음수 거부입니다. invariant-reviewer는 위반 없음이었고 지적 3건(보고 저장 실패의 heartbeat 실패, 모르는 사유의 준비 상태 손실, 되돌리기의 DB 복원)과 제안 2건(출력이 가져간 이벤트의 대기 수 포함, output_stalled 설명)을 반영했습니다. 통합 시험은 반영 전 코드로 실행했고, 반영은 제어 서버 검증과 저장, 대기 수 계산, 시험과 문서를 바꿨습니다. 에이전트의 events 전송 단위 시험과 savepoint 실패 경로 시험은 없습니다.
  - [x] S7-03b GET /v1/sites/{site_id}/event-collection이 마지막 수신 시각, 수집 지연, 배정 노드의 손실 계수 합계를 줍니다.
    - 증거: `make check` 통과, `make test-postgres` 통과(84)입니다. 새 시험은 기록 없는 사이트의 null(0이 아님), 가장 최근 수신 이벤트의 수신 시각과 지연, 보고한 노드와 보고하지 않은 노드의 수, 사유별 합계와 int64 상한 포화, 다른 사이트 이벤트와 노드 제외, 두 사이트를 맡은 노드의 양쪽 합산, 응답에 노드 ID 없음, 저장된 모르는 사유를 보고 없음으로 읽음, 역할 없는 사이트와 잘못된 ID의 404입니다. invariant-reviewer는 위반 없음이었고 지적 2건(두 조회 사이 heartbeat로 보고 노드 수와 합계가 어긋남, 여러 사이트를 맡은 노드의 수 설명)과 제안 3건(확인 시각을 DB 시계로, 같은 수신 시각의 정렬, 읽을 때 사유 확인)을 반영했습니다. 데이터 경로 변경이 없어 통합 시험은 미실행입니다.
  - [x] S7-03c 개요와 이벤트 화면에 수집 상태를 보여주고, 수신 기록이나 손실 보고가 없으면 0이나 정상으로 표시하지 않습니다.
    - 증거: `make check` 통과, `make ui-check` 통과(UI 시험 40개)입니다. 새 시험 8개는 수신 기록과 손실 보고가 없을 때 0 대신 안내, 사유별 손실과 지연과 대기 수와 오래된 보고, 모든 노드가 새로 보고했을 때만 손실 0건을 정상으로 표시, 일부 미보고나 오래된 보고에서 정상 배지 없음, 배정 노드 없음과 마지막 수신 경과, 개요와 빈 이벤트 목록 아래의 수집 상태, 음수와 1초 미만 지연 문구입니다. 다른 사이트 화면 시험은 수집 상태의 404 경고를 하나 더 셉니다. invariant-reviewer 지적 3건(미보고·오래된 보고에서 손실 0건을 정상으로 표시, 운영 중 출력 정지가 손실 수에 없음, docs/08의 중복 문장과 시계 설명)과 제안 3건(1초 미만 음수 지연, 마지막 수신 경과, 보고 노드가 없을 때의 문구)을 반영했습니다. Node v23.10.0에서 실행했고 Node 24와 브라우저 확인은 미실행입니다(S7-07).
- [x] S7-04 노드 화면에 자원(rss_bytes, active_jobs, queue_depth)과 번들 digest 및 불일치 원인을 보여주고 노드를 골라 상세를 엽니다.
  - 미구현 사유: heartbeat에 이 필드가 있지만 GET /v1/nodes 응답 계약에 없습니다(S7-04a 검토에서 엔진이 세 값을 늘 0으로 보낸다는 것을 확인했습니다). 준비 검사 항목별 결과(서명, 컴파일, 활성)는 노드 프로토콜에도 없습니다. openapi와 node-protocol 변경이 필요합니다.
  - 결정(2026-10-31): 노드 프로토콜은 바꾸지 않습니다. 준비 검사의 실패 원인은 rejected ACK의 reason_code(invalid_signature, compile_failed, self_test_failed, incompatible_generation, deadline_exceeded)로 보여주고, 성공한 검사 항목별 기록은 프로토콜에 없으므로 화면에서 지어내지 않습니다.
  - [x] S7-04a 제어 서버가 heartbeat의 자원 값과 노드가 보고한 active 버전 목록을 노드별 마지막 보고로 저장합니다.
    - 증거: `make check` 통과, `make test-postgres` 통과(85), `make test-integration GW_MESSAGE_TIMEOUT=1s` 통과(133 통과, 실패 0, 건너뜀 38, 메시지 시간 초과 재시도 0)입니다. 엔진은 이 작업 전까지 active_jobs, queue_depth, rss_bytes를 늘 0으로 보냈고, 이제 검사 슬롯의 실행과 대기 수 및 메모리 상한이 재는 메모리를 보냅니다. 메모리 0은 측정 없음으로 저장합니다. 새 시험은 에이전트 heartbeat의 자원과 events 전송, 보고의 저장과 교체, 거부된 heartbeat의 보고 유지, 측정 없음의 null 저장, 트리거로 저장을 실패시켜도 준비 상태와 이벤트 보고와 트래픽 계수가 기록됨입니다. invariant-reviewer 지적 3건(엔진이 자원을 채우지 않음, 0009 되돌리기의 DB 복원, 저장 실패 경로 시험)과 제안(오류 감싸기, 표시 전용 명시)을 반영했고 재검토에서 남은 문제는 기록뿐이었습니다. main.go의 자원 연결은 단위 시험이 없고, 통합 시험은 heartbeat의 rss_bytes 값을 확인하지 않습니다.
  - [x] S7-04b GET /v1/nodes가 자원, 보고 버전, ACK 기준 active 버전의 bundle digest, 정책별 최근 배포 목표와 단계 및 거부 사유를 줍니다.
    - 증거: `make check` 통과, `make test-postgres` 통과(85)입니다. 시험은 보고와 배포가 없을 때 null과 빈 목록, 자원과 보고 버전과 ACK digest, 이 노드를 대상으로 한 최근 배포(이전 성공 배포가 아닌 새 거부 행)의 목표와 단계와 거부 사유, 정책에 속하지 않은 보고 버전 제외, 다른 사이트 operator에게 그 사이트의 정책과 버전과 배포가 보이지 않음, 측정 없음 자원의 null입니다. invariant-reviewer는 누출 없음이었고 지적 2건(노드별 배포 행 조회의 색인 없음, 공유 노드 자원의 다른 사이트 부하 설명)과 제안(보고 버전을 정책 버전으로 확인, 최근 배포 문구, 시험 오류 확인)을 반영해 마이그레이션 0010 색인을 더했습니다. 노드마다 하위 조회를 하는 구조는 그대로이며(페이지 최대 200개) 응답의 OpenAPI 스키마 검증 시험은 없습니다. 데이터 경로 변경이 없어 통합 시험은 미실행입니다.
  - [x] S7-04c 노드 화면에서 노드를 골라 자원, 정책별 desired와 active와 보고 버전, 불일치 원인을 보여줍니다.
    - 증거: `make check` 통과, `make ui-check` 통과(UI 시험 43개)입니다. 새 시험 3개는 정책 상태 이름(일치, 배포 기록 없음, 거부 사유와 모르는 사유와 사유 없음, 적용 중, 멈춘 배포가 닿지 않은 노드의 이전 버전 유지, 멈춘 배포의 부분 적용, 성공 기록과 단계 차이, 버전과 digest 불일치, ACK 이후 보고 대기, digest 기록 없음, 엔진 보고 없음, 응답 없는 노드의 마지막 상태), 상세 열기와 자원과 거부 원인과 digest, 측정하지 않은 자원과 응답 없는 노드와 정책 기록 없음입니다. invariant-reviewer 지적 7건(응답 없는 노드 행의 현재 상태 표시, ACK 직후의 거짓 불일치, 닿지 않은 노드의 실패 표시, digest 기록 없는 일치, 성공 상태의 실패 문구, 부분 적용의 일치, 느슨한 상태 타입)과 제안(거부 사유 문구, 불일치 종류, 목록 열 이름, 사라진 노드 안내)을 반영했습니다. Node v23.10.0에서 실행했고 Node 24와 브라우저 확인은 미실행입니다(S7-07).
- [x] S7-05 배포 화면에 확대 단계별 노드 묶음과 노드별 준비 및 활성 ACK 시각 기록을 보여줍니다.
  - 미구현 사유: 배포 응답은 노드별 현재 phase와 updated_at만 주고 단계 구분과 ACK 이력이 없습니다. 확대 일시정지는 API에 동작이 없습니다.
  - 결정(2026-11-01): 저장소에 이미 있는 명령(node_deliveries)과 추가 전용 ACK(node_acks)로 이력을 만들고, 단계는 작업자 규칙(노드 ID 순 첫 노드가 카나리)과 같은 값을 서버가 줍니다. 확대 일시정지는 배포 상태 기계를 바꾸는 새 동작이라 이 작업에 넣지 않고 화면에도 버튼을 두지 않습니다.
  - [x] S7-05a GET /v1/deployments/{id}가 노드마다 단계(canary, rollout)와 명령 및 ACK 시각 이력을 줍니다.
    - 증거: `make check` 통과, `make test-postgres` 통과(86)입니다. 새 시험은 세 노드 배포의 노드 ID 순 카나리와 나머지 확대 단계, 카나리의 준비 명령과 ACK 및 응답 없는 활성 명령(세대 증가, 기한), 확대 노드의 준비 이력, 거부 ACK 사유의 이력 보존, 목록의 단계와 이력 없음, API 응답 JSON에서 목록의 history 키 없음과 단건의 빈 history입니다. invariant-reviewer는 보안 위반 없음이었고 지적 3건(업그레이드 직후 멱등 재응답의 빈 단계, 두 조회 사이 ACK로 단계와 이력이 어긋남, JSON 계약 시험 없음)과 제안(ACK 조인의 노드 조건)을 반영해 단건 조회를 REPEATABLE READ 한 스냅샷으로 읽습니다. 롤백 배포와 단일 노드 배포의 단계 시험은 없습니다. 데이터 경로 변경이 없어 통합 시험은 미실행입니다.
  - [x] S7-05b 배포 화면에 단계별 노드 묶음과 노드별 준비 및 활성 ACK 시각 기록을 보여줍니다.
    - 증거: `make check` 통과, `make ui-check` 통과(UI 시험 46개)입니다. 새 시험 3개는 카나리와 확대 묶음과 명령 및 ACK 시각, ACK 대기와 받은 ACK, 기한 지남(ACK 표시 없음)과 끝난 배포의 명령 철회와 기한 후 ACK의 미반영과 사유 없는 거부와 보내지 않은 명령, 거부 사유와 재발송 횟수, 단일 노드 배포의 카나리 효과 없음입니다. invariant-reviewer 지적 5건(기한 후 ACK의 정상 표시, 끝난 배포 명령의 대기와 기한 지남 표시, 단일 노드 문구, 브라우저 시계 판단 미기재, 갱신 없음)과 제안(사유 없는 거부, 단계 미상 묶음, 명령 설명 보완, 부정 단언)을 반영했습니다. 확대 일시정지는 구현하지 않았습니다(결정). Node v23.10.0에서 실행했고 Node 24와 브라우저 확인은 미실행입니다(S7-07).
- [x] S7-06 시안의 IBM Plex Sans KR과 IBM Plex Mono 글꼴을 자체 호스팅합니다.
  - 미구현 사유: 글꼴 파일은 새 의존성이며 라이선스 고지(OFL)와 ADR이 필요합니다. CSP의 font-src도 바꿔야 합니다. 그때까지 시스템 글꼴을 씁니다.
  - 결정(2026-11-01): 사용자가 공식 IBM/plex 릴리스의 ibm-plex-sans-kr.zip(@ibm/plex-sans-kr@1.1.0, 73,268,731바이트)과 ibm-plex-mono.zip(@ibm/plex-mono@2.5.0, 6,940,652바이트) 다운로드를 승인했습니다(ADR029).
  - 증거: Mono 압축 파일은 릴리스가 공개한 SHA-256과 일치했고, Sans KR은 공개 체크섬이 없어 받은 파일의 SHA-256을 ADR029와 deploy/versions.lock.yaml에 기록했습니다. `make check` 통과, `make ui-check` 통과, `make notices-check` 통과입니다. 빌드 결과에 WOFF2 여섯 개가 내용 해시 이름의 자산으로 나오고(인라인 없음), UI 서버 시험이 CSP의 font-src 'self'를 확인하며, SBOM 도구 시험이 글꼴 파일 해시가 파일의 추가, 변경, 삭제를 잡는지 확인합니다. UI 서버 시험은 WOFF2의 font/woff2 형식도 확인하고, `make check`의 TestVendoredFontsMatchTheLock이 넣은 글꼴과 잠금을 비교합니다. 첫 `make check`에서 이 작업과 무관한 TestSlotsBoundWorkAndWaiters가 한 번 실패했고, 단독으로 5회와 `make check` 재실행에서 통과했습니다. invariant-reviewer 지적 4건(빌드가 남긴 실행 파일, 잠금 비교가 make check에 없고 출처까지 닿지 않음, ADR의 해시 위치와 시험 문구, 쓰지 않는 굵기 700)과 제안(WOFF2 형식 지정, 인라인 금지, 소문자 purl, 글꼴 디렉터리의 다른 파일 거부, 문구, 릴리스 점검표)을 반영했고 ADR029에 파일별 해시를 적었습니다. 글꼴이 실제 브라우저에서 적용되는지는 미확인입니다(S7-07).
- [x] S7-07 새 디자인을 실제 브라우저에서 사람이 확인합니다(좁은 화면, 키보드 이동, 대비 포함).
  - 확인 주체: 로그인은 사용자가 Chrome에서 확인했습니다(2026-11-02). 나머지는 사용자 지시로 Claude Code가 데스크톱 앱의 내장 브라우저에서 확인했으며(2026-12-20) 사람이 항목별로 확인한 것은 아닙니다.
  - 방법: 내장 브라우저가 시험용 Dex의 CA를 신뢰하지 않아 로그인 단계는 거치지 않았습니다. 같은 소스를 Vite 개발 서버로 띄우고 실제 로컬 관리 API에 연결했습니다. 글꼴은 제어 서버가 CSP와 함께 제공하는 /ui/에서 확인했습니다. 트래픽, 자원, 이벤트는 합성 값입니다.
  - 찾아 고친 문제 3건: 버전 화면에서 긴 작성자 ID와 해시가 줄바꿈되지 않아 360px에서 페이지가 155px 넘침, 개요 노드 타일의 목록 기본 들여쓰기와 넘치는 배지, 입력란 테두리 대비 1.83:1(수정 후 최소 3.74:1)입니다.
  - 증거: 수정 후 열한 종류 화면의 13개 주소를 320px, 360px, 1280px에서 열어 페이지 가로 넘침과 잘린 글자가 없었습니다(넓은 표는 표 안에서 스크롤합니다). 글자 대비는 최소 5.06:1입니다. 개요와 노드 화면에서 Tab 순서, 포커스 테두리, Enter 이동과 노드 상세 열기를 확인했습니다. 글꼴 여섯 개가 모두 같은 출처에서 적재됐습니다. `make check` 통과, `make ui-check` 통과(UI 시험 46개, Node v23.10.0)입니다.
  - 미실행: Safari와 Firefox, 실제 휴대 기기, 화면 낭독기, 나머지 화면의 실제 Tab 이동, 쓰기 동작, Node 24입니다.
- [x] S7-08 S7을 포함해 v0.1.0 출시 검증을 다시 실행합니다.
  - 증거: reports/s7_release_reverification.md입니다. 첫 실행에서 vulncheck(도달 가능 6건)와 imagescan이 실패해 go1.26.12, x/net v0.64.0, Envoy v1.39.6, PostgreSQL 17.12로 올렸습니다(이미지 다운로드와 만료 예외 8건은 사용자 허용, ADR026 갱신).
  - 증거: 새 버전과 기본 200 ms 예산에서 check, ui-check, notices-check, sbom, vulncheck, imagescan, test-idp, test-postgres(86), test-differential, test-integration(통과 133, 실패 0, 재시도 1), test-multinode, test-events, test-memory, test-crs(새 전달 없음), test-ack-times, test-soak(기준 10개)가 모두 통과했습니다. invariant-reviewer는 버전 변경에서 불변조건 위반을 찾지 못했고, 잠금 파일의 검증 기록과 문서의 이전 버전 지적을 반영했습니다.
  - 미실행: perf-reference 재측정, Node 24, linux/amd64입니다. 남은 출시 조건이던 GitHub 비공개 제보 설정은 2026-12-22에 사용자 승인으로 켜고 API 조회로 확인했습니다. 판정은 v0.1.0 출시 가능입니다.
  - 출시: 2026-12-22에 사용자 요청으로 태그 v0.1.0(ce06316)과 GitHub 릴리스를 게시했습니다(https://github.com/polynomeer/gatewhale/releases/tag/v0.1.0). 태그 커밋에서 `make vulncheck`, `make imagescan`, `make sbom`, `make notices-check`, `make ui-check`가 통과했습니다. 이미지 예외 34건은 2027-01-31에 만료됩니다.
- [x] S7-09 로고를 T1으로 바꾸고 브라우저 탭 아이콘을 추가합니다.
  - 결정(2026-12-22): 사용자가 새 로고 시안 중 T1(둥근 사각형 문을 가로지르는 고래, 하늘색과 주황색 어긋남)을 골랐습니다. F4-a 로고를 대체합니다.
  - 증거: `make check` 통과, `make ui-check` 통과(UI 시험 46개, Node v23.10.0)입니다. UI 서버 시험이 SVG의 image/svg+xml 형식을 확인합니다(nosniff에서는 형식이 틀리면 아이콘이 표시되지 않습니다). 빌드 결과를 실제 UI 서버 코드로 띄워 내장 브라우저의 로그인 전 화면에서 1000px과 360px 폭, 로고 색, 아이콘 적재, CSP 콘솔 오류 없음을 확인했습니다.
  - 미실행: 로그인 후 화면, Safari와 Firefox, Node 24, 비슷한 상표 조사입니다.

## 12 차단 기록

자동 실행 중 멈춘 이유와 필요한 결정을 기록합니다. 해결되면 결정 내용과 날짜를 남기고 항목을 닫습니다.

### B-01 통합 시험이 200 ms 메시지 예산에서 안정적으로 통과하지 않음 (닫힘)

- 날짜: 2026-10-14
- 작업: S2-04 (이후 S2 작업 전체의 통합 검증에 영향)
- 원인: 이 개발 장비에서 무관한 컨테이너로 부하 평균이 18~30인 동안, 검사 비용이 거의 없는 표식 검사기의 평범한 GET도 0~4%가 Envoy ext_proc 200 ms 메시지 예산을 넘겨 504가 됩니다. 실패가 몰려 와서 원본 미전달을 확인한 뒤의 한 번 재시도로도 묶음이 통과하지 않습니다. 모든 실패는 per-message timeout 504이고 원본 수신은 0이어서 보안 불변조건 위반은 아닙니다. Envoy request_attributes는 원인이 아님을 A/B로 확인했습니다.
- 필요한 결정(아래 중 하나 이상):
  1. 통합 시험 동안 무관한 고부하 컨테이너를 멈추고 다시 실행합니다.
  2. 개발과 시험 스택의 ext_proc message_timeout을 환경 변수로 올릴 수 있게 하고(예: 1초), 문서 기본값 200 ms는 S2-05 결정까지 유지합니다. 예산 초과 시험은 그 값에 맞춰 큰 본문을 씁니다.
  3. S2-05(메시지 예산과 본문 상한 결정)를 앞당깁니다.
- 결정(2026-10-15): 2번입니다. 개발 스택의 Envoy 설정을 `make dev-up`이 `GW_MESSAGE_TIMEOUT`(기본 0.200s)으로 렌더링하고, 통합 시험 하네스가 같은 값을 받아 예산 초과 시험의 본문 크기를 맞춥니다. 문서 기본값 200 ms와 저장소의 envoy.yaml은 S2-05 결정까지 그대로입니다. 부하가 큰 장비에서는 `make test-integration GW_MESSAGE_TIMEOUT=1s`로 실행하고 보고서에 사용한 값을 적습니다.

### B-02 S6-09 이미지 검사 도구 다운로드 승인 대기 (닫힘)

- 날짜: 2026-10-24
- 작업: S6-09
- 원인: 컨테이너 이미지 취약점 검사에는 Trivy 실행 파일과 취약점 DB를 새로 내려받아야 합니다. 다운로드마다 사용자의 명시적 승인이 필요한데, 버전 선택에 대한 답이 아직 없습니다.
  - 실행 파일은 GitHub aquasecurity/trivy 릴리스에서 받고 checksums.txt로 확인합니다. 후보는 둘입니다.
    - v0.76.1 trivy_0.76.1_macOS-ARM64.tar.gz(47.5 MiB, 2026-10-21 공개): eMudhra 중간 CA 키 유출 대응 보안 릴리스입니다. 권장합니다.
    - v0.75.0 trivy_0.75.0_macOS-ARM64.tar.gz(46.7 MiB, 2026-10-01 공개)
  - 취약점 DB는 ghcr.io/aquasecurity/trivy-db:2(약 129 MiB)이며 첫 검사 때 받습니다.
  - Trivy 공지에 따르면 이 CA 대응은 Go 1.27.3(CVE-2026-111943)에 들어 있습니다. GateWhale은 go1.26.9를 고정하고 OIDC 발급자 연결에 시스템 루트를 쓰므로 영향 여부를 S6-09에서 vulncheck로 다시 확인해야 합니다.
- 필요한 결정(아래 중 하나):
  1. v0.76.1 다운로드를 허용합니다.
  2. v0.75.0 다운로드를 허용합니다.
  3. 다운로드 없이 이미지 검사를 운영자 점검 항목으로 남기고 S6-10으로 넘어갑니다. 이 경우 Go CA 대응 확인은 govulncheck만으로 합니다.
- 결정(2026-10-24): 1번입니다. Trivy v0.76.1 다운로드를 허용했고, 검사 결과에 따라 새 PostgreSQL 이미지 다운로드도 허용했습니다(ADR026).

### B-03 S7-02 개요 지표의 데이터 출처 결정 대기 (닫힘)

- 날짜: 2026-10-30
- 작업: S7-02 (S7-03도 같은 결정에 의존)
- 원인: 개요에 요청, 차단, 검사 오류, 검사 미완료 수와 시간대별 추이를 보여주려면 관리 API가 그 값을 줘야 합니다. 지금 제어 서버가 가진 값은 heartbeat의 traffic 계수(node_traffic)뿐입니다. 이 값은 노드, 라우트, 정책 버전별 엔진 기동 이후 누적 requests, engine_errors, 지연 분포이며 최신 한 벌만 저장합니다. 판정별(차단, 허용, 탐지 전용 차단 대상) 수와 검사 미완료 수는 엔진 메트릭(gatewhale_requests_total의 decision 라벨, gatewhale_inspection_incomplete_total)에만 있습니다. 시간대별 추이를 위한 이력도 없습니다. 어느 출처를 쓸지에 따라 노드 프로토콜, 저장소, 배포 구성이 달라지므로 사람의 결정이 필요합니다.
- 필요한 결정(아래 중 하나):
  1. heartbeat traffic에 판정별 계수와 검사 미완료 계수를 더하고, 제어 서버가 1분 단위 차이를 PostgreSQL에 보존 기간을 두고 쌓아 사이트별 요약 API(예: GET /v1/sites/{site_id}/traffic)로 줍니다. 새 의존성은 없습니다. node-protocol, openapi, 마이그레이션, 에이전트 변경과 ADR이 필요하며 몇 개 커밋으로 나눕니다. heartbeat는 비동기이므로 데이터 경로의 동기 호출은 생기지 않습니다. 권장합니다.
  2. 운영자가 둔 Prometheus가 엔진 /metrics를 수집하고 제어 서버가 그 조회 결과를 중계합니다. 새 외부 구성 요소와 연결 설정, 접근 통제가 필요하며 ADR과 배포 문서를 바꿉니다.
  3. 지금 있는 node_traffic만으로 엔진 기동 이후 요청 수와 엔진 오류 수를 보여주고, 판정별 수와 추이는 미구현으로 둡니다. 계약 변경이 가장 작지만 S7-02를 다 채우지 못합니다.
- 결정(2026-10-30): 1번입니다. heartbeat traffic에 판정별 계수를 더하고 제어 서버가 1분 차이를 쌓아 사이트별 요약 API로 줍니다(ADR027). S7-02를 S7-02a부터 S7-02c로 나눕니다.
