# ADR013 정책 JSON Schema 검증 라이브러리

상태는 채택입니다. 작성일은 2026년 10월 15일이며 작성자는 polynomeer와 Claude Code입니다. S3-01에서 정한 새 의존성입니다.

## 해결할 문제

docs/05 2절은 외부 정책을 specs/policy.schema.json으로 검증한 뒤 의미 검증을 하라고 정합니다. 스키마는 draft 2020-12이고 uuid와 date-time 형식을 씁니다. 지금까지 엔진의 policy.Parse는 스키마와 같은 규칙을 Go 코드로 다시 쓴 것이라 두 정의가 어긋날 수 있었습니다. 관리 API, gatewhalectl validate, 엔진이 같은 스키마 파일로 같은 판정을 내려야 합니다.

## 검토한 대안

| 대안 | 정확성 | 비용 |
|---|---|---|
| github.com/santhosh-tekuri/jsonschema/v6 v6.0.3 | draft 2020-12와 형식 단언을 지원하고 공식 JSON-Schema-Test-Suite로 시험합니다. 원격 참조는 기본으로 내려받지 않고 로더를 바꿀 수 있습니다 | 새 모듈 하나이며 golang.org/x/text 외 의존성이 없습니다. Apache-2.0입니다 |
| github.com/kaptinlin/jsonschema v0.4.6 | Coraza가 이미 간접 의존합니다. 0.x 버전이고 이 저장소에서 적합성 근거를 따로 확인해야 합니다 | 새 다운로드가 없습니다 |
| Go 코드로 스키마 규칙을 계속 재작성 | 스키마와 코드가 어긋날 수 있고 그 차이를 시험으로 찾기 어렵습니다 | 의존성이 없습니다 |

## 결정과 근거

santhosh-tekuri/jsonschema/v6 v6.0.3(2026년 6월 28일 공개)을 씁니다. 형식 단언을 항상 켜고, 원격 URL과 파일을 읽지 않는 로더를 지정해 검증 중 외부 접근이 없게 합니다. 스키마는 specs/policy.schema.json의 정확한 사본을 internal/policy에 넣어 바이너리에 포함하며, 두 파일이 바이트 단위로 같은지 시험합니다. 엔진의 정책 적재도 같은 검증을 거치므로 이 모듈은 엔진 바이너리에 들어가지만 요청 경로가 아니라 정책 적재 시에만 실행됩니다.

## 검증과 영향

- 실행함: 정책 단위 시험과 T32 거부 사례, 예제 정책 적재, 스키마 사본 일치 시험입니다. 결과는 S3-01 증거 줄에 있습니다.
- go.sum에 모듈 체크섬이 기록됩니다. deploy/versions.lock.yaml은 런타임 구성 요소만 기록하므로 바꾸지 않습니다.

## 되돌리기와 후속 작업

라이브러리를 바꾸면 같은 시험이 통과해야 합니다. 스키마 draft를 바꾸면 이 ADR을 갱신합니다.
