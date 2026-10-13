# GateWhale 기술 근거와 참고자료

공식 자료 확인일은 2026년 10월 3일입니다. 아래 자료는 사용 기능의 동작을 확인하는 근거이며 GateWhale의 성능과 보안 효과를 검증한 결과는 아닙니다. 정책 기본값과 API 및 DB와 운영 수치는 GateWhale의 제안 설계입니다. latest 문서 내용은 실제 구현에서 고정할 버전과 다를 수 있습니다.

## 1 공식 자료

| ID | 자료 | 문서에서 사용한 근거 |
|---|---|---|
| S01 | Envoy External Processing Filter API입니다 | 동기 처리, 오류 처리, 메시지 응답 기한, 관찰 모드의 구분입니다 |
| S02 | Envoy Processing Mode API입니다 | BUFFERED와 BUFFERED_PARTIAL의 차이입니다 |
| S03 | OWASP Coraza Quick Start입니다 | WAF 인스턴스와 요청 트랜잭션 및 검사 단계 개념입니다 |
| S04 | Coraza v3 types API입니다 | 본문 쓰기와 검사 함수의 반환값 및 무본문 요청 처리입니다 |
| S05 | Envoy Default Header Validator API입니다 | 경로 구분자와 HTTP 길이 해석의 보안 설정입니다 |
| S06 | CRS Anomaly Scoring입니다 | 요청 이상 점수와 기본 임계값 5입니다 |
| S07 | CRS False Positives and Tuning입니다 | 원본 규칙 수정 없이 범위를 좁힌 제외를 작성하는 원칙입니다 |
| S08 | CRS Testing과 go-ftw 저장소입니다 | 규칙 회귀 도구와 시험 운영 방식입니다 |
| S09 | Coraza Body Processing입니다 | 본문 파서와 콘텐츠 처리의 구분입니다 |

S01 https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/http/ext_proc/v3/ext_proc.proto

S02 https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/http/ext_proc/v3/processing_mode.proto

S03 https://www.coraza.io/docs/tutorials/quick-start/

S04 https://pkg.go.dev/github.com/corazawaf/coraza/v3/types

S05 https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/http/header_validators/envoy_default/v3/header_validator.proto

S06 https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/

S07 https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/

S08 https://coreruleset.org/docs/6-development/6-5-testing-the-rule-set/

S08 https://github.com/coreruleset/go-ftw

S09 https://www.coraza.io/docs/reference/body-processing/

## 2 해석 주의사항

Envoy의 오류 상태 코드는 버전과 오류 종류 및 설정에 따라 달라질 수 있으므로 내부 오류를 무조건 503이라고 가정하지 않습니다. 보안 불변조건은 원본 전달 금지이며 정확한 외부 응답은 고정 버전 시험 결과로 문서화합니다.

Coraza의 소개 예제와 공개 타입 문서가 표현하는 API 모양이 다를 수 있습니다. 코드 작성 시에는 고정한 모듈의 실제 타입과 컴파일 결과를 기준으로 합니다. 본 문서는 커넥터 호출 순서와 처리 책임을 정의하며 특정 버전에서 즉시 컴파일되는 엔진 구현 코드는 제공하지 않습니다.

요청 본문 전체를 버퍼링한다는 기능 설명만으로 모든 필터 조합에서 원본 헤더가 지연된다고 일반화하지 않습니다. GateWhale의 더 강한 전달 조건은 실제 통합 시험으로 검증해야 합니다.
