# ADR002 Coraza와 CRS 버전 고정과 적재 방식

상태는 제안입니다. 작성일은 2026년 10월 13일이며 작성자는 polynomeer와 Claude Code입니다. 버전 선택과 엔진 적합성은 S1-01에서 확인했고, 판정 동작의 최종 검증은 S1 종료 시험에서 수행합니다. OQ01의 Coraza와 CRS 부분입니다.

## 해결할 문제

docs/14의 ADR002는 Coraza와 CRS를 기본 탐지 엔진으로 채택하되 커넥터 적합성과 규칙 호환 검증을 요구합니다. docs/09 5절은 CRS commit과 파일 해시를 기록하고 latest를 릴리스 입력으로 쓰지 않도록 정합니다. 정확한 모듈 버전과 규칙 버전, 규칙 파일 공급 방식을 정해야 S1 어댑터를 실제 타입으로 작성할 수 있습니다.

## 검토한 대안

| 대안 | 정확성과 보안 | 운영 비용 |
|---|---|---|
| CRS 원본 태그를 저장소에 복사하고 go:embed로 적재 | 고정 commit과 트리 해시를 시험으로 검증합니다. LTS 보안 패치를 바로 반영할 수 있습니다 | 저장소에 약 1 MB가 추가되고 갱신 절차가 필요합니다 |
| coraza-coreruleset Go 모듈 v4.25.0 | 모듈 체크섬으로 고정됩니다 | 4.25.1과 4.25.2의 보안 수정이 빠져 있습니다 |
| 실행 시 CRS 내려받기 | 재현성과 공급망 통제가 약합니다 | 데이터 경로 기동이 외부 네트워크에 의존합니다 |
| CRS v4.30.0 | 최신 기능 계열입니다 | LTS가 아니며 규칙 변경 폭이 큽니다 |

## 결정과 근거

| 항목 | 값 |
|---|---|
| Coraza | github.com/corazawaf/coraza/v3 v3.8.1, 태그 commit 9f852139입니다. 2026-10-13 기준 최신 안정 릴리스입니다 |
| CRS | v4.25.2, commit b9818c37입니다. 4.25 LTS 계열의 2026-10-02 패치이며 GHSA-575j-qr6p-9763, GHSA-89h9-2j8h-9gp2, GHSA-qmx4-jfcv-fgww 등 보안 수정이 들어 있습니다 |
| 적재 | third_party/coreruleset에 rules, crs-setup.conf.example, LICENSE만 수정 없이 복사하고 go:embed로 Coraza RootFS에 넣습니다 |
| 무결성 | 정렬한 파일별 SHA 256 목록의 SHA 256을 crs_tree_sha256으로 고정하고 make check에서 비교합니다 |

Coraza 모듈이 끌어오는 전이 의존성은 libinjection-go, aho-corasick, gjson과 tidwall 계열, goccy go-json과 go-yaml, kaptinlin jsonschema와 go-i18n, gotnospirit messageformat 계열, magefile mage, valllabh ocsf-schema-golang, rsc.io binaryregexp, golang.org/x sync입니다. 같은 갱신에서 golang.org/x/net이 v0.58.0, x/sys가 v0.47.0, x/text가 v0.41.0으로 올라갔습니다. OCSF 스키마는 Coraza 감사 로그 패키지에서 들어오므로 감사 로그는 S2-07에서 끄고 원문 기록 여부를 시험합니다.

## 검증과 영향

실행한 시험은 internal/inspection/corazaadapter의 적합성 시험 7개이며 모두 통과했습니다. 관측한 고정 동작은 다음과 같습니다.

- 본문 없는 GET의 쿼리 SQL 주입은 1단계에서 중단되지 않고 2단계에서 규칙 949110 deny 403으로 중단됩니다. 무본문 요청도 ProcessRequestBody를 실행해야 합니다.
- WriteRequestBody는 중단, 기록 바이트 수, 오류를 따로 반환하며 정상 JSON에서 기록 바이트 수가 본문 길이와 같습니다.
- CRS v4.25.2만으로는 application/json에 JSON 본문 처리기가 선택되지 않고 URLENCODED로 남습니다. 해당 선택 규칙은 GateWhale이 적재하지 않는 Coraza 권장 설정에 있습니다. 명시적 선택 규칙을 넣으면 REQBODY_PROCESSOR가 JSON이고 필드는 ARGS_POST의 json.키 이름으로 나타납니다.
- 잘린 JSON은 REQBODY_ERROR를 1로 만들지만 On과 DetectionOnly 모두에서 중단도 오류 반환도 없습니다. 따라서 파서 오류를 invalid_input으로 바꾸는 일은 어댑터 책임이며, 중단이 없다는 사실로 검사 완료를 판단하지 않습니다.
- DetectionOnly는 같은 공격의 TX:blocking_inbound_anomaly_score를 5 이상으로 계산하면서 중단하지 않습니다. 이 관측은 점수가 모드와 무관하다는 근거로 쓰며, 실제 모드 적용은 DetectionOnly 없이 아래 '모드 적용 방식'으로 정했습니다.
- 규칙 파일 한 줄을 바꾸면 트리 해시 시험이 실패하는 것을 확인했습니다.
- S1-03 검토에서 추가로 확인했습니다. Coraza는 인자 수가 ArgumentLimit(기본 1000)을 넘으면 나머지를 오류 없이 버리고 ARGUMENTS_LIMIT_REACHED만 설정합니다. 1000개 뒤에 둔 SQL 주입이 complete allow가 되는 우회를 재현했고, 어댑터가 SecArgumentsLimit 1000을 명시하고 이 변수를 두 단계 모두에서 검사해 invalid_input으로 거부합니다.
- 잘못된 멀티파트는 REQBODY_ERROR가 아니라 MULTIPART_STRICT_ERROR 같은 변수만 설정합니다. 엄격한 멀티파트 검증(S2-03) 전까지 어댑터는 멀티파트 본문을 unsupported_media로 거부합니다.
- Coraza는 첫 Content-Type만 읽으므로 어댑터는 Content-Type 헤더가 둘 이상이면 Coraza 실행 전에 invalid_input으로 거부합니다.

미실행 항목은 다음과 같습니다. 폼과 멀티파트 파서 오류 적합성은 S2-02와 S2-03, JSON 중첩 키와 배열 매핑은 S2-06, go-ftw 회귀는 S5-04에서 수행합니다. 변수 접근에 쓰는 plugintypes.TransactionState는 experimental 패키지이므로 버전 갱신 때마다 같은 시험으로 확인합니다.

## 모드 적용 방식 (S1-05 추가)

탐지 전용에 Coraza DetectionOnly를 쓰지 않고 두 모드 모두 SecRuleEngine On으로 실행합니다. DetectionOnly는 엔진의 제한과 중단 동작을 바꿀 수 있어 INV07(탐지 전용에서도 입력 한도와 형식 검사 유지)을 엔진 설정에 맡기게 되기 때문입니다. 대신 어댑터는 2단계 끝에서 TX:blocking_inbound_anomaly_score와 차단 평가 규칙 949110 또는 949111의 중단이 함께 성립할 때만 서명 결과를 내고, 둘이 어긋나거나 다른 규칙이 중단하면 엔진 오류로 처리합니다. 판정 도메인이 차단 모드에서는 403을, 탐지 전용에서는 would_block 허용을 정합니다. 1단계에서는 CRS가 점수만 더하므로 점수가 임계값에 이르러도 중단이 없으면 계속 진행합니다. 헤더 단계가 중단된 거래는 본문 규칙이 실행되지 않으므로 본문 단계에서 오류로 처리합니다.

실행한 시험은 같은 JSON SQL 주입 요청을 두 모드로 처리해 일치 규칙이 같고 차단 모드는 403 block, 탐지 전용은 complete allow와 would_block임을 확인한 시험과, 점수와 중단의 불일치 세 경우가 모두 오류가 되는 시험입니다.

## 되돌리기와 후속 작업

CRS를 갱신할 때는 태그 서명과 commit을 확인하고 같은 세 항목만 복사한 뒤 트리 해시, 이 ADR, lock 파일을 함께 바꿉니다. 규칙 ID가 사라지거나 의미가 바뀐 예외는 자동으로 옮기지 않고 검증 실패로 처리합니다(docs/09 5절). JSON 본문 처리기 선택 규칙과 파서 오류 처리는 S1-03 어댑터 설정에서 생성합니다. Coraza 갱신에서 위 관측 동작이 바뀌면 적합성 시험이 실패하므로 어댑터와 문서를 함께 고칩니다.
