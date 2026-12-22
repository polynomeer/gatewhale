# GateWhale 구현 문서 묶음

GateWhale은 Envoy와 Go 검사 서비스 및 Coraza와 OWASP CRS를 사용하는 자체 배포형 WAF입니다. 이 저장소는 2026년 10월 3일의 설계 기준 0.1 문서와 그에 따른 구현(S0부터 S7)을 담습니다. 현재 버전은 2026-12-22에 게시한 v0.1.0입니다(https://github.com/polynomeer/gatewhale/releases/tag/v0.1.0). 지원 범위, 측정값, 알려진 제한은 docs/releases/v0.1.0.md에 있고, 출시 판정은 reports/s7_release_reverification.md에서 내립니다. 고정한 의존성 버전은 deploy/versions.lock.yaml에 있습니다.

## 시작 순서

1. 제품 기획과 요구사항에서 v0.1 지원 범위를 확인합니다.
2. 시스템 구조와 요청 처리에서 보안 불변조건을 확인합니다.
3. 구현 가이드의 S0를 수행하고 원본 미도달을 증명합니다.
4. 이후 정책과 API 및 DB 계약을 기준으로 단계별로 확장합니다.

## 문서 목록

| 파일 | 내용 |
|---|---|
| docs/01_product_plan.md | 제품 목표와 사용자 및 지원 범위입니다 |
| docs/02_prd_and_scope.md | 요구사항과 수용 기준 및 불변조건입니다 |
| docs/03_system_architecture.md | 시스템 경계와 배포 및 일관성입니다 |
| docs/04_data_plane.md | 요청 상태와 파서 및 자원과 판정입니다 |
| docs/05_policy_and_rollout.md | 정책과 예외 및 버전과 배포입니다 |
| docs/06_data_and_events.md | DB와 이벤트 및 감사와 보존입니다 |
| docs/07_api_and_cli.md | 관리 API와 노드 제어 및 CLI입니다 |
| docs/08_admin_ui.md | 화면과 운영 흐름입니다 |
| docs/09_security_design.md | 위협과 접근 통제 및 키와 로그입니다 |
| docs/10_test_strategy.md | 필수 시험 32개와 요구사항 연결입니다 |
| docs/11_performance_plan.md | 통제 변수와 비교 실험 및 보고입니다 |
| docs/12_operations_runbook.md | 기동과 경보 및 복구와 릴리스입니다 |
| docs/13_implementation_guide.md | 저장소 구조와 작업 순서 및 초기 지시입니다 |
| docs/14_decisions_and_risks.md | 설계 결정 10개와 검증 과제입니다 |
| docs/15_references.md | 공식 기술 자료와 적용 범위입니다 |
| docs/work_plan.md | 커밋 단위 작업 계획과 진행 기록입니다 |
| docs/release_checklist.md | 릴리스 후보의 점검표입니다 |
| docs/releases/v0.1.0.md | v0.1.0 릴리스 노트입니다(지원 범위, 측정 요약, 알려진 제한) |

## 명세와 예제

specs/openapi.yaml은 공개 관리 API 계약입니다. specs/policy.schema.json과 specs/security-event.schema.json은 정책 및 이벤트의 JSON Schema입니다. specs/schema.sql은 초기 DB DDL입니다. specs/node-protocol.md는 노드 제어 계약입니다. specs/architecture.mmd는 구조 그림 원본입니다.

examples의 파일은 스키마와 API 요청을 설명하는 예제입니다. Envoy 파일은 ext_proc 필터 조각이며 전체 설정으로 실행할 수 없습니다. versions.lock.example.yaml은 S0에서 채울 버전 고정 양식이며 null은 미확정 값입니다. 운영에서 null이나 latest 또는 예시 UUID를 그대로 사용하지 않습니다.

templates에는 구현 후 작성할 테스트 결과, 성능 결과, 장애 결과, ADR, 포트폴리오 보고서 양식을 제공합니다. 결과는 현재 미실행 상태이며 임의 실적을 채우지 않습니다. AGENTS.md는 코딩 도구에 전달할 구현 규칙입니다.

## 문서와 기계 명세의 관계

통합 Word 파일은 docs 아래 15개 본문의 읽기용 편집본입니다. OpenAPI와 JSON Schema 및 SQL의 전체 원문은 ZIP의 specs에서 확인합니다. 코드와 명세 예제가 본문의 모든 운영 조건을 자동 보장하지는 않습니다. 스키마 검증 뒤의 의미 검사와 권한 및 동시성 제어는 반드시 구현해야 합니다.

문서의 S01부터 S09 표시는 docs/15_references.md의 공식 자료를 참조합니다. 성능과 탐지 효과는 구현 후 실험 결과로 확정합니다.

## 라이선스와 보안 제보

GateWhale은 Apache License 2.0으로 배포합니다(LICENSE, NOTICE). 함께 쓰는 제3자 구성 요소와 그 라이선스는 THIRD_PARTY_NOTICES에 있으며 `make sbom`이 CycloneDX SBOM을 만듭니다.

보안 취약점은 공개 이슈로 올리지 말고 GitHub 비공개 취약점 제보로 알려 주세요. 절차와 범위 및 수정 릴리스 과정은 SECURITY.md에 있습니다.
