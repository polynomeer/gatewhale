# GateWhale v0.1.0 릴리스 점검표

docs/release_checklist.md를 복사해 S6-11 시점(2026-10-29)의 실제 결과로 채웠고, S7-08 출시 재검증(2026-12-20) 결과로 갱신했습니다(reports/s7_release_reverification.md). 태그와 릴리스 항목은 2026-12-22 게시 결과로 갱신했습니다. S6 시점의 결과는 git 이력과 reports/s6_test_report.md에 있습니다. 통과하지 못한 항목은 영향과 함께 적습니다.

## 1 입력 고정

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| 릴리스 커밋과 태그가 main의 같은 커밋입니다 | `git rev-parse HEAD`와 태그 대상 비교 | 통과입니다. 2026-12-22에 사용자 요청으로 주석 태그 v0.1.0을 만들었고, 태그 시점의 main과 원격 태그가 모두 ce06316입니다. 태그에 서명은 없습니다 |
| Go 도구 체인과 모듈, Envoy와 PostgreSQL 이미지 digest, CRS 커밋과 트리 해시가 deploy/versions.lock.yaml과 같습니다 | `make check`의 CRS 트리 해시와 buildinfo 시험, go.mod, compose 파일 | 통과입니다. go1.26.12, Envoy v1.39.6(sha256:1fde8efe…), PostgreSQL 17.12(sha256:84962f84…)(S7-08) |
| latest 태그나 null 버전이 없습니다 | deploy/versions.lock.yaml과 compose 파일 검토 | 통과입니다. 외부 이미지는 모두 digest로 고정되어 있고 null 값이 없습니다(2026-12-20 확인) |
| 실험용 옵션이 운영 프로필에서 거부됩니다(s0-marker, coraza-nocrs, -ftw-log, -event-output-stall, PL2, 2 KiB 초과 본문) | `make check`의 엔진 기동과 팩토리 시험 | 통과입니다(S7-08) |

## 2 시험

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| 형식, 정적 분석, 단위 시험, 스키마 검증 | `make check` | 통과입니다(S7-08) |
| 데이터 경로 통합 시험(T01부터 T17, T27부터 T31) | `make test-integration` | 기본 메시지 예산 200 ms로 통과 133개, 실패 0개, 건너뜀 38개이고 재시도 1회입니다(S7-08) |
| 정책과 배포 시험(T17부터 T25) | `make test-postgres`, `make test-multinode` | 통과 86개와 통과입니다(S7-08) |
| 파서 차등 시험 | `make test-differential` | 통과입니다(S7-08) |
| CRS 회귀 시험의 원본 전달 실패가 검토 목록 안에 있습니다 | `make test-crs` | 통과입니다(S7-08). 원본 전달 실패 26개가 모두 검토 목록 안에 있고 새 전달은 없습니다 |
| 관리 UI 타입 검사와 시험과 빌드 | `make ui-install`, `make ui-check` | 통과입니다(S7-08, Node v23.10.0). Node 24는 미실행입니다 |
| 실제 OIDC 공급자로 API와 CLI 로그인, UI 인가 코드와 PKCE 흐름(HTTP 수준), 잘못된 토큰 거부 | `make test-idp`(ADR025) | 통과입니다(S7-08) |
| 실제 브라우저로 UI 로그인과 화면 확인 | 사람 수동 점검(시험 CA를 브라우저가 신뢰하게 함) | 통과입니다. 2026-10-29에 사용자가 Chrome 156.0.8078.73에서 로컬 Dex로 UI 로그인을 확인했고 문제가 없었다고 보고했습니다. 시험 CA는 로그인 키체인에 신뢰 인증서로 추가했고 토큰 수명은 30분으로 늘렸습니다. 새 디자인의 로그인도 사용자가 Chrome에서 확인했고, 화면 표시는 Claude Code가 내장 브라우저에서 확인했습니다(S7-07). 화면별 쓰기 동작은 미실행입니다 |
| 성능 기준 시험과 1시간 이상 지속 부하 | `make perf-reference`, `make test-soak`, 보고서 | 지속 부하는 통과입니다(S7-08, 기준 10개, reports/s7/soak). 처리율 기준 시험은 S6-02의 측정값이며 새 버전에서 다시 재지 않았습니다 |
| 실패 시험을 빼고 통과율을 계산하지 않았고 미지원 사례의 분모를 공개했습니다 | 시험 보고서 검토 | 통과입니다. 필수 시험 분모 32개(통과 32), CRS 4987개(제외 770, 통과 3393, 실패 824)를 공개했습니다(S7-08) |

## 3 공급망과 고지

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| Go 모듈과 표준 라이브러리에 도달 가능한 알려진 취약점이 없습니다 | `make vuln-tool`, `make vulncheck` | 통과입니다(S7-08, go1.26.12). 첫 실행에서 6건이 나와 도구 체인과 x/net을 올렸습니다. 2026-12-22에 태그 커밋에서 다시 실행해 통과했습니다 |
| 컨테이너 이미지 취약점 검사를 통과했고 예외가 만료 전입니다 | `make trivy-tool`, `make imagescan`(ADR026) | 통과입니다(S7-08). 예외는 34건(gosu 31, busybox 1, apt 1, glibc 1)이고 2027-01-31 만료입니다. 2026-12-22에 태그 커밋에서 다시 실행해 통과했습니다 |
| SBOM을 만들었습니다 | `make sbom`의 dist/release/sbom.cdx.json | 통과입니다. 태그 커밋에서 다시 만들어(구성 요소 41개) 릴리스에 첨부했습니다 |
| 제3자 고지가 의존성과 일치합니다 | `make notices-check` | 통과입니다(S7-08) |
| 관리 화면 글꼴이 잠금 파일의 해시와 일치하고 릴리스 산출물에 THIRD_PARTY_NOTICES(SIL OFL 1.1 원문 포함)가 들어 있습니다(ADR029) | `make check`의 TestVendoredFontsMatchTheLock, `make notices-check`, 산출물 확인 | 해시와 고지는 통과입니다(S7-08). 릴리스의 UI 묶음에 글꼴과 THIRD_PARTY_NOTICES가 들어 있음을 확인했습니다 |
| LICENSE, NOTICE, THIRD_PARTY_NOTICES가 릴리스 산출물에 들어 있습니다 | 산출물 목록 검토 | 통과입니다. 릴리스에 개별 파일로 첨부했고 압축 묶음 4개에도 넣었습니다 |

## 4 보안 검토

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| 필수 불변조건 INV01부터 INV08과 권한 경계 시험을 통과했습니다 | 통과입니다(S7-08 통합, PostgreSQL, 다중 노드, IdP 시험) |
| 관리 포트와 메트릭 포트가 외부에 노출되지 않고 기본 자격 증명이 없습니다 | 배포 설정 검토 | 시험용 compose의 공개 포트는 모두 127.0.0.1입니다. 운영 배포 정의는 운영자의 몫이며, docs/12가 메트릭 리스너를 내부 망에 두라고 정합니다 |
| 미지원 프로토콜과 형식은 명시적으로 거부됩니다 | T11, T12, T27부터 T31 | 통과입니다(S7-08 통합 실행) |
| 탐지율은 고정한 시험 집합의 결과로만 설명합니다 | 릴리스 노트 검토 | 통과입니다. docs/releases/v0.1.0.md는 CRS 회귀 결과만 인용합니다 |
| 보안 제보 경로(SECURITY.md)가 유효하고 GitHub 비공개 취약점 제보가 켜져 있습니다 | 저장소 Settings의 Code security | 통과입니다. 2026-12-22에 사용자 승인으로 설정을 켰고 GitHub API의 private-vulnerability-reporting 조회가 enabled: true를 돌려주었습니다. 제보 접수 자체는 시험하지 않았습니다 |

## 5 산출물과 기록

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| 바이너리와 이미지 digest, OpenAPI, DB 마이그레이션, 규칙 해시, SBOM, 시험 보고서, 지원 범위, 알려진 제한을 릴리스에 포함합니다 | docs/12 6절 목록과 대조 | 지원 범위와 알려진 제한은 docs/releases/v0.1.0.md에 있습니다. 시험 보고서는 reports/s7_release_reverification.md와 reports/s6_test_report.md입니다. 2026-12-22에 linux/arm64 실행 파일, UI, 계약과 마이그레이션, 시험 보고서 묶음과 openapi.yaml, versions.lock.yaml(규칙 해시와 외부 이미지 digest), SBOM, 고지, SHA256SUMS를 게시했습니다. 게시된 파일 11개의 해시가 로컬과 같습니다. GateWhale 이미지는 게시하지 않아 digest가 없습니다. 게시한 실행 파일은 태그 커밋에서 새로 빌드했고 버전 출력만 확인했습니다. 통합 시험은 이 파일로 다시 실행하지 않았습니다 |
| 롤백 가능한 이전 버전과 정책 버전을 확인했습니다 | 배포 기록 | 운영 배포 전에 운영자가 확인합니다. 롤백 경로 자체는 시험했습니다(S6-07) |
| 배포 후 노드 ACK, 정상 합성 요청, 메트릭을 확인했습니다 | 운영 기록 | 운영 배포 후 항목입니다 |
