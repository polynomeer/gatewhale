# GateWhale 릴리스 점검표

릴리스 후보마다 이 표를 복사해 릴리스 기록에 결과를 채웁니다. 실행하지 않은 항목은 미실행으로 적고, 통과하지 못한 항목은 영향과 만료일을 적은 예외로만 넘깁니다(docs/09 4절). 근거는 docs/02 출시 기준, docs/09 7절, docs/10 6절, docs/12 6절입니다.

## 1 입력 고정

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| 릴리스 커밋과 태그가 main의 같은 커밋입니다 | `git rev-parse HEAD`와 태그 대상 비교 | 미실행 |
| Go 도구 체인과 모듈, Envoy와 PostgreSQL 이미지 digest, CRS 커밋과 트리 해시가 deploy/versions.lock.yaml과 같습니다 | `make check`의 CRS 트리 해시 시험, go.mod, 렌더링한 Envoy 설정 | 미실행 |
| latest 태그나 null 버전이 없습니다 | deploy/versions.lock.yaml과 compose 파일 검토 | 미실행 |
| 실험용 옵션이 운영 프로필에서 거부됩니다(s0-marker, coraza-nocrs, -ftw-log) | `make check`의 엔진 기동 시험 | 미실행 |

## 2 시험

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| 형식, 정적 분석, 단위 시험, 스키마 검증 | `make check` | 미실행 |
| 데이터 경로 통합 시험(T01부터 T17, T27부터 T31) | `make test-integration` | 미실행 |
| 정책과 배포 시험(T17부터 T25) | `make test-postgres`, `make test-multinode` | 미실행 |
| 파서 차등 시험 | `make test-differential` | 미실행 |
| CRS 회귀 시험의 원본 전달 실패가 검토 목록 안에 있습니다 | `make test-crs` | 미실행 |
| 관리 UI 타입 검사와 시험과 빌드 | `make ui-install`, `make ui-check` | 미실행 |
| 실제 OIDC 공급자로 API와 CLI 로그인, UI 인가 코드와 PKCE 흐름(HTTP 수준), 잘못된 토큰 거부 | `make test-idp`(ADR025) | 미실행 |
| 실제 브라우저로 UI 로그인과 화면 확인 | 사람 수동 점검(시험 CA를 브라우저가 신뢰하게 함) | 미실행 |
| 성능 기준 시험과 1시간 이상 지속 부하 | `make perf`와 지속 부하 실행, 보고서 | 미실행 |
| 실패 시험을 빼고 통과율을 계산하지 않았고 미지원 사례의 분모를 공개했습니다 | 시험 보고서 검토 | 미실행 |

## 3 공급망과 고지

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| Go 모듈과 표준 라이브러리에 도달 가능한 알려진 취약점이 없습니다 | `make vuln-tool`, `make vulncheck` | 미실행 |
| 컨테이너 이미지 취약점 검사를 통과했고 예외가 만료 전입니다 | `make trivy-tool`, `make imagescan`(ADR026) | 미실행 |
| SBOM을 만들었습니다 | `make sbom`의 dist/release/sbom.cdx.json | 미실행 |
| 제3자 고지가 의존성과 일치합니다 | `make notices-check` | 미실행 |
| 관리 화면 글꼴이 잠금 파일의 해시와 일치하고 릴리스 산출물에 THIRD_PARTY_NOTICES(SIL OFL 1.1 원문 포함)가 들어 있습니다(ADR029) | `make check`의 TestVendoredFontsMatchTheLock, `make notices-check`, 산출물 확인 | 미실행 |
| LICENSE, NOTICE, THIRD_PARTY_NOTICES가 릴리스 산출물에 들어 있습니다 | 산출물 목록 검토 | 미실행 |

## 4 보안 검토

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| 필수 불변조건 INV01부터 INV08과 권한 경계 시험을 통과했습니다 | 시험 보고서 | 미실행 |
| 관리 포트와 메트릭 포트가 외부에 노출되지 않고 기본 자격 증명이 없습니다 | 배포 설정 검토 | 미실행 |
| 미지원 프로토콜과 형식은 명시적으로 거부됩니다 | T11, T12, T27부터 T31 | 미실행 |
| 탐지율은 고정한 시험 집합의 결과로만 설명합니다 | 릴리스 노트 검토 | 미실행 |
| 보안 제보 경로(SECURITY.md)가 유효하고 GitHub 비공개 취약점 제보가 켜져 있습니다 | 저장소 Settings의 Code security | 미실행 |

## 5 산출물과 기록

| 항목 | 확인 방법 | 결과 |
|---|---|---|
| 바이너리와 이미지 digest, OpenAPI, DB 마이그레이션, 규칙 해시, SBOM, 시험 보고서, 지원 범위, 알려진 제한을 릴리스에 포함합니다 | docs/12 6절 목록과 대조 | 미실행 |
| 롤백 가능한 이전 버전과 정책 버전을 확인했습니다 | 배포 기록 | 미실행 |
| 배포 후 노드 ACK, 정상 합성 요청, 메트릭을 확인했습니다 | 운영 기록 | 미실행 |
