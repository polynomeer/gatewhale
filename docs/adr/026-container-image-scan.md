# ADR026 컨테이너 이미지 취약점 검사

상태는 채택입니다. 작성일은 2026년 10월 26일이며 작성자는 polynomeer와 Claude Code입니다. S6-09의 결정입니다. 검사 도구 도입(2026-10-16), Trivy v0.76.1 다운로드(2026-10-24), 새 PostgreSQL 이미지 다운로드(2026-10-24)는 사용자가 허용했습니다.

## 해결할 문제

ADR021의 govulncheck는 GateWhale의 Go 모듈과 표준 라이브러리만 봅니다. 릴리스가 고정하는 Envoy와 PostgreSQL 이미지 안의 운영체제 패키지와 실행 파일은 검사하지 않았습니다(S5 출시 판정의 미확인 항목).

## 검토한 대안

| 대안 | 판단 |
|---|---|
| 운영자 점검으로 남김 | 릴리스 기준(docs/09)을 확인할 수 없습니다 |
| Grype | 비슷한 기능입니다. DB가 더 크고 실행 파일 Go 모듈 분석은 Trivy와 비슷합니다 |
| Trivy | 단일 실행 파일입니다. 운영체제 패키지와 Go 실행 파일의 모듈 및 표준 라이브러리를 함께 보고, 만료일 있는 예외 파일을 지원합니다. 채택합니다 |

## 결정과 근거

- **Trivy 고정:** v0.76.1을 씁니다(2026-10-21 공개).
  - 평소의 공개 2주 기준보다 새 버전입니다. 하지만 eMudhra 중간 CA 키 유출에 대응한 보안 릴리스입니다. 검사 DB를 TLS로 받으므로 이 버전을 골랐습니다.
  - `make trivy-tool`(tools/release/install-trivy.sh)이 플랫폼별 압축 파일의 SHA-256을 공식 checksums.txt 값으로 고정해 확인하고 bin/tools에 설치합니다.
  - 취약점 DB는 ghcr.io/aquasecurity/trivy-db:2(약 129 MiB)이며 dist/trivy-cache에 둡니다.
- **`make imagescan`:** 다음 이미지를 검사합니다.
  - Envoy, PostgreSQL 고정 이미지
  - gatewhale/engine:dev, gatewhale/control:dev
  - 모든 등급의 JSON 보고서를 dist/release/imagescan에 남깁니다.
  - 수정판이 있는 HIGH와 CRITICAL이 예외 파일(deploy/imagescan/trivyignore.yaml)에 없으면 실패합니다.
  - 예외에는 영향 설명과 만료일이 있어야 합니다. 만료되면 다시 실패해 검토를 강제합니다.
- **첫 검사 결과와 조치:**
  - **GateWhale 엔진과 제어 서버:** 표준 라이브러리 CVE-2026-111943(HIGH, crypto/x509 중간 CA 신뢰 문제)이 나왔습니다. 제어 서버는 OIDC 발급자 연결에 시스템 루트를 쓰므로 해당됩니다. Go 도구 체인을 go1.26.9에서 go1.26.10으로 올려 0건이 되었습니다. 이 CVE는 이전 govulncheck DB(2026-10-08)에 없었고, 갱신된 DB로 다시 실행하자 없음으로 나왔습니다.
  - **PostgreSQL 17-alpine:** OpenSSL과 libuuid를 포함해 수정 가능한 HIGH/CRITICAL이 35건이었습니다. 같은 PostgreSQL 17.11의 갱신 빌드(digest sha256:eee6c6e1…)로 바꿨습니다. 남은 CRITICAL 1건과 HIGH 25건은 모두 이미지 안의 gosu(Go 1.24.6 빌드)에 있습니다.
    - gosu는 시작할 때 root를 postgres 사용자로 바꾸고 exec할 뿐 네트워크 입력을 받지 않습니다. 따라서 이 표준 라이브러리 결함에 도달하지 않습니다.
    - 상위 이미지가 다시 빌드되어야만 고칠 수 있으므로 2027-01-31 만료 예외로 둡니다.
  - **Envoy v1.39.4:** MEDIUM 21건과 LOW 16건이며 모두 수정판이 없습니다. 보고서에만 남깁니다.

## 검증과 영향

- 실행함:
  - `make imagescan`은 종료 코드 0입니다.
  - 예외 파일 없이 새 PostgreSQL 이미지를 검사하면 실패하고, 이전 이미지는 예외 파일이 있어도 실패합니다. 검사 기준이 공허하지 않음을 확인했습니다.
  - `make vulncheck`는 go1.26.10에서 No vulnerabilities found입니다.
- 미실행: GateWhale 이미지는 scratch 위의 정적 바이너리라 운영체제 패키지가 없습니다. 이미지 서명 검증과 SBOM 첨부(attestation)는 다루지 않습니다.
- 영향:
  - PostgreSQL 이미지 digest가 바뀌었습니다. Makefile, deploy/multinode, deploy/idp, deploy/versions.lock.yaml이 해당됩니다.
  - Go 도구 체인 go1.26.10은 전체 시험 묶음으로 다시 확인합니다.

## 갱신(2026-12-20, S7-08)

v0.1.0 출시 재검증에서 새로 공개된 취약점으로 검사가 다시 실패했습니다. 사용자가 새 이미지 두 개의 다운로드와 아래 예외를 허용했습니다.

- Go 도구 체인을 go1.26.12로, golang.org/x/net을 v0.64.0으로 올려 GateWhale 이미지의 HIGH가 0건이 되었습니다.
- Envoy를 v1.39.6(sha256:1fde8efe…)으로, PostgreSQL을 17.12(sha256:84962f84…)로 바꿨습니다.
- 두 계열의 최신 이미지에도 남은 8건을 2027-01-31 만료 예외로 더했습니다. 운영체제 패키지는 purl로 해당 패키지에만 적용합니다.
  - CVE-2026-109518(apt): Envoy 컨테이너는 apt를 실행하지 않습니다.
  - CVE-2026-136270(glibc): 컨테이너 안에서 setuid 프로그램의 환경 변수를 조작해야 합니다. Envoy는 setuid가 아니며 그런 프로그램을 띄우지 않습니다.
  - CVE-2026-124747(busybox wget): PostgreSQL 컨테이너는 내려받기를 하지 않습니다.
  - CVE-2026-97044, 97047, 97048, 97049, 97053(gosu의 표준 라이브러리): 기존 gosu 예외와 같은 이유입니다.
- 결과는 reports/s7_release_reverification.md에 있습니다.

## 되돌리기와 후속 작업

예외 만료(2027-01-31) 전에 상위 postgres 이미지의 gosu 재빌드 여부를 확인하고 digest를 올립니다. Trivy를 올릴 때는 같은 방식으로 체크섬을 고정합니다.
