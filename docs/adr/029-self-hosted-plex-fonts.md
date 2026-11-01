# ADR029 관리 화면 글꼴 IBM Plex Sans KR과 IBM Plex Mono 자체 호스팅

상태는 채택입니다. 작성일은 2026년 11월 1일이며 작성자는 polynomeer와 Claude Code입니다. S7-06의 결정이며, 사용자가 S7-01에서 고른 시안(V1 다크 관제실)의 글꼴을 쓰고 두 압축 파일 다운로드를 승인했습니다(2026-11-01).

## 해결할 문제

시안은 본문에 IBM Plex Sans KR, 식별자와 수치에 IBM Plex Mono를 씁니다. 지금 화면은 시스템 글꼴로 대신합니다(docs/08 7절).

- 관리 화면의 CSP는 외부 출처를 허용하지 않습니다(`default-src 'none'`). 글꼴 CDN을 쓰면 출처 허용과 사용자 브라우저의 외부 요청이 생깁니다.
- 글꼴 파일은 새 서드파티 자산입니다. 라이선스 고지와 출처 고정이 필요합니다.

## 검토한 대안

| 대안 | 판단 |
|---|---|
| 공식 IBM/plex GitHub 릴리스의 WOFF2를 저장소에 넣고 Vite 자산으로 같은 출처에서 제공 | 외부 요청이 없고 CSP는 `font-src 'self'`만 더합니다. 출처와 해시를 고정할 수 있습니다. 채택합니다 |
| Google Fonts 같은 CDN | CSP에 외부 출처가 생기고 관리자 브라우저가 외부로 요청을 보냅니다 |
| npm 글꼴 패키지 | 같은 파일이지만 패키지 관리 도구를 하나 더 거치고, 한글 패키지는 분할 파일 수백 개를 함께 가져옵니다 |
| 시스템 글꼴 유지 | 시안과 다르고 운영체제마다 숫자 폭이 달라 표가 흔들립니다 |

## 결정과 근거

- **출처:** https://github.com/IBM/plex/releases 의 두 릴리스에서 받았습니다.
  - `@ibm/plex-sans-kr@1.1.0`(2024-11-13)의 ibm-plex-sans-kr.zip은 73,268,731바이트입니다. 릴리스에 체크섬이 없어 받은 파일의 SHA-256 `9837800c8e5aedf4123775e1d767afa482c983321bd2fc606c985f405d24562e`를 기록합니다.
  - `@ibm/plex-mono@2.5.0`(2026-06-11)의 ibm-plex-mono.zip은 6,940,652바이트이며, 릴리스가 공개한 SHA-256 `6d23f01257663d8cc49a0d64c22ced630b79e0e2a0ac08a0da86e9a38bbc481c`와 일치했습니다.
  - 두 압축 파일은 저장소에 넣지 않습니다.
- **넣는 파일:** 화면이 쓰는 굵기 400, 500, 600만 넣습니다. 700을 쓰던 상단 제목은 600으로 바꿨습니다.
  - Sans KR은 `fonts/complete/woff2/hinted`의 Regular, Medium, SemiBold 세 파일(각 약 430 KiB)입니다. 분할 파일 대신 완전한 파일을 써서 파일 수를 줄입니다.
  - Mono는 `fonts/complete/woff2`의 같은 세 굵기(각 약 50 KiB)입니다.
  - 두 글꼴의 LICENSE.txt를 함께 넣습니다. 위치는 `ui/src/fonts/ibm-plex-sans-kr`와 `ui/src/fonts/ibm-plex-mono`입니다.
  - 글꼴별로 파일 이름과 SHA-256 줄을 정렬해 다시 해시한 값을 deploy/versions.lock.yaml에 고정하고, LICENSE.txt의 SHA-256은 tools/release/licenses.json에 고정합니다. 글꼴 디렉터리에는 WOFF2 파일과 LICENSE.txt만 둘 수 있습니다.
  - `make check`의 시험이 넣은 파일을 잠금 값과 비교합니다. 이 비교는 실수로 바뀐 파일을 잡지만, 파일과 잠금을 함께 바꾼 커밋은 잡지 못하므로 검토자가 아래 파일별 해시를 공식 압축 파일에서 꺼낸 값과 비교합니다.

    | 파일 | SHA-256 |
    |---|---|
    | IBMPlexSansKR-Regular.woff2 | 055a35664c3c3965161c92292504c5633ba9604ec904edc1ed799bf2a436276d |
    | IBMPlexSansKR-Medium.woff2 | c00dcd8a9c32a6b6ab8c6b3119e68b3d7aa6eba6f4441d5493019cc019dcdd1e |
    | IBMPlexSansKR-SemiBold.woff2 | 5ad7db28ba74d59fe14c260205c62ddb701320f4f098d8a45ef2757bebc29666 |
    | IBMPlexMono-Regular.woff2 | ba204497f16b6d334cee9d1e963a831b73e3a56e1d6300a8489d18df7214b350 |
    | IBMPlexMono-Medium.woff2 | 33faf307fa6031fb4062276d7320a6d632de890cbb347576fd80cfa01077bc25 |
    | IBMPlexMono-SemiBold.woff2 | 6a825b4824c01cbb401e829e5a066a1818411bcb3538b5a5792c5ca9b82343c3 |
    | LICENSE.txt(두 글꼴 같음) | 7e6b2818edbd8f6a01ae80641cc8f16a51080d08fb4e532be3a0b6f74adb07da |
- **라이선스:** 두 글꼴은 SIL Open Font License 1.1입니다(Copyright © 2017 IBM Corp., Reserved Font Name "Plex").
  - 글꼴을 고치지 않고 그대로 배포하므로 예약 이름 조건에 걸리지 않습니다. 하위 집합을 만들거나 고치면 이름을 바꿔야 하므로 이 ADR을 다시 씁니다.
  - THIRD_PARTY_NOTICES와 SBOM에 두 글꼴을 구성 요소로 올리고 라이선스 원문을 고지에 넣습니다.
- **제공:** styles.css의 `@font-face`가 WOFF2를 참조하고 Vite가 내용 해시 이름의 자산으로 내보냅니다. 같은 출처의 `/ui/assets/`에서 제공하며 기존 캐시 규칙(불변 1년)을 따릅니다.
  - `font-display: swap`으로 글꼴을 받기 전에도 시스템 글꼴로 글자를 보여줍니다.
  - 기존 시스템 글꼴 목록은 대체 글꼴로 그대로 둡니다.
- **CSP:** UI 응답의 CSP에 `font-src 'self'`를 더합니다. data: URI는 허용하지 않으며, Vite 설정의 `assetsInlineLimit: 0`으로 어떤 자산도 data: URI로 바뀌지 않습니다. UI 서버는 Go 기본 형식표에 없는 WOFF2를 `font/woff2`로 직접 지정합니다.
- **SBOM:** 구성 요소의 해시는 공식 압축 파일의 SHA-256이고, 넣은 파일의 해시는 `gatewhale:font_files_sha256` 속성에 적습니다. 구성 요소는 압축 파일 안의 일부 파일입니다.

## 검증과 영향

- S7-06에서 `make check`, `make ui-check`, `make notices-check`를 실행해 통과했습니다. 빌드 결과에 WOFF2 여섯 개가 내용 해시 이름의 자산으로 나오고 CSS에 data: URI가 없음을 확인했으며, UI 서버 시험이 CSP의 `font-src 'self'`와 WOFF2 형식을, SBOM 도구 시험이 글꼴 해시와 잠금의 일치를 확인합니다.
- 첫 화면을 열 때 글꼴을 최대 약 1.4 MiB 더 받습니다(파일 크기의 합이며 측정한 전송량이 아닙니다). 릴리스는 UI 빌드 결과에 LICENSE.txt를 넣지 않으므로 OFL 고지는 릴리스 산출물의 THIRD_PARTY_NOTICES로 합니다. 브라우저는 쓰는 굵기만 받습니다. 실제 화면에서 글꼴이 적용되는지는 S7-07의 브라우저 확인에서 봅니다.
- 데이터 경로와 관리 API에는 영향이 없습니다.

## 되돌리기와 후속 작업

- `@font-face`와 `ui/src/fonts`를 지우고 CSP의 `font-src`를 빼면 시스템 글꼴로 돌아갑니다. 고지와 SBOM 항목도 함께 지웁니다.
- 글꼴 버전을 올릴 때는 공식 릴리스에서 다시 받아 해시를 바꾸고 이 ADR을 고칩니다.
- 영향받는 문서와 파일: docs/08 7절, ui/src/styles.css, internal/uiserve, deploy/versions.lock.yaml, tools/release, THIRD_PARTY_NOTICES입니다.
