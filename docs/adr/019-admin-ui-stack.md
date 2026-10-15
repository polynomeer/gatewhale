# ADR019 관리 UI 기술과 인증 방식

상태는 채택입니다. 작성일은 2026년 10월 15일이며 작성자는 polynomeer와 Claude Code입니다. S5-02의 결정이며 기술과 Node 버전, 인증 방식은 사용자가 정했습니다.

## 해결할 문제

docs/08은 React와 TypeScript를 제안하고, 모든 기능이 같은 관리 API를 쓰며, 토큰을 URL에 넣지 않고, 쿠키 기반 BFF를 쓰면 CSRF 방어를 따로 구현하라고 정합니다. 관리 API는 OIDC Bearer 토큰을 검증합니다(ADR016). 빌드 도구, 정확한 버전, Node 버전, 브라우저 로그인 방식이 정해지지 않았습니다.

## 검토한 대안

| 항목 | 대안 | 판단 |
|---|---|---|
| 화면 | React 19와 TypeScript, Vite | 문서 제안이며 사용자 선택입니다 |
| 화면 | Go html/template 서버 렌더링 | 의존성이 없지만 문서 제안과 다르고 상호작용 화면 구현 비용이 큽니다 |
| 인증 | 브라우저 OIDC 인가 코드와 PKCE, 메모리 토큰 | 기존 Bearer API를 그대로 쓰고 서버에 세션 저장과 CSRF 방어가 필요 없습니다. 새로고침하면 다시 로그인합니다. 사용자 선택입니다 |
| 인증 | 쿠키 BFF | 토큰이 브라우저에 없지만 서버 세션, 클라이언트 비밀 보관, CSRF 방어가 필요합니다 |
| Node | 24 LTS | Vitest 5와 Vite 플러그인이 지원하고 지원 기간이 깁니다. 사용자 선택입니다 |

## 결정과 근거

- 의존성은 정확한 버전으로 고정하고 package-lock.json의 무결성 해시로 설치합니다. 모두 공개 후 2주 이상 지난 버전입니다: react와 react-dom 19.3.0, typescript 7.0.2, vite 8.3.1, @vitejs/plugin-react 6.1.1, vitest 5.0.3, jsdom 30.1.1, @testing-library/react 16.3.3, @testing-library/dom 10.4.2, @types/react와 @types/react-dom 19.3.0입니다. OIDC 라이브러리는 쓰지 않고 PKCE 흐름을 직접 구현해 시험합니다.
- ui/.npmrc는 설치 스크립트를 끄고(ignore-scripts) 정확한 버전 저장을 강제합니다. npm 10.9.2의 피어 해석 결함(Vitest의 선택 피어에서 내부 오류)을 피하려고 legacy-peer-deps를 켭니다. 필요한 피어는 모두 package.json에 직접 적었으므로 자동 피어 설치에 기대지 않습니다. 잠금 파일에서 설치 스크립트가 있는 패키지는 macOS 전용 선택 의존성 fsevents 2.3.3 하나이며 ignore-scripts가 실행을 막습니다.
- Node는 24 LTS로 고정합니다(ui/.nvmrc, engines). make check는 Go만 쓰고 UI는 `make ui-install`과 `make ui-check`로 따로 검사합니다.
- 제어 서버가 `-ui-dir`의 빌드 결과를 /ui/에 같은 출처로 제공하므로 CORS가 필요 없습니다. CSP는 default-src 'none'에 스크립트와 스타일은 자기 출처만, 연결은 자기 출처와 OIDC 발급자 출처만 허용하고 프레임 삽입을 막습니다. /ui/config.json은 발급자, 공개 클라이언트 ID, 범위만 담습니다.
- 브라우저는 발급자 메타데이터의 issuer가 설정과 같아야 따르고, https 엔드포인트만 씁니다. state와 code verifier는 콜백까지만 sessionStorage에 두고 콜백에서 즉시 지우며, 콜백의 code와 state는 처리 전에 주소창에서 지웁니다. 액세스 토큰은 메모리에만 두고 API 호출은 같은 출처의 /v1 경로만, 리다이렉트를 따르지 않고 보내며 401이면 토큰을 버립니다.

## 검증과 영향

- 실행함: UI 단위 시험(RFC 7636 부록 B 예시, 인가 요청 파라미터, 코드 교환과 state 소비, 위조 state 거부, 다른 issuer와 http 엔드포인트 거부, API 클라이언트의 토큰과 리다이렉트와 401 처리, 콜백 코드 제거), 타입 검사, 프로덕션 빌드, Go 정적 제공 시험(CSP와 보안 헤더, 설정 JSON, 디렉터리와 경로 탈출 거부, 캐시 정책)입니다. 결과는 S5-02 증거 줄에 있습니다.
- 이 장비의 Node는 지원하지 않는 v23.10.0이며 UI 시험은 그 위에서 엔진 경고를 감수하고 실행했습니다. Node 24에서의 실행은 미실행입니다.
- 실제 IdP와의 로그인, 토큰 만료와 갱신, 로그아웃 엔드포인트 동작은 미실행입니다. 갱신 토큰은 쓰지 않으므로 만료되면 다시 로그인합니다.

## 되돌리기와 후속 작업

IdP가 공개 클라이언트의 PKCE나 브라우저의 토큰 엔드포인트 호출(CORS)을 허용하지 않으면 BFF로 바꾸는 ADR을 따로 씁니다. 토큰 엔드포인트가 발급자와 다른 출처면 CSP connect-src 설정을 넓히는 플래그가 필요합니다. 의존성 갱신은 같은 2주 규칙과 잠금 파일로 합니다.
