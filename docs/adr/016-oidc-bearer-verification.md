# ADR016 관리 API의 OIDC Bearer 토큰 검증

상태는 채택입니다. 작성일은 2026년 10월 15일이며 작성자는 polynomeer와 Claude Code입니다. S3-07에서 정한 새 의존성입니다.

## 해결할 문제

docs/07 1절은 모든 관리 요청이 Bearer 인증을 쓰고, 서버가 OIDC의 issuer, audience, 만료, 서명 키를 검증해 토큰 subject를 사이트 권한과 연결하라고 정합니다. 서명 알고리즘 혼동(none, HS256과 공개 키), 키 교체, 시계 처리 같은 JWT 검증의 함정을 직접 구현하지 않아야 합니다.

## 검토한 대안

| 대안 | 판단 |
|---|---|
| github.com/coreos/go-oidc/v3 v3.21.0(2026-09-01 공개) | OIDC 발견, JWKS 원격 키 집합과 교체, issuer와 audience와 만료 검증, 허용 알고리즘 목록을 제공합니다. go-jose v4.1.4와 golang.org/x/oauth2 v0.36.0을 가져옵니다. Apache-2.0입니다 |
| golang-jwt/jwt v5에 JWKS 처리를 직접 작성 | 키 조회와 교체, 발견을 직접 만들어야 합니다 |
| 직접 구현 | 위험이 큽니다 |

## 결정과 근거

go-oidc v3.21.0을 씁니다. 검증기는 ClientID로 audience를 확인하고 서명 알고리즘을 RS256과 ES256으로 제한합니다. -oidc-jwks-url을 주면 그 키 집합을 쓰고, 없으면 issuer에서 발견합니다. go-jose의 최신 v4.1.6은 2026-10-14 공개라 쓰지 않고 go-oidc가 요구하는 v4.1.4를 씁니다. 토큰은 HTTP Authorization 헤더 하나에서만 읽고, 거부 이유는 응답에 넣지 않습니다. TLS 없이 듣는 것은 루프백 주소만 허용하고 데이터베이스 URL은 환경 변수로만 받습니다.

go-oidc는 캐시한 키로 서명이 확인되지 않으면 키 집합을 다시 내려받으므로, 위조 토큰마다 내려받기가 일어나지 않게 HTTP 전송 계층에서 URL마다 10초에 한 번만 가져오게 제한합니다(api.KeyFetchLimiter). 키 교체는 최대 10초 늦게 반영됩니다. 인증 스킴 이름은 대소문자를 구분하지 않고, Authorization 헤더가 둘 이상이거나 토큰에 공백이나 쉼표가 있으면 거부합니다.

역할은 site_memberships에서 읽습니다. 사이트 생성은 -install-owners의 설치 owner만 할 수 있고 생성자는 그 사이트의 owner가 됩니다. 역할이 없는 사이트와 그 하위 개체는 404, 역할이 낮으면 403입니다.

## 검증과 영향

- 실행함: `make test-postgres`의 API 시험이 로컬 RSA 키로 서명한 토큰으로 서명 키, issuer, audience, 만료와 만료 없음, 미래 nbf, alg none과 HS256, subject를 검증하고 역할과 사이트 격리 및 problem+json 응답을 확인합니다. 키 내려받기 제한은 단위 시험으로 확인합니다. 결과는 S3-07 증거 줄에 있습니다.
- 미실행: 실제 IdP와의 발견 연동과 키 교체는 배포 단계에서 확인합니다.

## 되돌리기와 후속 작업

go-oidc나 go-jose에 보안 수정이 나오면 두 주 이상 지난 버전으로 올리고 같은 시험을 다시 수행합니다.
