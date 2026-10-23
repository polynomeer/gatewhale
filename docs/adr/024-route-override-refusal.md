# ADR024 경로와 호스트 및 메서드 재지정 요청 거부

상태는 채택입니다. 작성일은 2026년 10월 23일이며 작성자는 polynomeer와 Claude Code입니다. S6-06(T28)의 결정입니다.

## 해결할 문제

T28은 정책 선택과 원본이 받는 경로의 불일치를 거부하라고 정합니다. 정책은 Envoy가 정규화한 :path와 Host로 고른 라우트에서 정해지고, 원본도 같은 정규화 경로를 받습니다. 그런데 S6-06의 탐침에서 두 가지 우회 여지가 확인되었습니다.

- **재지정 헤더가 원본까지 전달되었습니다.** X-Original-URL, X-Rewrite-URL, X-Forwarded-Prefix, X-Forwarded-Host, X-Original-Host, X-HTTP-Method-Override가 여기에 해당합니다. Envoy는 X-Envoy-Original-Path만 지웠습니다.
  - IIS와 Symfony는 X-Original-URL을 실제 경로로 읽습니다.
  - Spring은 X-Forwarded-Prefix와 X-Forwarded-Host를 읽습니다.
  - 많은 프레임워크가 메서드 재지정 헤더를 따릅니다.
  - 그래서 원본이 정책과 다른 경로, 호스트, 메서드로 요청을 처리할 수 있습니다. 예를 들어 탐지 전용 라우트로 검사된 요청이 차단 라우트의 경로로 처리될 수 있습니다.
- **경로 매개변수(;)가 남을 수 있습니다.** 서블릿 컨테이너는 "..;"를 ".."로 읽습니다. 그래서 "/detect/..;/admin"이 Envoy에서는 /detect 아래로, 원본에서는 /admin으로 갈 수 있습니다.

## 검토한 대안

| 대안 | 판단 |
|---|---|
| Envoy에서 헤더를 지움 | 원본이 헤더를 받지 않지만 조용히 바뀌어 운영자가 원인을 알기 어렵습니다. 정책 검사에서 보이지 않는 차이가 생깁니다 |
| 엔진이 헤더와 경로 매개변수를 거부 | 채택합니다. 400 invalid_input으로 드러나고 탐지 전용에서도 같습니다(INV07). 판정 기록에 남습니다 |
| 원본별 허용 목록 | v0.1은 Envoy가 가장 앞이라 신뢰할 앞단이 없습니다. 운영 요구가 생기면 별도 ADR로 다룹니다 |

## 결정과 근거

- 엔진은 헤더 단계에서 다음 헤더가 있으면 대소문자와 관계없이 400 invalid_input으로 거부합니다. 검사기는 실행하지 않고, 차단과 탐지 전용 모두 같습니다(inspection.RouteOverrideHeaders).
  - 경로 재지정: x-original-url, x-rewrite-url, x-original-uri, x-forwarded-prefix, x-forwarded-path, x-forwarded-uri
  - 호스트, 스킴, 포트 재지정: forwarded(RFC 7239), x-forwarded-host, x-forwarded-server, x-original-host, x-host, x-forwarded-port, x-forwarded-scheme, x-forwarded-ssl
  - 메서드 재지정: x-http-method-override, x-http-method, x-method-override
- 요청 대상의 경로 부분(? 앞)에 ;나 %3B가 있으면 같은 방식으로 거부합니다. 질의의 ;는 폼 문법 검사의 몫입니다.
- 정규화 결과가 정책 선택과 원본 경로에서 같다는 성질은 다음 설정이 만듭니다.
  - normalize_path, merge_slashes false, 인코딩된 슬래시 거부, 포트 제거
  - clear_route_cache와 경로 재작성 금지
  - 이 설정은 기존 시험이 고정합니다.
- Envoy가 스스로 붙이는 X-Forwarded-For와 X-Forwarded-Proto는 목록에 없습니다. use_remote_address가 클라이언트 값을 덮어씁니다.
- 다루지 않는 것은 다음과 같습니다.
  - 질의나 본문의 _method 같은 프레임워크별 메서드 재지정입니다. 정책의 허용 메서드 검사는 요청 줄의 메서드에만 적용됩니다.
  - 목록에 없는 재지정 헤더입니다.
  - 원본 고유의 경로 해석입니다. 정책 선택과 원본 경로가 같다는 성질은 경로를 대소문자 구분으로 한 번만 디코딩하는 원본에서만 성립합니다. 대소문자를 구분하지 않는 원본(IIS 등)이나 두 번 디코딩하는 원본은 v0.1 지원 범위 밖입니다. 그런 원본에는 라우트 일치를 ignore_case로 바꾸는 별도 결정이 필요합니다.

## 검증과 영향

- 실행함: `make check`가 통과했습니다. 재지정 헤더 17개와 경로 매개변수 4가지가 차단과 탐지 전용 모두에서 검사기 실행 전에 400인지 확인했습니다. 같은 요청에서 재지정이 없으면 검사된다는 대조군도 확인했습니다.
- 실행함: `make test-integration GW_MESSAGE_TIMEOUT=1s RUN=TestS6T28`가 s0와 s1 두 묶음에서 통과했습니다. 실제 Envoy에서 확인한 결과는 다음과 같습니다.
  - 재지정 헤더 17개는 루트와 /detect 라우트 모두에서 400이었고 원본 미도달이었습니다.
  - /t28;jsessionid=1, /detect%3Bx/t28, /detect/..%3b/t28는 400으로 원본 미도달이었습니다.
  - /detect/..;/t28는 Envoy가 /t28로 정규화했습니다. 엔진도 원본도 루트 라우트로 일치했습니다.
  - 점 세그먼트, 중복 슬래시, 퍼센트 인코딩된 비예약 문자, 대소문자가 다른 경로 9가지를 보냈습니다. 전달된 모든 경우에서 엔진이 판정한 라우트와 사이트가 원본이 받은 경로로 고른 라우트와 같았습니다. /detect%2Ft28은 400이었습니다.
  - 대소문자가 다른 Host와 포트가 붙은 Host는 같은 사이트로 판정되었습니다. 원본은 포트가 빠진 같은 호스트 이름을 받았습니다. 끝에 점이 붙은 Host와 미등록 Host는 421로 거부되었습니다.
  - 원본 경로는 Go가 한 번 디코딩한 URL 경로입니다. 이 시험은 Envoy의 대소문자 구분 일치를 기준으로 봅니다.
- 영향:
  - 앞단 로드밸런서가 X-Forwarded-Host 같은 헤더를 붙이는 배치에서는 모든 요청이 400이 됩니다. v0.1은 Envoy를 가장 앞에 두는 배치만 지원합니다(docs/03).
  - ;jsessionid 같은 경로 매개변수를 쓰는 서비스는 지원하지 않습니다.
  - 이 헤더를 일부러 보내는 클라이언트도 400을 받습니다. 예를 들어 X-HTTP-Method-Override를 보내는 API 클라이언트, X-HTTP-Method를 보내는 OData 클라이언트, X-Forwarded-Host를 붙이는 CDN이 있습니다.
- 미실행: CRS 회귀 시험의 재분류입니다. 재지정 헤더를 보내는 CRS 시험이 원본 전에 거부될 수 있으며, 새 원본 전달은 생기지 않습니다. 전체 회귀는 S6-12에서 다시 실행합니다.

## 되돌리기와 후속 작업

신뢰할 앞단을 지원하려면 그 앞단의 주소와 헤더를 정책 밖 노드 설정으로 받고, Envoy가 그 값만 받아들이도록 바꾼 뒤 이 ADR을 갱신합니다.
