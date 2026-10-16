# 보안 정책

GateWhale의 보안 취약점은 공개 이슈나 PR로 올리지 말고 비공개로 알려 주세요.

## 제보 방법

GitHub 저장소 polynomeer/gatewhale의 Security 탭에서 "Report a vulnerability"를 눌러 비공개 취약점 제보를 만듭니다. 주소는 https://github.com/polynomeer/gatewhale/security/advisories/new 입니다. 영어나 한국어로 씁니다.

제보에는 다음을 적어 주세요.

- 영향받는 버전이나 커밋과 구성(Envoy 설정, 정책, 프로필)입니다.
- 재현 절차와 기대한 동작 및 실제 동작입니다.
- 원본 서버에 요청이 도달했는지, 검사를 우회했는지, 로그에 비밀 값이 남았는지 같은 영향입니다.

실제 운영 데이터나 비밀 값, 다른 사람의 시스템에 보낸 공격 기록은 첨부하지 말아 주세요.

## 처리 절차

1. 제보를 받으면 7일 안에 접수를 알리고 재현 여부를 확인합니다.
2. 영향과 심각도를 정하고 수정 계획과 예상 일정을 알립니다.
3. 수정은 비공개 브랜치에서 준비하고 docs/10의 해당 시험과 회귀 시험을 추가합니다.
4. 수정 릴리스를 낸 뒤 GitHub 보안 권고를 공개하고 제보자가 원하면 이름을 밝힙니다.

## 지원 범위

GateWhale은 아직 정식 릴리스가 없습니다. 제보는 main 브랜치의 최신 커밋을 기준으로 받습니다. 다음 경우는 보안 결함으로 다룹니다.

- 최종 허용 전에 원본 서버가 헤더나 본문을 받습니다.
- 검사 실패, 파싱 실패, 부분 처리가 허용으로 바뀝니다.
- 토큰, 원문 본문, 비밀 필드가 로그에 남습니다.
- 관리 API나 노드 API의 권한 경계를 넘습니다.

CRS 규칙이 특정 공격을 탐지하지 못하는 경우는 CRS 프로젝트의 탐지 범위일 수 있으며 함께 검토합니다.

## Reporting in English

Please report vulnerabilities privately through GitHub's private vulnerability reporting for polynomeer/gatewhale (Security tab, "Report a vulnerability"). Do not open public issues for security problems.
