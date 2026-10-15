# GateWhale — Claude Code 지침

@AGENTS.md

## 작업 방식

- 진행할 작업은 docs/work_plan.md에서 고릅니다. 자동 실행은 `/next-task` 스킬을 사용하며 한 작업이 한 커밋입니다.
- 단계 종료 작업을 끝내면 다음 단계로 넘어가지 않고 사람 검토를 위해 멈춥니다.
- 막히면 추측 구현 대신 docs/work_plan.md 10절 차단 기록에 남기고 멈춥니다.
- 데이터 경로와 보안 동작을 바꾼 커밋 전에는 invariant-reviewer 서브에이전트로 검토합니다.
- 문서와 보고서는 기존 문서처럼 한국어로 씁니다. 코드 식별자와 코드 주석 및 커밋 메시지는 영어로 씁니다.

## 커밋 규칙

커밋 메시지는 영어 Conventional Commits 형식입니다. 전체 규칙은 아래 파일이며 `.githooks/commit-msg`가 형식을 검사합니다.

@CONTRIBUTING.md

- 커밋은 작업 단위로 합니다. 훅을 우회하는 `--no-verify`를 쓰지 않습니다.
- `git push`, 원격 저장소 생성, PR 게시, 태그 게시는 사용자가 직접 하거나 명시적으로 요청한 경우에만 합니다.

## 명령

S0-01 이후 Makefile이 생기면 아래 명령을 사용합니다. 아직 없으면 해당 작업에서 만듭니다.

- `make check` 형식, 정적 분석, 단위 시험, 스키마 검증입니다. 모든 커밋 전에 실행합니다.
- `make test-integration` Docker Compose 기반 통합 시험입니다. 데이터 경로 변경 시 실행합니다. 장비 부하로 200 ms 메시지 예산 초과 504가 잦으면 `GW_MESSAGE_TIMEOUT=1s`를 붙이고 커밋 본문과 보고서에 그 값을 적습니다(B-01).
- `make test-differential` 호스트의 python3, node, ruby로 백엔드 해석을 WAF와 비교합니다. 파서를 바꾸면 실행합니다.
- `go test`를 직접 실행할 때는 `-tags no_fs_access`를 붙입니다. 없으면 Coraza 엔진이 기동을 거부합니다.
- 시험 명령의 종료 코드를 확인한 뒤 결과를 기록합니다. 실행하지 않은 시험은 커밋 본문과 보고서에 not run 또는 미실행으로 적습니다.

## 저장소 지도

- docs 01부터 15는 설계 기준이고 docs/work_plan.md는 진행 기록입니다.
- specs는 기계 판독 계약입니다. 바꾸면 예제와 시험과 문서를 같은 커밋에서 맞춥니다.
- templates의 보고서 양식을 복사해 reports 아래에 실제 결과를 씁니다.
- ADR은 templates/adr.md를 복사해 docs/adr/NNN-title.md로 씁니다.
