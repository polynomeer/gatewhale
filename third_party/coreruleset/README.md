# OWASP CRS (vendored)

| 항목 | 값 |
|---|---|
| 버전 | v4.25.2, 4.25 LTS 계열 패치입니다 |
| 원본 | https://github.com/coreruleset/coreruleset |
| commit | b9818c3718bc75b99403aed6c4b23773004c5412이며 서명된 태그 v4.25.2가 가리킵니다. 2026-10-13에 GitHub 서명 검증 valid를 확인했습니다 |
| 포함 파일 | rules/, crs-setup.conf.example, LICENSE만 수정 없이 복사했습니다 |
| 트리 해시 | deploy/versions.lock.yaml의 crs_tree_sha256입니다 |
| 라이선스 | Apache License 2.0, LICENSE 파일입니다 |

파일을 직접 수정하지 않습니다. 예외는 GateWhale이 별도 설정으로 생성합니다(docs/05 4절). 갱신 절차는 docs/adr/002-coraza-crs.md에 있습니다. 트리 해시는 Go 밖에서도 다음 명령으로 다시 계산할 수 있습니다.

```bash
cd third_party/coreruleset && find LICENSE crs-setup.conf.example rules -type f | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256
```

## 회귀 시험

tests/regression/tests는 같은 커밋의 CRS 회귀 시험 YAML 321개입니다(S5-04a, ADR020). GitHub API의 커밋 트리에서 각 파일을 내려받아 git blob 해시가 트리와 같은지 확인한 뒤 복사했으며 Python 보조 스크립트와 skeleton 파일은 넣지 않았습니다. 이 디렉터리는 바이너리에 포함하지 않고(embed 대상 아님) 트리 해시는 tests_test.go가 확인합니다.
