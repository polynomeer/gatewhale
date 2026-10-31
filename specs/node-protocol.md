# GateWhale 노드 제어 계약

이 계약은 v0.1의 내부 프로토콜입니다. 모든 엔드포인트는 노드 전용 mTLS를 요구합니다. 인증서 주체와 node_id가 다르면 403이며 인증 자체에 실패하면 TLS 연결을 종료합니다. 외부 관리 API와 별도 리스너 및 네트워크 경계를 사용합니다.

## 1 목표 상태 조회

GET `/internal/v1/nodes/{node_id}/desired`는 200 JSON을 반환합니다. 최상위 필드는 generation인 0 이상의 정수와 commands 배열입니다. 각 command는 delivery_id, deployment_id, site_id, policy_id, version_id, phase, bundle_digest, bundle_path, proxy_generation, generation, deadline_at을 포함합니다. command의 generation은 그 명령의 노드 generation이고 최상위 generation은 노드에 발급한 가장 높은 값입니다. 모든 ID는 UUID, digest는 소문자 SHA 256, deadline_at은 UTC RFC3339입니다. phase는 prepare 또는 activate입니다.

generation은 노드별 단조 증가하며 노드는 마지막 적용값보다 낮은 목표 상태를 거부합니다. 롤백도 새로운 generation을 사용합니다. 한 응답의 명령은 최대 100개이며 응답 크기는 1 MiB를 넘기지 않습니다. 빈 commands는 작업 없음입니다. 연결 실패 시 1초부터 최대 30초까지 지수 백오프와 지터를 사용합니다. 배포 활성화 기한을 넘기면 제어 서버는 실패로 표시합니다.

prepare와 activate는 서로 다른 delivery_id를 사용합니다. 제어 서버는 준비 ACK를 받은 뒤 해당 노드와 같은 버전 및 digest를 지정한 activate 명령을 보냅니다. 노드가 시작 후 받은 최신 desired의 generation과 함께 명령을 디스크에 기록하므로 프로세스 재시작 후 낮은 세대의 명령을 재적용하지 않습니다.

## 2 번들 다운로드

GET `/internal/v1/bundles/{digest}`는 해당 노드에 허용된 번들을 application/octet-stream으로 제공합니다. Content Length는 최대 32 MiB를 넘지 않아야 하며 노드는 스트리밍 수신 중에도 한도를 적용합니다. 압축 해제 총량은 128 MiB, 파일 수는 10000개로 제한하는 초기 설정입니다. 해시와 서명 검증을 통과하기 전 파일을 활성 디렉터리에 배치하지 않습니다.

manifest.json은 schema_version, site_id, policy_id, policy_version_id, content_hash, engine_version, crs_commit, proxy_generation, files, key_id를 포함합니다. 노드는 서명된 site_id와 policy_id 및 policy_version_id가 명령의 값과 같아야 번들을 받습니다(S4-01). files의 각 항목은 path, size_bytes, sha256입니다. manifest.sig는 manifest.json의 정확한 UTF 8 바이트에 대한 Ed25519 서명으로 제안합니다. 압축 경로에는 절대 경로와 상위 이동 및 심볼릭 링크를 허용하지 않습니다. 알고리즘 변경은 번들 스키마 버전과 ADR로 관리합니다.

## 3 적용 확인

POST `/internal/v1/nodes/{node_id}/acks`의 JSON은 delivery_id, deployment_id, phase, version_id, bundle_digest, proxy_generation, reason_code를 포함합니다. phase는 prepared, active, rejected입니다. 성공에서는 reason_code를 null로, 실패에서는 compile_failed, invalid_signature, incompatible_generation, deadline_exceeded, self_test_failed 중 하나로 설정합니다.

응답은 204입니다. 동일 delivery_id의 정확히 같은 payload는 204이고 다른 payload는 409입니다. 알 수 없는 명령이나 노드 및 사이트 관계는 404입니다. 제어 서버는 prepared를 active로 해석하지 않고 실제 active ACK와 node_policy_state 갱신을 한 트랜잭션으로 수행합니다. 마감 시각이 지났거나 같은 배포와 노드에 더 높은 generation의 명령이 있는 delivery의 ACK는 기록하고 204로 답하지만 배포의 노드 단계를 바꾸지 않으므로 늦거나 순서가 바뀐 ACK가 배포를 되돌리지 못합니다. 늦은 active ACK는 노드가 실제로 그 버전을 실행한다는 뜻이므로 node_policy_state에는 반영하되, 더 높은 generation의 활성화를 덮어쓰지 않습니다.

ACK는 단순 타이머 종료가 아니라 실제 메모리 참조 교체 이후에 보냅니다. 노드가 활성화 직후 종료되어 ACK가 누락되면 재기동 자체 시험과 heartbeat에서 실제 상태를 보고하고 제어 서버가 확인 명령으로 조정합니다. 무조건 활성화 명령을 반복해서 성공으로 처리하지 않습니다.

## 4 상태 보고

POST `/internal/v1/nodes/{node_id}/heartbeat`는 ready, proxy_generation, active_versions, active_jobs, queue_depth, rss_bytes를 포함합니다. active_jobs와 queue_depth는 실행 중인 검사와 슬롯을 기다리는 검사 수이고, rss_bytes는 엔진 메모리 상한이 재는 값(Go 런타임이 잡은 메모리와 cgroup 사용량에서 비활성 파일 캐시를 뺀 값 중 큰 값)입니다. S7-04a 전의 엔진은 세 값을 모두 0으로 보냅니다. 제어 서버는 active_jobs, queue_depth, rss_bytes와 active_versions의 policy_id, version_id, bundle_digest를 노드별 마지막 보고 한 벌로 저장해 관리 화면에만 보여주며 배포나 준비 판단에 쓰지 않습니다. 실행 중인 엔진의 메모리는 0일 수 없으므로 rss_bytes가 0이면 세 자원 값을 측정 없음으로 저장합니다. 이 저장이 실패해도 heartbeat의 준비 상태는 기록합니다(S7-04a). 프로토콜 필드는 바뀌지 않아 엔진 배포 순서 제약은 없지만, 마이그레이션 0009를 적용한 DB에서는 이전 제어 서버가 기동하지 않으므로 제어 서버를 되돌리려면 DB 복원이 필요합니다. 선택 필드 boot_id와 traffic은 엔진 기동 이후 경로와 정책 버전(route_id, version_id)별 누적 계수(requests, engine_errors, latency_buckets, 그리고 선택 필드 blocked, would_block, refused, incomplete)이며 엔진이 실행 중인 서명 정책 버전으로 판정한 요청만 셉니다. boot_id가 있는 heartbeat의 traffic은 노드의 이전 계수를 대체하며, 항목이 1000개를 넘으면 heartbeat는 받고 계수는 버립니다. latency_buckets는 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10초 상한의 13개와 그보다 느린 1개, 모두 14개의 비누적 개수이며 합이 requests와 같아야 하고 engine_errors는 requests 이하여야 합니다. blocked는 판정 block, would_block은 탐지 전용에서 서명이 일치해 허용된 요청, refused는 판정 error, incomplete는 검사가 완료되지 않은 요청이며, 없으면 0입니다. blocked, would_block, refused의 합과 incomplete는 각각 requests 이하여야 합니다(ADR027). 이전 제어 서버는 이 필드를 모르는 필드로 거부하므로 제어 서버를 먼저 올리고, 제어 서버를 되돌릴 때는 엔진도 함께 되돌립니다. traffic이 있으면 boot_id(UUID)가 필요하고 boot_id가 바뀌면 계수가 0부터 다시 시작한 것입니다. 선택 필드 events는 엔진 보안 이벤트 큐의 상태이며 queued(큐에서 기다리거나 출력이 가져갔지만 아직 쓰지 못한 이벤트 수)와 dropped(엔진 기동 이후 사유별 누적 손실 수)로 구성합니다. dropped의 사유는 queue_full_pass, queue_full_priority, evicted_pass, encode_error, build_error, write_error, output_stalled이고, 값은 0 이상이며, events가 있으면 boot_id가 필요합니다. 음수나 boot_id 없는 events는 heartbeat를 거부하고, 제어 서버가 모르는 사유가 있으면 heartbeat는 받고 손실 보고만 지웁니다. 제어 서버는 노드의 마지막 events 한 벌만 저장하고, events가 없는 heartbeat를 받으면 그 노드의 이전 보고를 지웁니다. 이 저장이 실패해도 heartbeat의 준비 상태는 기록합니다. 배포 순서는 traffic의 새 필드와 같습니다(ADR028). active_versions는 policy_id, version_id, bundle_digest, content_hash로 구성한 배열입니다. 초기 주기는 5초, 최대 배열 크기는 1000입니다. 응답은 204이고 last_seen_at은 제어 서버 수신 시각입니다. 제어 서버는 보고된 proxy_generation을 노드 행에 기록하고 배포와 롤백 생성 시 대상 노드가 사이트의 현재 프록시 세대를 보고했는지 확인합니다(docs/07 3절).

ready=true 보고만으로 데이터 노드의 준비 상태를 신뢰하지 않습니다. 로컬 헬스 검사와 로드밸런서 상태 및 실제 합성 요청을 함께 확인합니다. 노드 API에는 사용자 요청 원문을 전송하지 않습니다.

## 5 노드 에이전트 동작

노드 에이전트는 엔진 프로세스 안의 별도 고루틴으로 실행하며 요청 경로는 에이전트를 호출하지 않습니다(S4-03). 명령마다 서명과 해시와 호환성 확인, 정책 문서의 사이트 확인, 기존 활성 정책과 함께 컴파일, 정상 합성 요청 자체 시험을 마친 뒤에만 번들을 로컬 캐시에 씁니다. prepare는 활성 정책을 바꾸지 않습니다. activate는 이전 스냅샷의 드레인을 기다려 메모리 참조를 교체하고, 활성 기록을 디스크에 쓴 뒤 active ACK를 보냅니다. 같은 정책에 대해 활성 버전보다 낮은 command generation의 activate는 incompatible_generation으로 거부합니다.

로컬 캐시는 소유자만 쓸 수 있는 디렉터리이며 번들은 digest 이름으로, 정책별 활성 기록과 처리한 generation 및 보내지 못한 ACK는 별도 파일로 둡니다. 모든 파일은 임시 파일과 이름 변경으로 교체합니다. 재기동 시 활성 기록의 번들을 다시 검증하며, state 파일을 읽을 수 없으면 활성 기록의 가장 높은 generation을 하한으로 씁니다. 캐시를 복원하지 못한 동안에는 명령을 처리하지 않고, 읽을 수 없는 기록이 있으면 번들을 지우지 않습니다. 하나라도 실패하거나 유효한 정책이 없으면 준비 상태가 되지 않고 요청은 실패 차단됩니다. 같은 정책의 새 activate가 성공하면 다시 준비 상태가 됩니다. production 프로필은 서명 번들만 적재하고 로컬 정책 디렉터리는 development 프로필에서만 허용합니다.

필드 형식이 잘못된 명령은 값을 되돌려 보낼 수 없으므로 ACK 없이 건너뛰고 기록합니다. ACK는 보내기 전에 디스크에 기록하고 204, 404, 409를 받으면 지웁니다. heartbeat는 명령 처리와 독립적으로 마지막 상태를 보냅니다.
