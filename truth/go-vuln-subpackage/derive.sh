#!/bin/sh
# go-vuln-subpackage 정답 재도출(go1.27.4, 빌드 타깃 linux/amd64).
#   컴포넌트: go list -deps 로 실제 링크되는 모듈을 purl 로 낸다.
#   심볼 표(go tool nm)에 심볼이 하나도 없는 모듈은 링커가 코드를 모두 지운 것이라 뺀다(truth/_lib/go.sh 의 scab_go_shipped).
#   도달성: notes 의 빌드 명령(CGO_ENABLED=0 go build -trimpath -ldflags=-buildid=)으로 바이너리를 만들고
#   go list -deps 의 패키지 목록과 go tool nm 심볼 표로 다섯 권고의 라벨을 대조한다. 영향 패키지와 심볼은
#   OSV 레코드의 ecosystem_specific.imports(정답 notes 에 옮겨 적은 것)다. 라벨이 다르면 종료 코드 1.
# 이미지와 모듈 내려받기 방식은 truth/_lib/go.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/go.sh"
scab_go_work fixtures/go-vuln-subpackage

scab_go_run "$GO_IMAGE_1_27_4" "go version >&2
  $GO_LIST_DEPS_PURLS > /w/purls.txt
  go list -deps . > /w/pkgs.txt
  go build -trimpath -ldflags=-buildid= -o /w/app .
  go tool nm /w/app > /w/nm.txt"
log "빌드한 바이너리 sha256 $(shasum -a 256 "$WORK/app" | cut -d' ' -f1)"

L() { scab_expected_label expected/go-vuln-subpackage.json "$1"; }
P=github.com/jackc/pgx/v5
E='github\.com/jackc/pgx/v5'
scab_reach_check "$(L GHSA-fqpg-rq76-99pq)" GHSA-fqpg-rq76-99pq "$P/pgconn"   "$E/pgconn\.\(\*Pipeline\)\.Sync"
scab_reach_check "$(L CVE-2024-27304)" CVE-2024-27304      "$P/pgconn"   "$E/pgconn\.Connect|$E/pgconn\.ConnectConfig|$E/pgproto3\.\(\*[A-Za-z]+\)\.Encode"
scab_reach_check "$(L CVE-2026-33815)" CVE-2026-33815      "$P/pgproto3" "$E/pgproto3\.\(\*Backend\)\.Receive|$E/pgproto3\.\(\*Bind\)\.Decode"
scab_reach_check "$(L CVE-2026-33816)" CVE-2026-33816      "$P/pgproto3" "$E/pgproto3\.\(\*Backend\)\.Receive|$E/pgproto3\.\(\*FunctionCall\)\.Decode"
scab_reach_check "$(L CVE-2026-41889)" CVE-2026-41889      "$P/internal/sanitize"

log "x/crypto, x/text 패키지: $(grep -E "^golang.org/x/(crypto|text)" "$WORK/pkgs.txt" | tr "\n" " ")"
scab_go_shipped < "$WORK/purls.txt"
exit "$REACH_FAIL"
