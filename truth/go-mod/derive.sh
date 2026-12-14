#!/bin/sh
# go-mod 정답 재도출: 빌드 타깃 linux/amd64 에서 실제 링크되는 모듈(go list -deps, go1.27.4).
# 대조용으로 windows/amd64 의 링크 모듈도 stderr 에 남긴다(mousetrap 은 windows 에서만 링크).
# go build 로 실행 파일을 만들어 빌드 정보(go version -m)가 go list -deps 와 같은지 대조하고, 실행 파일의 심볼 표(go tool nm)에서
# 링커가 코드를 모두 지워 심볼이 하나도 없는 모듈은 뺀다(truth/_lib/go.sh 의 scab_go_shipped).
# 이미지와 모듈 내려받기 방식은 truth/_lib/go.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/go.sh"
scab_go_work fixtures/go-mod

OUT=$(scab_go_run "$GO_IMAGE_1_27_4" "go version >&2; $GO_LIST_DEPS_PURLS")
scab_go_run "$GO_IMAGE_1_27_4" 'go build -trimpath -o /w/app . && go version -m /w/app && go tool nm /w/app > /w/nm.txt' > "$WORK/buildinfo.txt"
BIN=$(scab_go_buildinfo_purls < "$WORK/buildinfo.txt")
if [ "$(printf "%s\n" "$BIN" | LC_ALL=C sort)" != "$(printf "%s\n" "$OUT" | LC_ALL=C sort)" ]; then
  log "빌드 정보와 go list -deps 가 다르다: 빌드 정보 $(echo $BIN), go list -deps $(echo $OUT)"
  exit 1
fi
log "go build 성공, 빌드 정보 모듈이 go list -deps 와 같다"
WIN=$(SCAB_GOOS=windows scab_go_run "$GO_IMAGE_1_27_4" "$GO_LIST_DEPS_PURLS")
log "windows/amd64 링크 모듈(대조): $(echo $WIN)"
echo "$OUT" | scab_go_shipped
