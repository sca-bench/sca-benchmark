#!/bin/sh
# go-mod 정답 재도출: 빌드 타깃 linux/amd64 에서 실제 링크되는 모듈(go list -deps, go1.27.4).
# 대조용으로 windows/amd64 의 링크 모듈도 stderr 에 남긴다(mousetrap 은 windows 에서만 링크).
# 이미지와 모듈 내려받기 방식은 truth/_lib/go.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/go.sh"
scab_go_work fixtures/go-mod

OUT=$(scab_go_run "$GO_IMAGE_1_27_4" "go version >&2; $GO_LIST_DEPS_PURLS")
WIN=$(SCAB_GOOS=windows scab_go_run "$GO_IMAGE_1_27_4" "$GO_LIST_DEPS_PURLS")
log "windows/amd64 링크 모듈(대조): $(echo $WIN)"
echo "$OUT"
