#!/bin/sh
# binary-go 정답 재도출: 커밋된 바이너리 fixtures/binary-go/app 에 임베드된 buildinfo(go version -m)의 의존 모듈.
# 바이너리의 sha256 과 빌드 설정(GOOS, GOARCH, CGO_ENABLED)은 stderr 에 남긴다.
# 이미지는 truth/_lib/go.sh 머리말을 본다(go version -m 은 실행 기기와 다른 형식의 바이너리도 읽는다).
set -eu
. "$(dirname "$0")/../_lib/go.sh"
scab_go_work fixtures/binary-go/app
log "입력 바이너리 sha256 $(shasum -a 256 "$WORK/src/app" | cut -d' ' -f1)"
scab_go_run "$GO_IMAGE_1_27_4" "go version -m app" > "$WORK/buildinfo.txt"
log "buildinfo: $(head -1 "$WORK/buildinfo.txt"); $(grep -E 'GOOS|GOARCH|CGO_ENABLED|-trimpath|	mod	' "$WORK/buildinfo.txt" | tr -s '\t ' ' ' | tr '\n' ';')"
scab_go_buildinfo_purls < "$WORK/buildinfo.txt"
