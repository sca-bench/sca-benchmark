#!/bin/sh
# go-midsize 정답 재도출: 빌드 타깃 linux/amd64 에서 실제 링크되는 모듈(go list -deps, go1.27.4).
# 실제로 빌드되는지 go build 로 확인하고, 빌드 정보(go version -m)의 모듈 목록이 go list -deps 와 같은지 대조한다.
# 대조용으로 windows/amd64 에만 링크되는 모듈과, 모듈 그래프(go list -m all)에 있으나 linux 빌드에
# 링크되지 않는 모듈을 stderr 에 남긴다.
# 마지막으로 실행 파일의 심볼 표(go tool nm)를 보고, 링커가 코드를 모두 지워 심볼이 하나도 없는 모듈은 뺀다
# (truth/_lib/go.sh 의 scab_go_shipped).
# 이미지와 모듈 내려받기 방식은 truth/_lib/go.sh 머리말을 본다. 이 fixture 는 모듈이 많아 컨테이너 메모리를
# 2 GB 로 제한한다(scab_go_run 과 같은 설정에 --memory 2g 만 더한다).
# 참고: 2026-12-13 사내 프록시 환경에서 proxy.golang.org 의 github.com/microcosm-cc/bluemonday v1.0.27 zip 이
# 매번 중간에 끊겼다. 이때는 SCAB_GOMODCACHE 에 그 모듈이 있는 Go 모듈 캐시를 주어 실행한다(go.sum 해시 검증은 같다).
set -eu
. "$(dirname "$0")/../_lib/go.sh"
scab_go_work fixtures/go-midsize

midsize_run() {
  # shellcheck disable=SC2086
  docker run --rm --memory 2g --user "$(id -u):$(id -g)" $SCAB_CA_DOCKER_ARGS \
    -v "$WORK:/w" -v "$PROXY_DIR:/goproxy:ro" -w /w/src \
    -e HOME=/w/home -e GOCACHE=/w/home/gocache -e GOMODCACHE=/w/home/gomod \
    -e GOPROXY="$GOPROXY_VALUE" -e GOFLAGS="-mod=readonly -modcacherw" \
    -e GOTOOLCHAIN=local -e GOTELEMETRY=off -e CGO_ENABLED=0 \
    -e GOOS="${SCAB_GOOS:-linux}" -e GOARCH="${SCAB_GOARCH:-amd64}" \
    "$GO_IMAGE_1_27_4" sh -c "$*"
}

OUT=$(midsize_run "go version >&2; $GO_LIST_DEPS_PURLS")
midsize_run 'go build -trimpath -o /w/glow . && go version -m /w/glow && go tool nm /w/glow > /w/nm.txt' > "$WORK/buildinfo.txt"
BIN=$(scab_go_buildinfo_purls < "$WORK/buildinfo.txt")
if [ "$BIN" != "$OUT" ]; then
  log "빌드 정보와 go list -deps 가 다르다"
  printf '%s\n' "$BIN" > "$WORK/bin.txt"; printf '%s\n' "$OUT" > "$WORK/out.txt"
  diff "$WORK/out.txt" "$WORK/bin.txt" >&2 || true
  exit 1
fi
log "go build 성공, 빌드 정보 모듈 $(printf '%s\n' "$BIN" | wc -l | tr -d ' ')개가 go list -deps 와 같다"

WIN=$(SCAB_GOOS=windows midsize_run "$GO_LIST_DEPS_PURLS")
ALL=$(midsize_run 'go list -m -f "{{if not .Main}}pkg:golang/{{.Path}}@{{.Version}}{{end}}" all | sort -u')
printf '%s\n' "$OUT" > "$WORK/linux.txt"
log "windows/amd64 에만 링크되는 모듈(대조): $(printf '%s\n' "$WIN" | grep -vxF -f "$WORK/linux.txt" | tr '\n' ' ')"
log "모듈 그래프에 있으나 linux/amd64 빌드에 링크되지 않는 모듈: $(printf '%s\n' "$ALL" | grep -vxF -f "$WORK/linux.txt" | tr '\n' ' ')"
echo "$OUT" | scab_go_shipped
