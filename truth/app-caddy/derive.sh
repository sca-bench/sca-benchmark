#!/bin/sh
# app-caddy 정답 재도출: Caddy v2.11.9(고정 커밋, 원격 소스 fixture)를 빌드 타깃 linux/amd64 로 빌드할 때 실제
# 링크되는 모듈(go list -deps ./cmd/caddy, go1.27.4, CGO_ENABLED=0)을 낸다.
# 소스는 truth/lib/source.sh 로 받아 sha256 을 대조한 사본이다. go build 로 실행 파일을 만들고 그 빌드 정보
# (go version -m)의 모듈 목록이 go list -deps 와 같은지 대조한다. 대조용으로 windows/amd64 에만 링크되는 모듈과,
# 모듈 그래프(go list -m all)에 있으나 linux 빌드에 링크되지 않는 모듈 수를 stderr 에 남긴다.
# 마지막으로 실행 파일의 심볼 표(go tool nm)를 보고, 링커가 코드를 모두 지워 심볼이 하나도 없는 모듈을 뺀 목록을 낸다.
# SCAB_TRUTH_LICENSES 에 파일 경로를 주면 링크 모듈마다 라이선스 파일 판정(truth/_lib/golicense)을 그 파일에 쓴다.
# 이미지와 모듈 내려받기 방식은 truth/_lib/go.sh 머리말을 본다. 모듈이 많아 컨테이너 메모리를 3 GB 로 둔다.
# 실행 시간은 빈 모듈 캐시에서 약 2분이다(모듈 내려받기 포함).
set -eu
. "$(dirname "$0")/../_lib/go.sh"
. "$ROOT/truth/lib/source.sh"
SRC=$(scab_fixture_src app-caddy)
scab_go_work "$SRC"
cp -R "$ROOT/truth/_lib/golicense" "$WORK/golicense"
# 빌드 임시 파일(GOTMPDIR)도 작업 디렉토리에 둔다. 컨테이너 쓰기 계층(VM 디스크)이 차 있어도 빌드가 실패하지 않게 한다.
mkdir -p "$WORK/home/tmp"

caddy_run() {
  # shellcheck disable=SC2086
  docker run --rm --memory 3g --user "$(id -u):$(id -g)" $SCAB_CA_DOCKER_ARGS \
    -v "$WORK:/w" -v "$PROXY_DIR:/goproxy:ro" -w /w/src \
    -e HOME=/w/home -e GOCACHE=/w/home/gocache -e GOMODCACHE=/w/home/gomod -e GOTMPDIR=/w/home/tmp \
    -e GOPROXY="$GOPROXY_VALUE" -e GOFLAGS="-mod=readonly -modcacherw" \
    -e GOTOOLCHAIN=local -e GOTELEMETRY=off -e CGO_ENABLED=0 \
    -e GOOS="${SCAB_GOOS:-linux}" -e GOARCH="${SCAB_GOARCH:-amd64}" \
    "$GO_IMAGE_1_27_4" sh -c "$*"
}

LIST='go list -deps -f "{{with .Module}}{{if not .Main}}{{if .Replace}}{{if .Replace.Version}}pkg:golang/{{.Replace.Path}}@{{.Replace.Version}}{{end}}{{else}}pkg:golang/{{.Path}}@{{.Version}}{{end}}{{end}}{{end}}" ./cmd/caddy | sort -u'
# 컨테이너(busybox)와 실행 기기의 sort 순서가 로케일에 따라 다르므로 비교 전에 둘 다 C 로케일로 정렬한다.
OUT=$(caddy_run "go version >&2; $LIST" | LC_ALL=C sort -u)
caddy_run 'go build -trimpath -o /w/caddy ./cmd/caddy && go version -m /w/caddy && go tool nm /w/caddy > /w/nm.txt' > "$WORK/buildinfo.txt"
BIN=$(scab_go_buildinfo_purls < "$WORK/buildinfo.txt" | LC_ALL=C sort -u)
if [ "$BIN" != "$OUT" ]; then
  log "빌드 정보와 go list -deps 가 다르다"
  printf '%s\n' "$BIN" > "$WORK/bin.txt"; printf '%s\n' "$OUT" > "$WORK/out.txt"
  diff "$WORK/out.txt" "$WORK/bin.txt" >&2 || true
  exit 1
fi
log "go build 성공, 빌드 정보 모듈 $(printf '%s\n' "$BIN" | wc -l | tr -d ' ')개가 go list -deps 와 같다"

printf '%s\n' "$OUT" > "$WORK/linux.txt"

# 링커가 코드를 모두 지운 모듈을 뺀다. 심볼 표(go tool nm)의 패키지 경로를 가장 긴 모듈 경로 접두로 모듈에 대응시키고,
# 심볼이 하나도 없는 모듈은 빌드 정보에는 남지만 배포물에 코드가 없으므로 정답에서 제외한다(android-app 의 R8 제거와 같은 기준).
# 표준 라이브러리가 자체로 복사해 둔 vendor/ 경로는 모듈 코드가 아니므로 대응시키지 않는다.
scab_go_nm_pkgs < "$WORK/nm.txt" | sed 's/%2e/./g' | grep -v '^vendor/' > "$WORK/pkgs.txt"
printf '%s\n' "$OUT" | sed 's#^pkg:golang/##; s#@.*##' > "$WORK/modpaths.txt"
awk 'NR == FNR { mods[$0] = 1; next }
     { best = ""; for (m in mods) if (($0 == m || index($0, m "/") == 1) && length(m) > length(best)) best = m
       if (best != "") hit[best] = 1 }
     END { for (m in hit) print m }' "$WORK/modpaths.txt" "$WORK/pkgs.txt" | LC_ALL=C sort > "$WORK/withsym.txt"
NOSYM=$(printf '%s\n' "$OUT" | while read -r p; do m=${p#pkg:golang/}; m=${m%@*}; grep -qxF "$m" "$WORK/withsym.txt" || printf '%s ' "$p"; done)
log "빌드 정보에는 있으나 심볼이 없어 제외하는 모듈: ${NOSYM:-없음}"
SHIPPED=$(printf '%s\n' "$OUT" | while read -r p; do m=${p#pkg:golang/}; m=${m%@*}; grep -qxF "$m" "$WORK/withsym.txt" && printf '%s\n' "$p"; done)
log "배포물에 코드가 남은 모듈 $(printf '%s\n' "$SHIPPED" | grep -c .)개"
WIN=$(SCAB_GOOS=windows caddy_run "$LIST")
ALL=$(caddy_run 'go list -m -f "{{if not .Main}}pkg:golang/{{.Path}}@{{.Version}}{{end}}" all | sort -u')
log "windows/amd64 에만 링크되는 모듈(대조): $(printf '%s\n' "$WIN" | grep -vxF -f "$WORK/linux.txt" | tr '\n' ' ')"
log "모듈 그래프 $(printf '%s\n' "$ALL" | grep -c .)개 가운데 linux/amd64 빌드에 링크되지 않는 모듈 $(printf '%s\n' "$ALL" | grep -vxF -f "$WORK/linux.txt" | grep -c .)개"

# 판정 프로그램은 실행 기기의 플랫폼으로 빌드해 실행한다(교차 빌드한 amd64 실행 파일을 arm64 에서 돌리지 않는다).
if [ -n "${SCAB_TRUTH_LICENSES:-}" ]; then
  caddy_run 'go list -deps -f "{{with .Module}}{{if not .Main}}pkg:golang/{{.Path}}@{{.Version}}	{{if .Replace}}{{.Replace.Dir}}{{else}}{{.Dir}}{{end}}{{end}}{{end}}" ./cmd/caddy | sort -u > /w/moddirs.tsv && cd /w/golicense && GOOS=$(go env GOHOSTOS) GOARCH=$(go env GOHOSTARCH) go run . < /w/moddirs.tsv' > "$SCAB_TRUTH_LICENSES"
  log "라이선스 판정 $(grep -c . "$SCAB_TRUTH_LICENSES")건 → $SCAB_TRUTH_LICENSES"
fi
echo "$SHIPPED"
