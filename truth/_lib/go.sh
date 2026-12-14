#!/bin/sh
# Go fixture 정답 재도출 공통 함수. derive.sh 가 `. "$(dirname "$0")/../_lib/go.sh"` 로 읽는다.
#
# 이미지(공식 golang 이미지, 다중 플랫폼 인덱스의 sha256 해시로 고정, 실행 기기의 기본 플랫폼 변형을 쓴다):
#   GO_IMAGE_1_27_4  golang:1.27.4-alpine  (go1.27.4)
#   GO_IMAGE_1_25_5  golang:1.25.5-alpine  (go1.25.5, go-reach-* 바이너리를 빌드한 판)
# 빌드 타깃은 환경 변수(GOOS, GOARCH, CGO_ENABLED=0)로 교차 지정하므로 실행 기기의 아키텍처와 무관하다.
# GOTOOLCHAIN=local 로 이미지의 Go 를 그대로 쓴다(다른 판을 내려받지 않는다).
#
# 모듈 내려받기: 빈 모듈 캐시에서 시작해 proxy.golang.org 로 받는다. go 명령이 fixture 의 go.sum 해시로
# 검증하며(-mod=readonly, go.sum 에 없는 모듈은 오류), fixture 는 바꾸지 않는다.
# TLS 신뢰: truth/lib/ca.sh 의 CA 묶음을 붙인다(SSL_CERT_FILE). 사내 프록시가 인증서를 바꿔 끼우는 환경용이며
# 연결 신뢰만 바꾸고 정답에는 영향이 없다.
# 선택: SCAB_GOMODCACHE 에 실행 기기의 Go 모듈 캐시 경로를 주면 그 cache/download 를 읽기 전용으로 붙여
# 먼저 찾는다(GOPROXY=file:///goproxy,https://proxy.golang.org). 이때도 go.sum 해시 검증은 같다.
#
# 작업 디렉토리는 $HOME/.cache/scab-truth 아래 임시 디렉토리다(colima 는 홈만 공유한다).
# 컨테이너는 실행 사용자의 uid:gid 로 돌려 산출물을 그대로 지울 수 있게 한다.
set -eu

GO_IMAGE_1_27_4=golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
GO_IMAGE_1_25_5=golang:1.25.5-alpine@sha256:ac09a5f469f307e5da71e766b0bd59c9c49ea460a528cc3e6686513d64a6f1fb

ROOT=$(cd "$(dirname "$0")" && git rev-parse --show-toplevel)
. "$ROOT/truth/lib/ca.sh"

log() { echo "[truth] $*" >&2; }

# scab_go_work <fixture 디렉토리(ROOT 기준) 또는 절대 경로>: 임시 작업 디렉토리를 만들고 fixture 를 WORK/src 로 복사한다.
# 원격 소스 fixture 는 truth/lib/source.sh 의 scab_fixture_src 로 받은 절대 경로를 준다.
scab_go_work() {
  case $1 in /*) _src=$1 ;; *) _src="$ROOT/$1" ;; esac
  [ -e "$_src" ] || { log "fixture 없음: $_src"; exit 2; }
  mkdir -p "$HOME/.cache/scab-truth"
  WORK=$(mktemp -d "$HOME/.cache/scab-truth/XXXXXX")
  trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT INT TERM
  mkdir -p "$WORK/src" "$WORK/home"
  if [ -d "$_src" ]; then cp -R "$_src/." "$WORK/src/"; else cp "$_src" "$WORK/src/"; fi
  GOPROXY_VALUE=https://proxy.golang.org
  PROXY_DIR="$WORK/empty-proxy"; mkdir -p "$PROXY_DIR"
  if [ -n "${SCAB_GOMODCACHE:-}" ] && [ -d "$SCAB_GOMODCACHE/cache/download" ]; then
    PROXY_DIR="$SCAB_GOMODCACHE/cache/download"; GOPROXY_VALUE="file:///goproxy,https://proxy.golang.org"
    log "모듈 캐시 $PROXY_DIR 를 먼저 찾는다"
  fi
}

# scab_go_run <이미지> <sh 명령>: 작업 디렉토리 /w/src 에서 linux/amd64 대상으로 명령을 실행한다.
# GOOS, GOARCH 는 SCAB_GOOS, SCAB_GOARCH 로 바꿀 수 있다.
scab_go_run() {
  _img=$1; shift
  # shellcheck disable=SC2086
  docker run --rm --user "$(id -u):$(id -g)" $SCAB_CA_DOCKER_ARGS \
    -v "$WORK:/w" -v "$PROXY_DIR:/goproxy:ro" -w /w/src \
    -e HOME=/w/home -e GOCACHE=/w/home/gocache -e GOMODCACHE=/w/home/gomod \
    -e GOPROXY="$GOPROXY_VALUE" -e GOFLAGS="-mod=readonly -modcacherw" \
    -e GOTOOLCHAIN=local -e GOTELEMETRY=off -e CGO_ENABLED=0 \
    -e GOOS="${SCAB_GOOS:-linux}" -e GOARCH="${SCAB_GOARCH:-amd64}" \
    "$_img" sh -c "$*"
}

# go list -deps 로 실제 빌드에 링크되는 모듈을 purl 로 낸다(주 모듈과 표준 라이브러리 제외, replace 반영).
GO_LIST_DEPS_PURLS='go list -deps -f "{{with .Module}}{{if not .Main}}{{if .Replace}}{{if .Replace.Version}}pkg:golang/{{.Replace.Path}}@{{.Replace.Version}}{{end}}{{else}}pkg:golang/{{.Path}}@{{.Version}}{{end}}{{end}}{{end}}" . | sort -u'

# go version -m 출력(stdin)에서 dep 줄(replace 가 있으면 => 줄)을 purl 로 바꾼다.
scab_go_buildinfo_purls() {
  awk -F'\t' '
    $2 == "dep" { if (p != "") print p; p = "pkg:golang/" $3 "@" $4; next }
    $2 == "=>"  { if ($4 != "") p = "pkg:golang/" $3 "@" $4; next }
    END { if (p != "") print p }
  ' | sort -u
}

# 도달성 자체 대조. 사용 전에 $WORK/pkgs.txt(빌드에 들어간 패키지 경로, 한 줄에 하나)와
# $WORK/nm.txt(go tool nm 출력)를 만들어 둔다.
# scab_reach_check <정답 라벨> <권고 ID> <영향 패키지> [영향 심볼 ERE]
#   판정: 패키지가 빌드에 없으면 not_affected. 심볼 ERE 가 없으면 패키지가 있는 것만으로 affected,
#   있으면 심볼 표(nm.txt)에 맞는 심볼이 하나라도 있어야 affected. 정답 라벨과 다르면 REACH_FAIL=1.
REACH_FAIL=0
scab_reach_check() {
  _want=$1; _id=$2; _pkg=$3; _sym=${4:-}
  if ! grep -qxF "$_pkg" "$WORK/pkgs.txt"; then
    _got=not_affected; _why="패키지 $_pkg 가 빌드에 없음"
  elif [ -z "$_sym" ]; then
    _got=affected; _why="패키지 $_pkg 가 빌드에 있음"
  elif _hit=$(grep -E " (T|t) ($_sym)\$" "$WORK/nm.txt" | awk '{print $3}' | head -3 | tr '\n' ' ') && [ -n "$_hit" ]; then
    _got=affected; _why="영향 심볼 있음: $_hit"
  else
    _got=not_affected; _why="패키지 $_pkg 는 있으나 영향 심볼이 심볼 표에 없음"
  fi
  if [ "$_got" = "$_want" ]; then log "도달성 일치 $_id: $_got ($_why)"
  else log "도달성 불일치 $_id: 정답 $_want, 재도출 $_got ($_why)"; REACH_FAIL=1; fi
}

# scab_expected_label <정답 JSON 경로(ROOT 기준)> <권고 ID>: 정답의 vulnerabilities[].reachability 값을 낸다.
scab_expected_label() {
  node -e 'const e=require(process.argv[1]);const v=e.vulnerabilities.find(x=>x.cve===process.argv[2]);process.stdout.write(v?String(v.reachability):"(정답에 없음)")' "$ROOT/$1" "$2"
}

# go tool nm 출력(stdin)에서 함수, 데이터 심볼의 패키지 경로를 뽑는다(바이너리 fixture 처럼 go list 가 없을 때).
scab_go_nm_pkgs() {
  awk '{ s = $3; if (s ~ /^(type:|go:)/) next
         n = split(s, a, "/"); last = a[n]; i = index(last, "."); if (i == 0) next
         p = substr(s, 1, length(s) - length(last) + i - 1); print p }' | sort -u
}

# scab_go_shipped: purl 목록(stdin)에서 실행 파일에 코드가 남은 모듈만 낸다. 사용 전에 $WORK/nm.txt(go tool nm 출력)를 만들어 둔다.
# 심볼 표의 패키지 경로를 가장 긴 모듈 경로 접두로 모듈에 대응시키고, 심볼이 하나도 없는 모듈은 빌드 정보에는 남지만
# 배포물에 코드가 없으므로 뺀다(android-app 의 R8 제거와 같은 기준). 표준 라이브러리가 복사해 둔 vendor/ 경로는 모듈 코드가
# 아니므로 대응시키지 않는다. 뺀 모듈은 stderr 에 남긴다.
scab_go_shipped() {
  cat > "$WORK/shipped-in.txt"
  scab_go_nm_pkgs < "$WORK/nm.txt" | sed 's/%2e/./g' | grep -v '^vendor/' > "$WORK/nm-pkgs.txt" || true
  sed 's#^pkg:golang/##; s#@.*##' "$WORK/shipped-in.txt" > "$WORK/modpaths.txt"
  awk 'NR == FNR { mods[$0] = 1; next }
       { best = ""; for (m in mods) if (($0 == m || index($0, m "/") == 1) && length(m) > length(best)) best = m
         if (best != "") hit[best] = 1 }
       END { for (m in hit) print m }' "$WORK/modpaths.txt" "$WORK/nm-pkgs.txt" | LC_ALL=C sort > "$WORK/withsym.txt"
  _nosym=""
  while read -r _p; do
    [ -n "$_p" ] || continue
    _m=${_p#pkg:golang/}; _m=${_m%@*}
    if grep -qxF "$_m" "$WORK/withsym.txt"; then printf '%s\n' "$_p"; else _nosym="$_nosym $_p"; fi
  done < "$WORK/shipped-in.txt"
  log "심볼 표 대조: 빌드 정보에는 있으나 심볼이 없어 제외하는 모듈:${_nosym:- 없음}"
}
