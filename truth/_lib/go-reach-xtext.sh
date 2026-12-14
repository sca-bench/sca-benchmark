#!/bin/sh
# go-reach-* 공통 절차: golang.org/x/text v0.3.7 을 쓰는 프로그램의 컴포넌트와 도달성 라벨 재도출.
#
# 사용: go-reach-xtext.sh <fixture> source|binary
#   source: fixtures/<fixture> 사본을 notes 의 명령(CGO_ENABLED=0 GOOS=linux GOARCH=amd64
#           go build -trimpath -ldflags=-buildid=, go1.25.5)으로 빌드한다. 컴포넌트와 패키지 목록은 go list -deps,
#           심볼 표는 빌드한 바이너리의 go tool nm. 빌드 결과가 fixtures/<fixture>-bin/app 과 같은지도 stderr 에 남긴다.
#   binary: fixtures/<fixture>/app(커밋된 바이너리)의 go version -m 으로 컴포넌트를, go tool nm 으로 심볼 표와
#           링크된 패키지를 읽는다.
# 도달성: 세 권고의 영향 패키지와 심볼(vuln.go.dev 레코드의 ecosystem_specific.imports, 2026-12-13 조회)로
#   판정하고 정답의 reachability 와 다르면 종료 코드 1. purl 은 어느 경우든 stdout 에 낸다.
# 컴포넌트는 심볼 표에 심볼이 하나도 없는 모듈(링커가 코드를 모두 지운 모듈)을 뺀다(truth/_lib/go.sh 의 scab_go_shipped).
# 이미지와 모듈 내려받기 방식은 truth/_lib/go.sh 머리말을 본다.
set -eu
FIXTURE=$1
MODE=$2
. "$(dirname "$0")/../_lib/go.sh"

if [ "$MODE" = source ]; then
  scab_go_work "fixtures/$FIXTURE"
  scab_go_run "$GO_IMAGE_1_25_5" "go version >&2
    $GO_LIST_DEPS_PURLS > /w/purls.txt
    go list -deps . > /w/pkgs.txt
    go build -trimpath -ldflags=-buildid= -o /w/app .
    go tool nm /w/app > /w/nm.txt"
  built=$(shasum -a 256 "$WORK/app" | cut -d' ' -f1)
  committed=$(shasum -a 256 "$ROOT/fixtures/$FIXTURE-bin/app" | cut -d' ' -f1)
  if [ "$built" = "$committed" ]; then log "빌드 결과가 fixtures/$FIXTURE-bin/app 과 같다(sha256 $built)"
  else log "주의: 빌드 결과 sha256 $built 가 fixtures/$FIXTURE-bin/app($committed)과 다르다"; fi
else
  scab_go_work "fixtures/$FIXTURE/app"
  log "입력 바이너리 sha256 $(shasum -a 256 "$WORK/src/app" | cut -d' ' -f1)"
  scab_go_run "$GO_IMAGE_1_25_5" "go version -m app > /w/buildinfo.txt
    go tool nm app > /w/nm.txt"
  log "buildinfo: $(head -1 "$WORK/buildinfo.txt"); $(grep -E 'GOOS|GOARCH|CGO_ENABLED|-trimpath' "$WORK/buildinfo.txt" | tr -s '\t ' ' ' | tr '\n' ';')"
  scab_go_buildinfo_purls < "$WORK/buildinfo.txt" > "$WORK/purls.txt"
  scab_go_nm_pkgs < "$WORK/nm.txt" > "$WORK/pkgs.txt"
fi

L() { scab_expected_label "expected/$FIXTURE.json" "$1"; }
X='golang\.org/x/text'
scab_reach_check "$(L CVE-2022-32149)" CVE-2022-32149 golang.org/x/text/language \
  "$X/language\.(ParseAcceptLanguage|MatchStrings)"
scab_reach_check "$(L CVE-2026-56852)" CVE-2026-56852 golang.org/x/text/unicode/norm \
  "$X/unicode/norm\.(Form\.[A-Za-z]+|\(\*Iter\)\.(Init|InitString|Next|Seek)|nextComposed|\(\*normReader\)\.Read|normReader\.Read|\(\*normWriter\)\.Write|normWriter\.Write)"
scab_reach_check "$(L CVE-2026-56851)" CVE-2026-56851 golang.org/x/text/secure/precis \
  "$X/secure/precis\.(\(\*Profile\)\.[A-Za-z]+|Profile\.[A-Za-z]+|\(\*Transformer\)\.(Bytes|String|Transform)|Transformer\.(Bytes|String|Transform)|nickAdditionalMapping\.Transform|\(\*nickAdditionalMapping\)\.Transform)"

scab_go_shipped < "$WORK/purls.txt"
exit "$REACH_FAIL"
