#!/bin/sh
# app-bat 정답 재도출: bat v0.27.0(고정 커밋, 원격 소스 fixture)을 빌드 타깃 linux/amd64(x86_64-unknown-linux-gnu)로
# `cargo build --release --locked`(기본 기능 application, git) 할 때 실행 파일에 코드가 남는 크레이트를 낸다.
#
# 1) 링크되는 크레이트를 두 방법으로 뽑아 대조한다(다르면 실패).
#   가) cargo tree -e normal,no-proc-macro --target x86_64-unknown-linux-gnu: 대상 플랫폼의 normal 의존성 그래프에서
#       절차 매크로(proc-macro)와 그것만 쓰는 크레이트를 뺀 목록. build, dev 의존성과 다른 플랫폼 전용 크레이트는 빠진다.
#   나) 실제 빌드: --target 을 주면 cargo 가 실행 기기용(빌드 스크립트, 절차 매크로와 그 의존성)과 대상용 산출물을
#       다른 디렉토리에 만든다. --message-format=json 의 compiler-artifact 가운데 대상 디렉토리에 만들어진 것만 모은다.
# 2) 그 가운데 실행 파일에 코드가 하나도 남지 않은 크레이트를 뺀다(app-caddy 의 심볼 없는 모듈, android-app 의 R8 이
#    모두 지운 아티팩트와 같은 기준). 코드가 남았다는 근거는 DWARF 에 그 크레이트 디렉토리가 나오는 것이다. 컴파일 단위의
#    DW_AT_comp_dir(그 크레이트 자신의 코드가 남음)이거나 줄 표의 디렉토리 표(인라인된 코드가 남음)다. rustc 는 다른 크레이트의
#    macro_rules 확장 코드를 호출 위치로 기록하므로 -C collapse-macro-debuginfo=no 로 확장 코드도 정의한 크레이트의 위치로
#    기록하게 한다(bitflags 의 템플릿 코드가 여기서 드러난다). 대조용 빌드는 strip 을 끄고 줄 표만 넣는다
#    (CARGO_PROFILE_RELEASE_STRIP=false, DEBUG=line-tables-only). 셋 다 디버그 정보만 바꾸고 최적화 결과는 바꾸지 않는다.
# 주 크레이트 bat 자신은 뺀다. 대조용으로 stderr 에 실행 기기에서만 쓰이는 크레이트, Cargo.lock 가운데 링크되지 않는
# 크레이트를 종류별로, 링크되지만 코드가 남지 않아 뺀 크레이트를 남긴다.
# SCAB_TRUTH_LICENSES 에 파일 경로를 주면 정답 크레이트마다 Cargo.toml 의 license 값(cargo tree {l})을 그 파일에 쓴다.
#
# 이미지: rust:1.100.1-slim-bookworm(다중 플랫폼 인덱스의 sha256 해시로 고정, 실행 기기의 기본 플랫폼 변형).
# 실행 기기가 x86_64 가 아니면 컨테이너 안에서 x86_64 교차 링커(gcc-x86-64-linux-gnu, Debian bookworm 패키지)를 설치하고
# 이미지의 툴체인 판에 맞는 x86_64 표준 라이브러리를 rustup 으로 받는다. 크레이트는 crates.io 에서 받고 Cargo.lock 의
# 체크섬으로 검증한다(--locked, fixture 는 바꾸지 않는다). onig_sys 가 C 코드(Oniguruma)를 컴파일하므로 C 교차 컴파일러가 필요하다.
# 실행 시간은 약 4분이다(교차 링커 설치, 크레이트 내려받기, LTO 빌드 포함).
set -eu
IMAGE=rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc
TARGET=x86_64-unknown-linux-gnu
ROOT=$(cd "$(dirname "$0")" && git rev-parse --show-toplevel)
. "$ROOT/truth/lib/ca.sh"
. "$ROOT/truth/lib/source.sh"
log() { echo "[truth] $*" >&2; }

SRC=$(scab_fixture_src app-bat)
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/app-bat.XXXXXX")
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT INT TERM
mkdir -p "$WORK/src" "$WORK/home" "$WORK/out"
cp -R "$SRC/." "$WORK/src/"

cat > "$WORK/inner.sh" <<'INNER'
set -eu
cd /w/src
export CARGO_HOME=/w/home/cargo CARGO_TERM_COLOR=never
if [ "$(uname -m)" != x86_64 ]; then
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross >/dev/null 2>&1
  rustup target add "$TARGET" >&2
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
  export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar
fi
rustc --version >&2; cargo --version >&2
cargo fetch --locked >&2
# {p} 는 "이름 v버전"(로컬 크레이트는 뒤에 경로), {l} 은 Cargo.toml 의 license 값이다.
cargo tree --locked -e normal,no-proc-macro --target "$TARGET" --prefix none -f '{p}	{l}' > /w/out/tree-target.txt
cargo tree --locked -e normal --target "$TARGET" --prefix none -f '{p}' > /w/out/tree-normal.txt
cargo tree --locked -e all --target all --prefix none -f '{p}' > /w/out/tree-all.txt
RUSTFLAGS="-C collapse-macro-debuginfo=no" CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  cargo build --release --locked --target "$TARGET" --message-format=json > /w/out/build.json 2> /w/out/build.err \
  || { tail -20 /w/out/build.err >&2; exit 1; }
# 컴파일 단위의 comp_dir 과 줄 표의 디렉토리 표(DWARF 5). 실행 기기의 readelf 도 x86_64 ELF 를 읽는다.
{ readelf --debug-dump=info "target/$TARGET/release/bat" | grep DW_AT_comp_dir
  readelf --debug-dump=rawline "target/$TARGET/release/bat"; } > /w/out/dwarf.txt 2>/dev/null
chown -R "$HOST_UID:$HOST_GID" /w
INNER

log "cargo fetch, cargo tree, cargo build --release --locked --target $TARGET ($IMAGE)"
# shellcheck disable=SC2086
docker run --rm --memory 6g $SCAB_CA_DOCKER_ARGS -e TARGET="$TARGET" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  -v "$WORK:/w" "$IMAGE" sh /w/inner.sh

O=$WORK/out
# cargo tree 줄: "이름 vX.Y.Z[ (경로)][ (*)]<탭>license". 중복 표시 (*) 와 주 크레이트(경로가 붙은 줄)를 뺀다.
tree_purls() { sed 's/ (\*)//' | grep -v ' (/' | sed -n 's#^\([^ ]*\) v\([^ 	]*\).*#pkg:cargo/\1@\2#p' | LC_ALL=C sort -u; }
TREE=$(cut -f1 "$O/tree-target.txt" | tree_purls)
# compiler-artifact 의 package_id 는 "registry+...#이름@버전", filenames 의 경로로 대상용과 실행 기기용을 가른다.
arts() { grep '"reason":"compiler-artifact"' "$O/build.json" \
  | sed -n 's/.*"package_id":"[^"#]*#\([^"]*\)".*"filenames":\["\([^"]*\)".*/\1 \2/p'; }
BUILT=$(arts | awk -v t="/$TARGET/" 'index($2, t) { print "pkg:cargo/" $1 }' | grep -v '^pkg:cargo/bat@' | LC_ALL=C sort -u)
HOST=$(arts | awk -v t="/$TARGET/" '!index($2, t) { print "pkg:cargo/" $1 }' | LC_ALL=C sort -u)
if [ "$TREE" != "$BUILT" ]; then
  log "cargo tree 와 실제 빌드의 대상용 산출물이 다르다"
  printf '%s\n' "$TREE" > "$WORK/tree.txt"; printf '%s\n' "$BUILT" > "$WORK/built.txt"
  diff "$WORK/tree.txt" "$WORK/built.txt" >&2 || true
  exit 1
fi
log "cargo build 성공, 대상용으로 컴파일된 크레이트 $(printf '%s\n' "$BUILT" | grep -c .)개가 cargo tree(normal, no-proc-macro) 와 같다"
log "실행 기기에서만 쓰이는 크레이트(빌드 스크립트, 절차 매크로와 그 의존성): $(printf '%s\n' "$HOST" | grep -vxF "$BUILT" | tr '\n' ' ')"
LOCK=$(awk '/^\[\[package\]\]/ { n = ""; v = "" } /^name = / { gsub(/"/, "", $3); n = $3 } /^version = / && n != "" { gsub(/"/, "", $3); v = $3; if (n != "bat") print "pkg:cargo/" n "@" v }' "$WORK/src/Cargo.lock" | LC_ALL=C sort -u)
log "Cargo.lock 크레이트 $(printf '%s\n' "$LOCK" | grep -c .)개 가운데 linux/amd64 실행 파일에 링크되지 않는 크레이트 $(printf '%s\n' "$LOCK" | grep -vxF "$BUILT" | grep -c .)개"
NORMAL=$(tree_purls < "$O/tree-normal.txt")
ALL=$(tree_purls < "$O/tree-all.txt")
log "  절차 매크로와 그것만 쓰는 크레이트(normal 그래프에는 있음): $(printf '%s\n' "$NORMAL" | grep -vxF "$BUILT" | tr '\n' ' ')"
log "  build, dev 의존성이나 다른 플랫폼 전용(모든 플랫폼, 모든 종류 그래프에만 있음): $(printf '%s\n' "$ALL" | grep -vxF "$NORMAL" | grep -c .)개"
log "  어느 그래프에도 없는 크레이트(기본 기능에서 꺼진 선택 의존성 등): $(printf '%s\n' "$LOCK" | grep -vxF "$ALL" | tr '\n' ' ')"

# 실행 파일에 코드가 남은 크레이트: DWARF 에 나오는 crates.io 크레이트 디렉토리(<이름>-<버전>). 표준 라이브러리에 든
# hashbrown, memchr 사본은 경로가 다르므로(/rust/deps 등) 섞이지 않는다.
grep -o 'registry/src/index[^/]*/[^/ ]*' "$O/dwarf.txt" | sed 's#.*/##' | LC_ALL=C sort -u > "$WORK/withcode.txt"
[ -s "$WORK/withcode.txt" ] || { log "DWARF 에서 크레이트 디렉토리를 찾지 못했다"; exit 1; }
SHIPPED=$(printf '%s\n' "$BUILT" | while read -r p; do nv=${p#pkg:cargo/}; grep -qxF "${nv%@*}-${nv##*@}" "$WORK/withcode.txt" && printf '%s\n' "$p"; done)
NOCODE=$(printf '%s\n' "$BUILT" | grep -vxF "$SHIPPED" | sed 's#^pkg:cargo/##' | tr '\n' ' ')
log "링크되지만 실행 파일에 코드가 남지 않아 뺀 크레이트 $(printf '%s\n' "$BUILT" | grep -vxFc "$SHIPPED")개: $NOCODE"
log "실행 파일에 코드가 남은 크레이트 $(printf '%s\n' "$SHIPPED" | grep -c .)개"

printf '%s\n' "$SHIPPED" | sed 's/$/	/' > "$WORK/shipped.txt"
if [ -n "${SCAB_TRUTH_LICENSES:-}" ]; then
  # 옛 표기 "MIT/Apache-2.0" 의 / 는 SPDX 의 OR 로 바꾼다.
  sed 's/ (\*)//' "$O/tree-target.txt" | grep -v ' (/' | sed -n 's#^\([^ ]*\) v\([^ 	]*\)	\(.*\)$#pkg:cargo/\1@\2	\3#p' \
    | awk -F'\t' '{ l = $2; gsub(/ *\/ */, " OR ", l); print $1 "\t" l }' | LC_ALL=C sort -u \
    | grep -F -f "$WORK/shipped.txt" > "$SCAB_TRUTH_LICENSES"
  log "라이선스 $(grep -c . "$SCAB_TRUTH_LICENSES")건을 $SCAB_TRUTH_LICENSES 에 썼다"
fi
printf '%s\n' "$SHIPPED"
