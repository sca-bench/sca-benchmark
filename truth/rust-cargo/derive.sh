#!/bin/sh
# rust-cargo 정답 재도출: cargo generate-lockfile 로 해석한 뒤 cargo tree 로 빌드 타깃
# (x86_64-unknown-linux-gnu)의 normal 의존성(링크되는 것, dev와 build 의존성 제외) 그래프를 뽑는다.
# 정답은 범위 표류 때문에 직접 의존성 이름으로 한정돼 있으므로(componentsComplete=false) stdout 에는
# 직접 의존성(깊이 1)만 내고, 전이를 포함한 전체 그래프는 참고용으로 stderr 에 남긴다. 루트 crate 는 제외한다.
set -eu
FIXTURE=rust-cargo
IMAGE="rust@sha256:540c902e99c384163b688bbd8b5b8520e94e7731b27f7bd0eaa56ae1960627ab" # rust:1.83-slim
TARGET=x86_64-unknown-linux-gnu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/$FIXTURE.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir "$WORK/src"
cp -R "$ROOT/fixtures/$FIXTURE/." "$WORK/src/"
echo "[$FIXTURE] cargo generate-lockfile, cargo tree ($IMAGE)" >&2
docker run --rm $SCAB_CA_DOCKER_ARGS --memory 1g -e TARGET="$TARGET" -v "$WORK/src:/src:ro" "$IMAGE" sh -c '
  set -e
  cp -R /src /tmp/w && cd /tmp/w
  cargo --version >&2
  cargo generate-lockfile >&2
  echo "# 전체 normal 의존성 그래프(참고)" >&2
  cargo tree -e normal --target "$TARGET" --prefix depth --format "{p}" >&2
  # 깊이 1 = 직접 의존성. 줄 형식: "1serde v1.0.x"
  cargo tree -e normal --target "$TARGET" --prefix depth --format "{p}" --depth 1 \
    | sed -n "s/^1\([^ ]*\) v\([^ ]*\).*/pkg:cargo\/\1@\2/p"
' > "$WORK/out"
sort -u "$WORK/out"
