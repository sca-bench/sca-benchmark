#!/bin/sh
# uv-lock 정답 재도출: uv export --frozen --no-dev 로 lockfile(uv.lock)에서 운영 설치 집합을 뽑는다.
# --frozen 은 lockfile 을 다시 해석하지 않고 그대로 쓰므로 네트워크 없이 결정적이다. 이 목록이
# uv sync --frozen --no-dev 가 설치하는 집합과 같다. 루트 프로젝트(scab-uv-lock, virtual)는 빠진다.
set -eu
FIXTURE=uv-lock
IMAGE="ghcr.io/astral-sh/uv@sha256:096c3761e41782bdb2818381a8202153d39e0618a9e12c757a2c46327c1aa83c" # ghcr.io/astral-sh/uv:0.5.11-python3.12-bookworm-slim
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/$FIXTURE.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir "$WORK/src"
cp -R "$ROOT/fixtures/$FIXTURE/." "$WORK/src/"
echo "[$FIXTURE] uv export --frozen --no-dev ($IMAGE)" >&2
docker run --rm --memory 512m -e UV_OFFLINE=1 -v "$WORK/src:/src:ro" "$IMAGE" sh -c '
  set -e
  cp -R /src /tmp/w && cd /tmp/w
  uv --version >&2
  uv export --frozen --no-dev --no-hashes --no-emit-project --no-header --format requirements-txt
' > "$WORK/req"
cat "$WORK/req" >&2
# "name==version" 줄만 purl 로 바꾼다(환경 표지 ; ... 와 주석 줄은 버린다).
sed -n 's/^\([A-Za-z0-9._-]*\)==\([^ ;]*\).*/\1 \2/p' "$WORK/req" \
  | awk '{ n = tolower($1); gsub(/[._]+/, "-", n); print "pkg:pypi/" n "@" $2 }' \
  | sort -u
