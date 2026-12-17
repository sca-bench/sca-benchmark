#!/bin/sh
# image-log4shell fixture 이미지를 linux/amd64 와 linux/arm64 두 판으로 빌드한다.
#   sh truth/image-log4shell/build.sh            # 로컬 확인만(푸시하지 않음, 플랫폼별 OCI 묶음을 남긴다)
#   sh truth/image-log4shell/build.sh --push TAG # 레지스트리에 올린다(예: ghcr.io/<owner>/scab-log4shell:1.1)
# 올린 뒤 나온 index 의 sha256 해시를 expected/image-log4shell.json 의 input.ref 와 derive.sh 의 IMG 에 적는다.
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
PLATFORMS=linux/amd64,linux/arm64
if [ "${1:-}" = "--push" ]; then
  TAG=${2:?usage: build.sh --push <tag>}
  docker buildx build --platform "$PLATFORMS" --provenance=false --sbom=false -t "$TAG" --push "$DIR"
  docker buildx imagetools inspect "$TAG"
else
  OUT=${TMPDIR:-/tmp}/scab-log4shell-oci.tar
  docker buildx build --platform "$PLATFORMS" --provenance=false --sbom=false -o "type=oci,dest=$OUT" "$DIR"
  printf '%s\n' "OCI 묶음: $OUT" >&2
fi
