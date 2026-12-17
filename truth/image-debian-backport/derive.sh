#!/bin/sh
# image-debian-backport 정답 재도출: distroless 이미지의 dpkg 상태 파일(/var/lib/dpkg/status.d/*)을 직접 읽어
# 설치된 Debian 패키지를 버전 포함 purl 로 낸다. SCA 도구를 쓰지 않는다.
# distroless 는 dpkg 가 없고 패키지마다 status.d/<이름> 파일을 둔다(.md5sums 는 파일 목록이라 제외).
set -eu
IMG='gcr.io/distroless/base-debian12@sha256:32e0952baa02da4713cf71be3824d8495a8cc41901d75d2807e5d91e47703cb9'
PLATFORM='linux/amd64'

log() { printf '%s\n' "$*" >&2; }
mkdir -p "$HOME/.cache/scab-truth"
TMP=$(mktemp -d "$HOME/.cache/scab-truth/XXXXXX")
CID=''
cleanup() {
  if [ -n "$CID" ]; then docker rm -f "$CID" >/dev/null 2>&1 || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

docker image inspect "$IMG" >/dev/null 2>&1 || docker pull --platform "$PLATFORM" "$IMG" >&2
ARCH=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$IMG")
[ "$ARCH" = "$PLATFORM" ] || { log "이미지 플랫폼이 $PLATFORM 이 아니다: $ARCH"; exit 1; }

CID=$(docker create --platform "$PLATFORM" "$IMG" /none)
docker export "$CID" > "$TMP/rootfs.tar"

JARS=$(tar -tf "$TMP/rootfs.tar" | grep -E '\.(jar|war|ear)$' || true)
if [ -n "$JARS" ]; then log "예상하지 않은 jar 발견:"; log "$JARS"; exit 1; fi
if tar -tf "$TMP/rootfs.tar" | grep -qx 'var/lib/dpkg/status'; then
  log "var/lib/dpkg/status 도 있다(이 스크립트는 status.d 만 읽는다)"; exit 1
fi

mkdir -p "$TMP/fs"
tar -xf "$TMP/rootfs.tar" -C "$TMP/fs" var/lib/dpkg/status.d
log "dpkg status.d 항목: $(ls "$TMP/fs/var/lib/dpkg/status.d" | tr '\n' ' ') ($ARCH)"

for f in "$TMP/fs/var/lib/dpkg/status.d"/*; do
  case "$f" in *.md5sums) continue ;; esac
  # 한 파일에 문단이 여럿일 수 있으므로 문단 단위로 읽는다.
  awk '
    /^Package:/ { p = $2 }
    /^Version:/ { v = $2 }
    /^$/ { if (p != "") print "pkg:deb/debian/" p "@" v; p = ""; v = "" }
    END { if (p != "") print "pkg:deb/debian/" p "@" v }
  ' "$f"
done | LC_ALL=C sort -u
