#!/bin/sh
# container-image 정답 재도출: 고정 이미지의 apk 설치 데이터베이스(/lib/apk/db/installed)를 직접 읽어
# 설치된 OS 패키지를 버전 포함 purl 로 낸다. SCA 도구를 쓰지 않는다.
# 출력: stdout 에 purl(정렬), 진행 메시지는 stderr.
set -eu
IMG='alpine:3.18@sha256:fd032399cd767f310a1d1274e81cab9f0fd8a49b3589eba2c3420228cd45b6a7'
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

CID=$(docker create --platform "$PLATFORM" "$IMG" /bin/true)
docker export "$CID" > "$TMP/rootfs.tar"

# 앱 계층 jar 가 있으면 알린다(이 이미지에는 없어야 한다).
JARS=$(tar -tf "$TMP/rootfs.tar" | grep -E '\.(jar|war|ear)$' || true)
if [ -n "$JARS" ]; then log "예상하지 않은 jar 발견:"; log "$JARS"; exit 1; fi

mkdir -p "$TMP/fs"
tar -xf "$TMP/rootfs.tar" -C "$TMP/fs" lib/apk/db/installed
log "apk 설치 데이터베이스: $(grep -c '^P:' "$TMP/fs/lib/apk/db/installed") 개 패키지 ($ARCH)"

# apk installed 형식: 패키지마다 P:(이름) V:(버전) A:(아키텍처) 줄, 빈 줄로 구분.
awk -F: '
  /^P:/ { p = substr($0, 3) }
  /^V:/ { v = substr($0, 3) }
  /^$/  { if (p != "") print "pkg:apk/alpine/" p "@" v; p = ""; v = "" }
  END   { if (p != "") print "pkg:apk/alpine/" p "@" v }
' "$TMP/fs/lib/apk/db/installed" | LC_ALL=C sort -u
