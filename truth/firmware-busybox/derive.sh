#!/bin/sh
# firmware-busybox 정답 재도출: 커밋된 squashfs 의 SHA256 을 확인하고, 고정 이미지 안에서 unsquashfs 로 풀어
# 파일시스템의 모든 ELF 를 찾은 뒤, 각 ELF 안의 버전 문자열로 OSS 를 식별한다(바이너리는 실행하지 않는다).
# unsquashfs 는 alpine 3.18(지원 종료로 저장소가 고정됨)의 squashfs-tools 4.6.1-r1 을 버전 고정으로 설치한다.
# 사내 TLS 가로채기 때문에 저장소는 http 로 받는다(apk 가 패키지 서명을 검증한다).
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
IMG='alpine:3.18@sha256:fd032399cd767f310a1d1274e81cab9f0fd8a49b3589eba2c3420228cd45b6a7'
PLATFORM='linux/amd64'
WANT_SHA='beaa28eb5824944c2e2ee174b04099302ebab7bba4d93313723fafcc29cba4b5'

log() { printf '%s\n' "$*" >&2; }
mkdir -p "$HOME/.cache/scab-truth"
TMP=$(mktemp -d "$HOME/.cache/scab-truth/XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
cp "$ROOT/fixtures/firmware-busybox/rootfs.squashfs" "$TMP/rootfs.squashfs"

docker image inspect "$IMG" >/dev/null 2>&1 || docker pull --platform "$PLATFORM" "$IMG" >&2
docker run --rm --platform "$PLATFORM" -e WANT_SHA="$WANT_SHA" -v "$TMP:/w:ro" "$IMG" sh -eu -c '
  got=$(sha256sum /w/rootfs.squashfs | cut -d" " -f1)
  if [ "$got" != "$WANT_SHA" ]; then echo "SHA256 불일치: $got (기대 $WANT_SHA)" >&2; exit 1; fi
  echo "SHA256 일치: $got" >&2
  sed -i "s/^https:/http:/" /etc/apk/repositories
  apk add --no-cache -q squashfs-tools=4.6.1-r1 >&2
  unsquashfs -s /w/rootfs.squashfs | head -3 >&2
  unsquashfs -q -n -d /tmp/rootfs /w/rootfs.squashfs >/dev/null
  echo "펌웨어 파일 목록:" >&2
  (cd /tmp/rootfs && find . | sort) >&2
  [ -f /tmp/rootfs/etc/os-release ] && sed "s/^/  os-release: /" /tmp/rootfs/etc/os-release >&2
  find /tmp/rootfs -type f > /tmp/files
  : > /tmp/purls
  while read -r f; do
    [ "$(od -An -tx1 -N4 "$f" | tr -d " \n")" = "7f454c46" ] || continue
    v=$(strings -n 8 "$f" | sed -n "s/^BusyBox v\([0-9][0-9.]*\) (.*/\1/p" | sort -u)
    if [ -z "$v" ]; then echo "식별하지 못한 ELF: $f" >&2; exit 1; fi
    echo "ELF ${f#/tmp/rootfs}: BusyBox $v, SHA256 $(sha256sum "$f" | cut -d" " -f1)" >&2
    echo "pkg:generic/busybox@$v" >> /tmp/purls
  done < /tmp/files
  [ -s /tmp/purls ] || { echo "ELF 를 찾지 못했다" >&2; exit 1; }
  LC_ALL=C sort -u /tmp/purls
'
