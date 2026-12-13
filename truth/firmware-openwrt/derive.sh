#!/bin/sh
# firmware-openwrt 정답 재도출: 커밋된 OpenWrt 공식 rootfs 이미지(.img.gz)의 SHA256 을 확인하고, 고정 이미지 안에서
# gzip 을 풀고 unsquashfs 로 squashfs 파일시스템을 푼 뒤, 패키지 관리자(apk) 설치 기록 /lib/apk/db/installed 에서
# 설치 패키지 이름과 버전을 뽑는다. 각 패키지가 기록한 파일이 실제로 이미지 안에 있는지도 확인한다.
# 펌웨어 안의 바이너리는 실행하지 않는다.
# unsquashfs 는 alpine 3.18(지원 종료로 저장소가 고정됨)의 squashfs-tools 4.6.1-r1 을 버전 고정으로 받는다.
# 사내 TLS 가로채기 때문에 저장소는 http 로 받는다(apk 가 패키지 서명을 검증한다).
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
IMG='alpine:3.18@sha256:fd032399cd767f310a1d1274e81cab9f0fd8a49b3589eba2c3420228cd45b6a7'
PLATFORM='linux/amd64'
FILE='openwrt-25.12.6-x86-64-generic-squashfs-rootfs.img.gz'
WANT_SHA='c6fe3bdf61c231ba8680b948c4ea0226a4901b3a76bfd58e67a3623bd8e2bf08'

mkdir -p "$HOME/.cache/scab-truth"
TMP=$(mktemp -d "$HOME/.cache/scab-truth/XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
cp "$ROOT/fixtures/firmware-openwrt/$FILE" "$TMP/$FILE"

docker image inspect "$IMG" >/dev/null 2>&1 || docker pull --platform "$PLATFORM" "$IMG" >&2
docker run --rm --memory 1g --platform "$PLATFORM" -e WANT_SHA="$WANT_SHA" -e FILE="$FILE" -v "$TMP:/w:ro" "$IMG" sh -eu -c '
  got=$(sha256sum "/w/$FILE" | cut -d" " -f1)
  if [ "$got" != "$WANT_SHA" ]; then echo "SHA256 불일치: $got (기대 $WANT_SHA)" >&2; exit 1; fi
  echo "SHA256 일치: $got" >&2
  sed -i "s/^https:/http:/" /etc/apk/repositories
  apk add --no-cache -q squashfs-tools=4.6.1-r1 >&2
  gunzip -c "/w/$FILE" > /tmp/rootfs.img
  unsquashfs -s /tmp/rootfs.img | head -3 >&2
  unsquashfs -q -n -d /tmp/rootfs /tmp/rootfs.img >/dev/null
  sed "s/^/  openwrt_release: /" /tmp/rootfs/etc/openwrt_release >&2
  DB=/tmp/rootfs/lib/apk/db/installed
  [ -s "$DB" ] || { echo "apk 설치 기록이 없다: $DB" >&2; exit 1; }
  # 설치 기록이 적은 파일(F: 디렉토리 + R: 파일)이 풀어낸 파일시스템에 모두 있는지 확인한다.
  awk -v root=/tmp/rootfs "
    /^P:/ { p = substr(\$0, 3) }
    /^F:/ { d = substr(\$0, 3) }
    /^R:/ { f = root \"/\" d \"/\" substr(\$0, 3); n++; if (system(\"test -e \\\"\" f \"\\\" -o -L \\\"\" f \"\\\"\") != 0) { print \"없는 파일: \" p \" \" f; miss++ } }
    END { print \"기록된 파일 \" n \"개, 없는 파일 \" miss + 0 \"개\" }
  " "$DB" >&2
  awk "
    /^P:/ { p = substr(\$0, 3) }
    /^V:/ { v = substr(\$0, 3) }
    /^\$/ { if (p != \"\") print \"pkg:openwrt/\" p \"@\" v; p = \"\"; v = \"\" }
    END { if (p != \"\") print \"pkg:openwrt/\" p \"@\" v }
  " "$DB" | LC_ALL=C sort -u > /tmp/purls
  echo "설치 패키지 $(wc -l < /tmp/purls)개, 그중 kmod-* $(grep -c "^pkg:openwrt/kmod-" /tmp/purls)개" >&2
  cat /tmp/purls
'
