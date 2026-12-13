#!/bin/sh
# binary-busybox 정답 재도출: 커밋된 바이너리의 SHA256 이 busybox.net 공식 static 릴리스
# (1.35.0-x86_64-linux-musl) 값과 같은지 확인하고, 바이너리 안의 버전 문자열("BusyBox v<버전> (...)")과
# ELF 형식을 직접 읽어 purl 을 낸다. 바이너리는 실행하지 않는다. 읽기는 고정 이미지 안에서 한다.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
IMG='alpine:3.18@sha256:fd032399cd767f310a1d1274e81cab9f0fd8a49b3589eba2c3420228cd45b6a7'
PLATFORM='linux/amd64'
WANT_SHA='6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348'

log() { printf '%s\n' "$*" >&2; }
mkdir -p "$HOME/.cache/scab-truth"
TMP=$(mktemp -d "$HOME/.cache/scab-truth/XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM
cp "$ROOT/fixtures/binary-busybox/busybox" "$TMP/busybox"

docker image inspect "$IMG" >/dev/null 2>&1 || docker pull --platform "$PLATFORM" "$IMG" >&2
docker run --rm --platform "$PLATFORM" --network none -e WANT_SHA="$WANT_SHA" -v "$TMP:/w:ro" "$IMG" sh -eu -c '
  got=$(sha256sum /w/busybox | cut -d" " -f1)
  if [ "$got" != "$WANT_SHA" ]; then echo "SHA256 불일치: $got (기대 $WANT_SHA)" >&2; exit 1; fi
  echo "SHA256 일치: $got" >&2
  # ELF 매직(7f 45 4c 46), 64비트(EI_CLASS=2), x86-64(e_machine=0x3e) 확인
  hdr=$(od -An -tx1 -N20 /w/busybox | tr -d " \n")
  case "$hdr" in 7f454c4602*) ;; *) echo "64비트 ELF 가 아니다: $hdr" >&2; exit 1 ;; esac
  [ "$(printf %s "$hdr" | cut -c37-40)" = "3e00" ] || { echo "x86-64 가 아니다: $hdr" >&2; exit 1; }
  vers=$(strings -n 8 /w/busybox | sed -n "s/^BusyBox v\([0-9][0-9.]*\) (.*/\1/p" | sort -u)
  [ "$(printf "%s\n" "$vers" | grep -c .)" = 1 ] || { echo "버전 문자열이 하나가 아니다: $vers" >&2; exit 1; }
  echo "버전 문자열: $(strings -n 8 /w/busybox | grep -m1 "^BusyBox v")" >&2
  echo "pkg:generic/busybox@$vers"
'
