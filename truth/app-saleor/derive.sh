#!/bin/sh
# app-saleor 정답 재도출: Saleor 3.23.54(고정 커밋, 원격 소스 fixture)의 운영 설치 집합을 빌드 타깃 linux/amd64,
# Python 3.12 에서 실제로 설치해 낸다.
# 소스는 truth/lib/source.sh 로 받아 sha256 을 대조한 사본이다. 원 저장소 Dockerfile 과 같은 uv 0.13.5 로
# uv sync --frozen --no-dev --no-install-project --no-editable 을 빈 가상 환경에 실행하고(Dockerfile 은 개발 그룹을
# 빼지 않는다. 정답 기준은 expected/app-saleor.json 의 notes 참조), 설치된 배포판 목록을 importlib.metadata 로 읽는다.
# 대조: 같은 lockfile 의 uv export --frozen --no-dev 목록에서 환경 표지가 linux/amd64, CPython 3.12 에 맞는 항목이
# 설치 목록과 같은지 확인하고 다르면 실패한다. 환경 표지로 빠지는 항목과 개발 그룹에만 있는 항목은 stderr 에 남긴다.
# SCAB_TRUTH_LICENSES 에 파일 경로를 주면 설치된 배포판마다 License-Expression, License 첫 줄, 라이선스 분류자,
# 라이선스 파일 이름을 탭으로 나눠 그 파일에 쓴다.
# 이미지(uv 공식 이미지, 다중 플랫폼 인덱스의 sha256 해시로 고정)를 linux/amd64 로 실행한다. arm64 기기에서는 에뮬레이션으로
# 돌아 빈 캐시에서 약 5분 걸린다(배포판 내려받기 포함). 에뮬레이션에서 uv 가 드물게 Segmentation fault 로 끝나면 다시 실행한다.
set -eu
IMAGE="ghcr.io/astral-sh/uv@sha256:9b8477a5f2e2f96fa99eaecb7680c1c4c9f527926430f3b630bfb2c3641f8f20" # ghcr.io/astral-sh/uv:0.13.5-python3.12-trixie-slim
ROOT=$(cd "$(dirname "$0")" && git rev-parse --show-toplevel)
. "$ROOT/truth/lib/ca.sh"
. "$ROOT/truth/lib/source.sh"
log() { echo "[truth] $*" >&2; }

SRC=$(scab_fixture_src app-saleor)
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/app-saleor.XXXXXX")
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT INT TERM
mkdir -p "$WORK/src" "$WORK/home"
cp -R "$SRC/." "$WORK/src/"

# shellcheck disable=SC2086
docker run --rm --platform linux/amd64 --memory 3g --user "$(id -u):$(id -g)" $SCAB_CA_DOCKER_ARGS \
  -v "$WORK:/w" -w /w/src -e HOME=/w/home -e UV_CACHE_DIR=/w/home/uv-cache -e UV_PYTHON_DOWNLOADS=never \
  -e UV_PROJECT_ENVIRONMENT=/w/venv -e UV_LINK_MODE=copy \
  "$IMAGE" sh -c '
  set -e
  uv --version >&2; python3 -V >&2
  uv export --frozen --no-dev --no-hashes --no-emit-project --no-header --format requirements-txt > /w/export-nodev.txt
  uv export --frozen --all-groups --no-hashes --no-emit-project --no-header --format requirements-txt > /w/export-all.txt
  uv sync --frozen --no-dev --no-install-project --no-editable -q
  /w/venv/bin/python - > /w/installed.tsv <<PY
import importlib.metadata as m
rows = []
for d in m.distributions():
    md = d.metadata
    name = md["Name"]
    lic_expr = md.get("License-Expression") or ""
    lic = (md.get("License") or "").strip().splitlines()
    lic = lic[0].strip() if lic else ""
    cls = ";".join(c.split(" :: ", 2)[-1] for c in md.get_all("Classifier") or [] if c.startswith("License ::"))
    files = ";".join(sorted({p.name for p in (d.files or []) if "licen" in p.name.lower() or "copying" in p.name.lower() or "notice" in p.name.lower()}))
    rows.append("\t".join([name, d.version, lic_expr, lic[:120], cls, files]))
print("\n".join(sorted(rows, key=str.lower)))
PY
  # 환경 표지를 linux/amd64, CPython 3.12 기준으로 평가한다(이미지의 인터프리터 자신이 그 환경이다).
  # 평가는 pip 에 들어 있는 packaging 의 Marker 로 한다.
  python3 - > /w/export-eval.txt 2> /w/marker-skip.txt <<PY
import sys
from pip._vendor.packaging.markers import Marker
for line in open("/w/export-nodev.txt"):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    req, _, marker = line.partition(";")
    if marker.strip() and not Marker(marker.strip()).evaluate():
        print(req.strip() + " ; " + marker.strip(), file=sys.stderr)
        continue
    print(req.strip())
PY
'
norm() { awk '{ n = tolower($1); gsub(/[._]+/, "-", n); print "pkg:pypi/" n "@" $2 }'; }
INSTALLED=$(cut -f1,2 "$WORK/installed.tsv" | tr '\t' ' ' | norm | LC_ALL=C sort -u)
EXPORTED=$(sed -n 's/^\([A-Za-z0-9._-]*\)==\([^ ;]*\).*/\1 \2/p' "$WORK/export-eval.txt" | norm | LC_ALL=C sort -u)
if [ "$INSTALLED" != "$EXPORTED" ]; then
  log "설치 목록과 uv export(환경 표지 평가) 목록이 다르다"
  printf '%s\n' "$EXPORTED" > "$WORK/a.txt"; printf '%s\n' "$INSTALLED" > "$WORK/b.txt"
  diff "$WORK/a.txt" "$WORK/b.txt" >&2 || true
  exit 1
fi
log "uv sync --no-dev 로 설치된 배포판 $(printf '%s\n' "$INSTALLED" | grep -c .)개가 uv export --no-dev(환경 표지 평가)와 같다"
log "환경 표지가 linux/amd64, CPython 3.12 에 맞지 않아 빠지는 항목: $(tr '\n' ' ' < "$WORK/marker-skip.txt")"
ALL=$(sed -n 's/^\([A-Za-z0-9._-]*\)==\([^ ;]*\).*/\1 \2/p' "$WORK/export-all.txt" | norm | LC_ALL=C sort -u)
printf '%s\n' "$INSTALLED" > "$WORK/installed.txt"
DEVONLY=$(printf '%s\n' "$ALL" | grep -vxF -f "$WORK/installed.txt" || true)
log "개발 그룹(dev)을 넣으면 더해지는 항목 $(printf '%s\n' "$DEVONLY" | grep -c . || true)개(환경 표지 평가 전): $(printf '%s\n' "$DEVONLY" | sed 's#^pkg:pypi/##' | tr '\n' ' ')"
log "uv.lock 의 package 항목 $(grep -c '^\[\[package\]\]' "$WORK/src/uv.lock")개(루트 프로젝트 saleor 포함)"
if [ -n "${SCAB_TRUTH_LICENSES:-}" ]; then
  cp "$WORK/installed.tsv" "$SCAB_TRUTH_LICENSES"
  log "라이선스 메타데이터 $(grep -c . "$SCAB_TRUTH_LICENSES")건을 $SCAB_TRUTH_LICENSES 에 썼다"
fi
echo "$INSTALLED"
