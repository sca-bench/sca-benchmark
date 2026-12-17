#!/bin/sh
# py-range 정답 재도출: 깨끗한 venv 에 requirements.txt(범위 >=)를 pip 로 설치한다.
# 정답은 시점 표류에 안전한 직접 4종 이름으로 한정돼 있으므로(componentsComplete=false) stdout 에는
# requirements.txt 에 적힌 직접 의존성의 설치 버전만 낸다. 전이를 포함한 전체 설치 목록은 참고용으로 stderr 에 남긴다.
set -eu
FIXTURE=py-range
IMAGE="python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016" # python:3.12-slim (linux/amd64)
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/$FIXTURE.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir "$WORK/src"
cp -R "$ROOT/fixtures/$FIXTURE/." "$WORK/src/"
echo "[$FIXTURE] requirements.txt 설치 중 ($IMAGE)" >&2
docker run --rm $SCAB_CA_DOCKER_ARGS --platform linux/amd64 --memory 1g -v "$WORK/src:/src:ro" "$IMAGE" sh -c '
  set -e
  python -m venv /tmp/venv >&2
  /tmp/venv/bin/pip --version >&2
  /tmp/venv/bin/pip install --disable-pip-version-check --no-cache-dir -q -r /src/requirements.txt >&2
  /tmp/venv/bin/python - <<PY
import importlib.metadata as m, re, sys
norm = lambda s: re.sub(r"[-_.]+", "-", s).lower()
direct = set()
for line in open("/src/requirements.txt"):
    line = line.split("#")[0].strip()
    if line:
        direct.add(norm(re.split(r"[<>=!~;\[ ]", line)[0]))
skip = {"pip", "setuptools", "wheel"}
for d in sorted(m.distributions(), key=lambda d: norm(d.metadata["Name"])):
    n = norm(d.metadata["Name"])
    if n in skip:
        continue
    purl = f"pkg:pypi/{n}@{d.version}"
    print(("" if n in direct else "# 전이(참고) ") + purl, file=sys.stderr)
    if n in direct:
        print(purl)
PY
' > "$WORK/out"
sort -u "$WORK/out"
