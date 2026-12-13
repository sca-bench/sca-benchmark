#!/bin/sh
# py-vuln-pinned 정답 재도출: 깨끗한 venv 에 requirements.txt(전이까지 == 고정)를 pip 로 설치하고
# 설치된 배포판 목록을 purl 로 낸다. 빌드 도구(pip, setuptools, wheel)는 제외한다.
# 출력은 stdout, 진행 메시지는 stderr. --no-deps 를 쓰지 않으므로 고정 목록에 빠진 전이가 있으면
# pip 가 추가로 설치해 정답과 어긋나고, pip check 로 버전 조합이 서로 맞는지, import 로 실제 실행되는지도 확인한다.
set -eu
FIXTURE=py-vuln-pinned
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
  /tmp/venv/bin/pip check >&2
  /tmp/venv/bin/python -c "import requests, jinja2; print(\"import ok: requests\", requests.__version__, \"jinja2\", jinja2.__version__, jinja2.Template(\"{{ x }}\").render(x=1))" >&2
  /tmp/venv/bin/python - <<PY
import importlib.metadata as m, re
skip = {"pip", "setuptools", "wheel"}
for d in m.distributions():
    n = re.sub(r"[-_.]+", "-", d.metadata["Name"]).lower()
    if n not in skip:
        print(f"pkg:pypi/{n}@{d.version}")
PY
' > "$WORK/out"
sort -u "$WORK/out"
