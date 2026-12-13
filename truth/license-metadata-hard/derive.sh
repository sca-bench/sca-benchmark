#!/bin/sh
# license-metadata-hard 정답 재도출: uv.lock 그대로 uv sync --frozen --no-dev 로 고정 이미지 안 가상환경에
# 운영 의존성을 설치하고, 설치된 배포판(site-packages 의 *.dist-info)을 purl 로 낸다(stdout).
# 루트 프로젝트(scab-license-metadata-hard, virtual)는 설치되지 않으므로 빠진다.
#
# 라이선스 근거(stderr): 배포판마다 METADATA 의 License, License-Expression, License 분류자 필드와
# wheel 에 들어 있는 라이선스 파일(RECORD 에서 LICEN, COPYING, NOTICE 이름) 각각의 첫 비어 있지 않은 줄을 남긴다.
# 정답 라이선스는 이 근거를 사람이 읽어 판정한 것이다(스크립트가 판정하지 않는다).
#
# TLS: truth/lib/ca.sh 가 실행 기기가 신뢰하는 CA 묶음을 넘긴다(사내 프록시 대응, 정답에는 영향 없음).
set -eu
FIXTURE=license-metadata-hard
IMAGE="ghcr.io/astral-sh/uv@sha256:096c3761e41782bdb2818381a8202153d39e0618a9e12c757a2c46327c1aa83c" # ghcr.io/astral-sh/uv:0.5.11-python3.12-bookworm-slim
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/$FIXTURE.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir "$WORK/src"
cp -R "$ROOT/fixtures/$FIXTURE/." "$WORK/src/"
echo "[$FIXTURE] uv sync --frozen --no-dev ($IMAGE)" >&2
# shellcheck disable=SC2086
docker run --rm --memory 1g $SCAB_CA_DOCKER_ARGS -e UV_LINK_MODE=copy -v "$WORK/src:/src:ro" "$IMAGE" sh -c '
  set -e
  cp -R /src /tmp/w && cd /tmp/w
  uv --version >&2
  uv sync --frozen --no-dev >&2
  python3 -I - <<"PY"
import pathlib, sys
from email.parser import HeaderParser
sp = next(pathlib.Path("/tmp/w/.venv/lib").glob("python3*/site-packages"))
purls = []
for di in sorted(sp.glob("*.dist-info")):
    meta = HeaderParser().parsestr((di / "METADATA").read_text(encoding="utf-8"))
    name, ver = meta["Name"], meta["Version"]
    norm = name.lower().replace("_", "-").replace(".", "-")
    purls.append("pkg:pypi/%s@%s" % (norm, ver))
    lic = (meta.get("License") or "").strip().splitlines()
    none = "(없음)"
    head = lic[0] if lic else none
    more = " (외 %d줄)" % (len(lic) - 1) if len(lic) > 1 else ""
    expr = meta.get("License-Expression") or none
    print("== %s %s" % (name, ver), file=sys.stderr)
    print("   License: " + head + more, file=sys.stderr)
    print("   License-Expression: " + expr, file=sys.stderr)
    for c in meta.get_all("Classifier") or []:
        if c.startswith("License"):
            print(f"   Classifier: {c}", file=sys.stderr)
    for row in (di / "RECORD").read_text(encoding="utf-8").splitlines():
        rel = row.split(",")[0]
        base = rel.rsplit("/", 1)[-1].upper()
        if any(k in base for k in ("LICEN", "COPYING", "NOTICE")):
            f = sp / rel
            lines = [l.strip() for l in f.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()] if f.is_file() else ["(파일 없음)"]
            print("   파일 %s: %s" % (rel, (lines or [""])[0][:100]), file=sys.stderr)
for p in purls:
    print(p)
PY
' | sort -u
