#!/bin/sh
# aibom-model-files 정답 재도출: 모델 파일 6개를 로드하지 않고 바이트 구조와 pickletools 로 읽어 형식, 이름,
# 위험 직렬화 여부를 판정하고 expected/aibom-model-files.json 의 models 와 비교한다(check_models.py).
# 고정한 python 이미지에서 네트워크 없이, 파일 사본을 읽기 전용으로 마운트해 실행한다.
# 컴포넌트 정답이 아니므로 purl 을 출력하지 않고, 불일치면 0 이 아닌 코드로 끝난다.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
HERE="$ROOT/truth/aibom-model-files"
PY='python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016'
PY_PLATFORM='linux/amd64'

mkdir -p "$HOME/.cache/scab-truth"
TMP=$(mktemp -d "$HOME/.cache/scab-truth/XXXXXX")
trap 'rm -rf -- "$TMP"' EXIT INT TERM
mkdir -p "$TMP/models" "$TMP/check"
cp "$ROOT"/fixtures/aibom-model-files/* "$TMP/models/"
cp "$HERE/check_models.py" "$ROOT/expected/aibom-model-files.json" "$TMP/check/"

docker image inspect "$PY" >/dev/null 2>&1 || docker pull --platform "$PY_PLATFORM" "$PY" >&2
docker run --rm --platform "$PY_PLATFORM" --network none -v "$TMP:/w:ro" "$PY" \
  python -I /w/check/check_models.py /w/models /w/check/aibom-model-files.json >&2
