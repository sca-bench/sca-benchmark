#!/bin/sh
# 파일 단위 라이선스 fixture 공통 대조: fixtures/<fixture>/ 의 모든 파일에서 SPDX-License-Identifier 를 grep 으로 읽어
# 라이선스 집합을 만들고 expected/<fixture>.json 의 합성 컴포넌트(1개) licenses 와 집합으로 비교한다.
# 파일마다 식별자가 정확히 1개 있어야 한다. 복합 표현은 OR, AND 로 나누고, WITH 예외는 지원하지 않는다(만나면 실패).
# stdout 에는 아무것도 쓰지 않는다(truth-check 는 종료 코드로 판정한다).
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
FIXTURE=$1
DIR="$ROOT/fixtures/$FIXTURE"
[ -d "$DIR" ] || { printf '%s\n' "fixture 디렉토리가 없다: $DIR" >&2; exit 1; }

log() { printf '%s\n' "$*" >&2; }
mkdir -p "$HOME/.cache/scab-truth"
TMP=$(mktemp -d "$HOME/.cache/scab-truth/XXXXXX")
trap 'rm -rf -- "$TMP"' EXIT INT TERM

find "$DIR" -type f ! -name '.*' | LC_ALL=C sort > "$TMP/files"
: > "$TMP/derived"
fail=0
while read -r f; do
  rel=${f#"$DIR"/}
  n=$(grep -c 'SPDX-License-Identifier:' "$f" || true)
  if [ "$n" != 1 ]; then log "SPDX 식별자가 1개가 아니다($n): $rel"; fail=1; continue; fi
  expr=$(sed -n 's/.*SPDX-License-Identifier:[[:space:]]*//p' "$f" | sed 's/[[:space:]]*\*\/.*$//; s/[[:space:]]*$//')
  log "$rel: $expr"
  case " $expr " in *" WITH "*) log "WITH 예외 표현은 지원하지 않는다: $rel"; fail=1; continue ;; esac
  printf '%s\n' "$expr" | tr '()' '  ' | tr -s ' \t' '\n\n' | grep -vE '^(OR|AND)?$' >> "$TMP/derived" || true
done < "$TMP/files"
[ "$fail" = 0 ] || exit 1
LC_ALL=C sort -u "$TMP/derived" -o "$TMP/derived"

node -e '
  const e = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  if (e.components.length !== 1) { process.stderr.write("합성 컴포넌트가 1개가 아니다\n"); process.exit(1); }
  process.stdout.write(e.components[0].licenses.join("\n") + "\n");
' "$ROOT/expected/$FIXTURE.json" | LC_ALL=C sort -u > "$TMP/expected"

if cmp -s "$TMP/derived" "$TMP/expected"; then
  log "일치: $(tr '\n' ' ' < "$TMP/derived")"
else
  log "불일치(< 재도출, > 정답):"
  diff "$TMP/derived" "$TMP/expected" >&2 || true
  exit 1
fi
