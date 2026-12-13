#!/bin/sh
# license-mix 정답 재도출: fixture 의 모든 파일에서 SPDX-License-Identifier 헤더를 직접 읽어(grep, ScanCode 미사용)
# 라이선스 집합을 만들고, expected/license-mix.json 의 합성 컴포넌트 licenses 와 집합으로 비교한다.
# 복합 표현(dual.ts 의 MIT OR Apache-2.0)은 구성 라이선스로 나눈다(채점이 패밀리 단위로 각 라이선스를 보는 것과 같다).
# 컴포넌트 정답이 아니므로 purl 을 출력하지 않고, 불일치면 0 이 아닌 코드로 끝난다.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
FIXTURE=$(basename -- "$(dirname -- "$0")")
exec sh "$ROOT/truth/lib/spdx-headers.sh" "$FIXTURE"
