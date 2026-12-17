#!/bin/sh
# gradle-distinct-subproject 정답 재도출: 임시 사본에서 fixture 의 wrapper(Gradle 9.3.1)를 Temurin 17 로 실행해
# 하위 프로젝트 :demo 의 runtimeClasspath 를 해석한다(gradle-samename-subproject 와 같은 결과가 기대된다).
# 이미지와 공통 절차(init 스크립트로 runtimeClasspath 의 jar 아티팩트를 기록)는 truth/_lib/gradle.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/gradle.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
scab_gradle_work "$ROOT/fixtures/gradle-distinct-subproject"
scab_gradle_runtime "$TEMURIN_IMAGE_17" :demo
