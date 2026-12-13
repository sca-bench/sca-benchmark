#!/bin/sh
# gradle-samename-subproject 정답 재도출: 임시 사본에서 fixture 의 wrapper(Gradle 9.3.1)를 Temurin 17 로 실행해
# 하위 프로젝트 :demo(루트와 이름이 같다)의 runtimeClasspath 를 해석한다. Gradle 은 guava 의 module metadata 를 따른다.
# 이미지와 공통 절차(init 스크립트로 runtimeClasspath 의 jar 아티팩트를 기록)는 truth/_lib/gradle.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/gradle.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
scab_gradle_work "$ROOT/fixtures/gradle-samename-subproject"
scab_gradle_runtime "$TEMURIN_IMAGE_17" :demo
