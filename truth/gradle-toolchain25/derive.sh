#!/bin/sh
# gradle-toolchain25 정답 재도출: 임시 사본에서 fixture 의 wrapper(Gradle 9.3.1)를 Temurin 25 로 실행해
# 루트 프로젝트 runtimeClasspath 를 해석한다. java.toolchain.languageVersion=25 선언이라 JDK 25 가 있어야 해석된다.
# 이미지와 공통 절차(init 스크립트로 runtimeClasspath 의 jar 아티팩트를 기록)는 truth/_lib/gradle.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/gradle.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
scab_gradle_work "$ROOT/fixtures/gradle-toolchain25"
scab_gradle_runtime "$TEMURIN_IMAGE_25" :
