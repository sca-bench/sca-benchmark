#!/bin/sh
# gradle-wrapper-legacy 정답 재도출: 임시 사본에서 fixture 의 wrapper(Gradle 6.9.4)를 Temurin 11 로 실행해
# 루트 프로젝트 runtimeClasspath 를 해석한다. Gradle 6.9.4 는 JDK 17 이상에서 settings.gradle 컴파일부터 실패한다.
# okio 는 멀티플랫폼 루트라 jar 가 없고 okio-jvm 으로 대체돼 결과에 okio-jvm 만 남는다.
# 이미지와 공통 절차(init 스크립트로 runtimeClasspath 의 jar 아티팩트를 기록)는 truth/_lib/gradle.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/gradle.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
scab_gradle_work "$ROOT/fixtures/gradle-wrapper-legacy"
scab_gradle_runtime "$TEMURIN_IMAGE_11" :
