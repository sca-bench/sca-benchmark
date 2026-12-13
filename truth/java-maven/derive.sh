#!/bin/sh
# java-maven 정답 재도출: jar 패키징 Maven 프로젝트의 배포 런타임 클래스패스.
# 임시 사본에서 mvn dependency:list -DincludeScope=runtime(Maven 3.9.16, Temurin 21)을 실행해
# compile, runtime scope 의존성만 낸다(test 의 junit-jupiter 트리, provided 의 lombok 제외).
# 이미지와 공통 절차는 truth/_lib/maven.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
scab_maven_work "$ROOT/fixtures/java-maven"
scab_maven_runtime_list "$MAVEN_IMAGE_JDK21"
