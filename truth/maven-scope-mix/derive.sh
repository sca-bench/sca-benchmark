#!/bin/sh
# maven-scope-mix 정답 재도출: mvn package 로 만든 war 의 WEB-INF/lib 에 실제로 들어간 jar.
# 임시 사본에서 mvn -B -DskipTests package(Maven 3.9.16, Temurin 17, maven-war-plugin 3.4.0)를 실행하고
# war 의 WEB-INF/lib 목록을 같은 실행의 dependency:list 결과와 맞춰 purl 로 낸다.
# optional(xz), provided, system, test scope 는 war 에 들어가지 않아 자연히 빠진다.
# 이미지와 공통 절차는 truth/_lib/maven.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
scab_maven_work "$ROOT/fixtures/maven-scope-mix"
scab_maven_war_lib "$MAVEN_IMAGE_JDK17"
