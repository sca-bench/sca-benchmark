#!/bin/sh
# maven-duplicate-dependency 정답 재도출: 같은 의존성(junit, test)을 두 번 선언한 POM 을 실제로 빌드하는
# Maven 3.9 의 런타임 해석 결과. 임시 사본에서 mvn dependency:list -DincludeScope=runtime
# (Maven 3.9.16, Temurin 21)을 실행한다. Maven 3.9 는 중복 선언에 경고만 내고 진행한다.
# junit 은 test scope 라 결과에 없다. 이미지와 공통 절차는 truth/_lib/maven.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
scab_maven_work "$ROOT/fixtures/maven-duplicate-dependency"
scab_maven_runtime_list "$MAVEN_IMAGE_JDK21"
