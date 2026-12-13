#!/bin/sh
# maven-vuln-pinned 정답 재도출: 취약 버전으로 고정한 직접 의존성 2개(commons-fileupload 1.4, httpclient 4.5.12)의
# 배포 런타임 클래스패스. 임시 사본에서 mvn dependency:list -DincludeScope=runtime(Maven 3.9.16, Temurin 21)을
# 실행해 compile, runtime scope 의존성만 낸다(test scope 의 junit 4.12 와 hamcrest-core 1.3 제외).
# 이미지와 공통 절차는 truth/_lib/maven.sh 머리말을 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
scab_maven_work "$ROOT/fixtures/maven-vuln-pinned"
scab_maven_runtime_list "$MAVEN_IMAGE_JDK21"
