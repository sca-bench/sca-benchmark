#!/bin/sh
# maven-patched-fork 입력 빌드. 두 단계다.
# 1) Apache Commons Text 1.9 를 공식 태그 rel/commons-text-1.9 의 커밋 소스(GitHub 압축 파일, sha256 고정)에서
#    다시 빌드한다. 빌드 전에 fixtures/maven-patched-fork/patches/CVE-2022-42889.patch 를 적용한다(1.10.0 의
#    CVE-2022-42889 수정 가운데 기본 보간기에서 dns, script, url 조회를 뺀 부분만 옮긴 백포트). 좌표와 버전은
#    org.apache.commons:commons-text:1.9 그대로이고 JAR 안 META-INF/maven 의 pom.properties 도 1.9 다.
#    컴파일러는 Maven Central 판(JDK 1.8)과 다른 Temurin 17 이다(배포판이 자기 JDK 로 다시 빌드하는 것과 같다).
#    결과 JAR 과 그 소스의 pom.xml 을 프로젝트 안 파일 저장소 fixtures/maven-patched-fork/repo/ 에 둔다.
# 2) 같은 디렉토리의 앱을 maven-shade-plugin 3.6.0 기본 설정(relocation 없음)으로 합쳐 app.jar 를 만든다.
#    commons-text 1.9 는 pom.xml 의 파일 저장소(repo/)에서 받는다. 이 fixture 전용 로컬 저장소를 쓰고 매번
#    commons-text 를 지운 뒤 빌드하며, 해석된 JAR 이 repo/ 의 JAR 과 같은지 확인한다(common.sh 의 pf_app_run).
# project.build.outputTimestamp 로 항목 시각을 고정해, 같은 이미지에서 다시 빌드하면 두 JAR 모두 바이트가 같다.
# 인자 --check 를 주면 커밋된 파일을 덮어쓰지 않고, 다시 빌드한 commons-text JAR, 그 pom, app.jar 의 sha256 이
# 커밋된 것과 같은지만 확인한다.
# 이미지와 공통 절차는 truth/_lib/maven.sh, 사내 TLS 가로채기 대응은 truth/lib/ca.sh, 소스와 빌드 설정은 common.sh 를 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
SCAB_MAVEN_DOCKER_ARGS=$SCAB_CA_DOCKER_ARGS
. "$ROOT/truth/maven-patched-fork/common.sh"

scab_maven_work "$PF_FIX"
rm -f "$WORK/src/app.jar"

# 1) commons-text 1.9 백포트판
pf_ct_build ct patch
CTJAR="$WORK/ct/target/commons-text-1.9.jar"
rm -rf "${WORK:?}/src/repo"
mkdir -p "$WORK/src/$PF_REPO_DIR"
cp "$CTJAR" "$WORK/src/$PF_REPO_DIR/commons-text-1.9.jar"
cp "$WORK/ct/pom.xml" "$WORK/src/$PF_REPO_DIR/commons-text-1.9.pom"

# 2) 앱
log "mvn package ($MAVEN_IMAGE_JDK21, 로컬 저장소 $PF_APP_M2)"
pf_app_run "mvn -B -ntp -DskipTests package"
UBER="$WORK/src/target/maven-patched-fork-1.0.0-uber.jar"
log "$(basename "$UBER") sha256 $(shasum -a 256 "$UBER" | cut -d' ' -f1) $(wc -c < "$UBER" | tr -d ' ') bytes"

if [ "${1:-}" = "--check" ]; then
  bad=0
  for p in "$CTJAR:$PF_REPO_DIR/commons-text-1.9.jar" "$WORK/ct/pom.xml:$PF_REPO_DIR/commons-text-1.9.pom" "$UBER:app.jar"; do
    a=$(shasum -a 256 "${p%%:*}" | cut -d' ' -f1); b=$(shasum -a 256 "$PF_FIX/${p#*:}" | cut -d' ' -f1)
    if [ "$a" = "$b" ]; then log "재빌드 일치 ${p#*:} $b"; else log "재빌드 불일치 ${p#*:} 커밋 $b 재빌드 $a"; bad=1; fi
  done
  exit $bad
fi
rm -rf "$PF_FIX/repo"
mkdir -p "$PF_FIX/$PF_REPO_DIR"
cp "$CTJAR" "$PF_FIX/$PF_REPO_DIR/commons-text-1.9.jar"
cp "$WORK/ct/pom.xml" "$PF_FIX/$PF_REPO_DIR/commons-text-1.9.pom"
cp "$UBER" "$PF_FIX/app.jar"
log "복사 완료"
