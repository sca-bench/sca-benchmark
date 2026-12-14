#!/bin/sh
# maven-uber-jar, maven-uber-jar-bare 입력 JAR 빌드. fixtures/maven-uber-jar 의 Maven 프로젝트를 임시 사본에서
# mvn package 로 빌드하고(maven-shade-plugin 3.6.0, relocation 없음), shade 실행 두 개의 산출물을 복사한다.
#   uber 분류자 JAR  -> fixtures/maven-uber-jar/app.jar       (shade 기본 설정, META-INF/maven 유지)
#   bare 분류자 JAR  -> fixtures/maven-uber-jar-bare/app.jar  (같은 입력에서 META-INF/maven/** 와 META-INF/MANIFEST.MF 만 제외)
# project.build.outputTimestamp 로 항목 시각을 고정해, 같은 이미지에서 다시 빌드하면 바이트가 같다.
# 인자 --check 를 주면 커밋된 JAR 을 덮어쓰지 않고 다시 빌드한 결과와 sha256 이 같은지만 확인한다.
# 이미지와 공통 절차는 truth/_lib/maven.sh, 사내 TLS 가로채기 대응은 truth/lib/ca.sh 를 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
SCAB_MAVEN_DOCKER_ARGS=$SCAB_CA_DOCKER_ARGS
scab_maven_work "$ROOT/fixtures/maven-uber-jar"
rm -f "$WORK/src/app.jar"
log "mvn package ($MAVEN_IMAGE_JDK21)"
scab_maven_run "$MAVEN_IMAGE_JDK21" "$(scab_ca_java_hint)
mvn -B -ntp -DskipTests package"
UBER="$WORK/src/target/maven-uber-jar-1.0.0-uber.jar"
BARE="$WORK/src/target/maven-uber-jar-1.0.0-bare.jar"
for j in "$UBER" "$BARE"; do log "$(basename "$j") sha256 $(shasum -a 256 "$j" | cut -d' ' -f1) $(wc -c < "$j" | tr -d ' ') bytes"; done
if [ "${1:-}" = "--check" ]; then
  bad=0
  for p in "$UBER:fixtures/maven-uber-jar/app.jar" "$BARE:fixtures/maven-uber-jar-bare/app.jar"; do
    a=$(shasum -a 256 "${p%%:*}" | cut -d' ' -f1); b=$(shasum -a 256 "$ROOT/${p#*:}" | cut -d' ' -f1)
    if [ "$a" = "$b" ]; then log "재빌드 일치 ${p#*:} $b"; else log "재빌드 불일치 ${p#*:} 커밋 $b 재빌드 $a"; bad=1; fi
  done
  exit $bad
fi
cp "$UBER" "$ROOT/fixtures/maven-uber-jar/app.jar"
cp "$BARE" "$ROOT/fixtures/maven-uber-jar-bare/app.jar"
log "복사 완료"
