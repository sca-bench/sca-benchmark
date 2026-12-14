#!/bin/sh
# maven-shade-relocated 입력 JAR 빌드. fixtures/maven-shade-relocated 의 Maven 프로젝트를 임시 사본에서
# mvn package 로 빌드하고(maven-shade-plugin 3.6.0, 라이브러리 패키지를 scab.shaded 아래로 relocation),
# relocated 분류자 JAR 을 fixtures/maven-shade-relocated/app.jar 로 복사한다.
# project.build.outputTimestamp 로 항목 시각을 고정해, 같은 이미지에서 다시 빌드하면 바이트가 같다.
# 인자 --check 를 주면 커밋된 JAR 을 덮어쓰지 않고 다시 빌드한 결과와 sha256 이 같은지만 확인한다.
# 이미지와 공통 절차는 truth/_lib/maven.sh, 사내 TLS 가로채기 대응은 truth/lib/ca.sh 를 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
SCAB_MAVEN_DOCKER_ARGS=$SCAB_CA_DOCKER_ARGS
scab_maven_work "$ROOT/fixtures/maven-shade-relocated"
rm -f "$WORK/src/app.jar"
log "mvn package ($MAVEN_IMAGE_JDK21)"
scab_maven_run "$MAVEN_IMAGE_JDK21" "$(scab_ca_java_hint)
mvn -B -ntp -DskipTests package"
OUT="$WORK/src/target/maven-shade-relocated-1.0.0-relocated.jar"
got=$(shasum -a 256 "$OUT" | cut -d' ' -f1)
log "$(basename "$OUT") sha256 $got $(wc -c < "$OUT" | tr -d ' ') bytes"
if [ "${1:-}" = "--check" ]; then
  want=$(shasum -a 256 "$ROOT/fixtures/maven-shade-relocated/app.jar" | cut -d' ' -f1)
  if [ "$got" = "$want" ]; then log "재빌드 일치 fixtures/maven-shade-relocated/app.jar $want"; exit 0; fi
  log "재빌드 불일치 fixtures/maven-shade-relocated/app.jar 커밋 $want 재빌드 $got"; exit 1
fi
cp "$OUT" "$ROOT/fixtures/maven-shade-relocated/app.jar"
log "복사 완료"
