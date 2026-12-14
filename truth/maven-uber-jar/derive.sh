#!/bin/sh
# maven-uber-jar 정답 재도출: 커밋된 uber JAR(fixtures/maven-uber-jar/app.jar)에 들어간 라이브러리.
# 1) JAR 의 sha256 이 기록한 값과 같은지 확인한다(빌드는 truth/maven-uber-jar/build.sh, 다시 빌드해도 같은 바이트).
# 2) 같은 디렉토리의 Maven 프로젝트에서 mvn dependency:list -DincludeScope=runtime 으로 배포 런타임 클래스패스를
#    뽑는다(maven-shade-plugin 은 compile, runtime scope 만 넣고 provided, test scope 는 넣지 않는다).
# 3) JAR 안 META-INF/maven/<group>/<artifact>/pom.properties 목록(프로젝트 자신 제외)이 2)와 같은지 대조하고,
#    다르면 실패한다. 같으면 2)의 목록을 낸다.
# 이미지와 공통 절차는 truth/_lib/maven.sh, 사내 TLS 가로채기 대응은 truth/lib/ca.sh 를 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
SCAB_MAVEN_DOCKER_ARGS=$SCAB_CA_DOCKER_ARGS
JAR="$ROOT/fixtures/maven-uber-jar/app.jar"
WANT_SHA256=134e7a4a1016dbc2ffcc1ea86dd871772d3673e824e42480e227e7b8cd42fb69
got=$(shasum -a 256 "$JAR" | cut -d' ' -f1)
[ "$got" = "$WANT_SHA256" ] || { log "입력 JAR sha256 불일치: $got (기록 $WANT_SHA256)"; exit 1; }
log "입력 JAR sha256 $got"

scab_maven_work "$ROOT/fixtures/maven-uber-jar"
scab_maven_runtime_list "$MAVEN_IMAGE_JDK21" > "$WORK/runtime.purls"

unzip -Z1 "$JAR" | grep '^META-INF/maven/[^/]*/[^/]*/pom\.properties$' | while read -r e; do
  unzip -p "$JAR" "$e" | tr -d '\r' | awk -F= '
    $1 == "groupId" { g = $2 } $1 == "artifactId" { a = $2 } $1 == "version" { v = $2 }
    END { if (g != "org.openchain.scab") print "pkg:maven/" g "/" a "@" v }'
done | sort -u > "$WORK/jar.purls"
log "JAR 안 pom.properties: $(tr '\n' ' ' < "$WORK/jar.purls")"
if ! cmp -s "$WORK/runtime.purls" "$WORK/jar.purls"; then
  log "dependency:list 와 JAR 안 pom.properties 가 다르다"
  diff "$WORK/runtime.purls" "$WORK/jar.purls" >&2 || true
  exit 1
fi
log "dependency:list 와 JAR 안 pom.properties 일치($(wc -l < "$WORK/jar.purls" | tr -d ' ')개)"
cat "$WORK/runtime.purls"
