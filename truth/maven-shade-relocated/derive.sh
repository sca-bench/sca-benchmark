#!/bin/sh
# maven-shade-relocated 정답 재도출: 라이브러리 패키지를 scab.shaded 아래로 relocation 한 uber JAR
# (fixtures/maven-shade-relocated/app.jar)에 클래스가 들어간 라이브러리.
# 1) JAR 의 sha256 이 기록한 값과 같은지 확인한다.
# 2) 같은 디렉토리의 Maven 프로젝트를 컨테이너에서 다시 빌드해(mvn package) 커밋된 JAR 과 바이트가 같은지 확인하고,
#    같은 실행에서 mvn dependency:list -DincludeScope=runtime 으로 배포 런타임 클래스패스를 뽑는다.
# 3) 포함 목록을 세 근거로 대조한다. 어긋나면 실패한다.
#    - 빌드 로그의 shade 포함 목록("Including <g>:<a>:jar:<v> in the shaded jar.")
#    - 2)의 dependency:list 결과
#    - JAR 안 META-INF/maven/<group>/<artifact>/pom.properties(프로젝트 자신 제외. shade 기본 동작으로 남는다)
#    또 shade 가 만든 dependency-reduced-pom.xml 에 포함된 아티팩트가 남지 않았는지(provided, test 만 남는지) 본다.
# 4) relocation 확인: 프로젝트 자신(org/openchain/scab/)과 META-INF/versions/9/module-info.class 를 빼면 모든
#    클래스가 scab/shaded/ 아래에 있어야 한다.
# 5) 독립 확인: 런타임 의존성 원본 JAR 을 Maven Central 에서 받아(mvn dependency:copy-dependencies) 클래스마다
#    javap -c -p 출력을 정규화한 SHA-1 을 대조한다(truth/_lib/JarJavapSha1.java). 입력 JAR 쪽은 항목 이름과
#    출력에서 scab/shaded/ 접두사를 지워 relocation 을 되돌린다. relocation 은 상수 풀을 다시 쓰므로 클래스 파일
#    바이트는 원본과 다르고, 디스어셈블 결과로 비교한다.
#    - 입력 JAR 의 클래스는 프로젝트 자신을 빼면 모두 어떤 원본 JAR 의 클래스와 이름과 정규화 SHA-1 이 같아야 한다.
#    - 원본 JAR 마다 클래스가 모두 입력 JAR 에 있어야 한다. 단, 여러 JAR 에 같은 이름으로 있어 shade 가 하나만
#      남긴 META-INF/versions/9/module-info.class 는 셈에서 뺀다.
# 6) 적용 CVE 의 취약 클래스가 relocation 한 이름으로 JAR 에 있는지 확인한다.
# 모두 맞으면 클래스가 들어간 라이브러리 목록을 낸다.
# 이미지와 공통 절차는 truth/_lib/maven.sh, 사내 TLS 가로채기 대응은 truth/lib/ca.sh 를 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
SCAB_MAVEN_DOCKER_ARGS=$SCAB_CA_DOCKER_ARGS
JAR="$ROOT/fixtures/maven-shade-relocated/app.jar"
WANT_SHA256=b736abf481634af43a7fcd1b4a815a445b937683b1aecc2a8121ace965af5f51
PREFIX=scab/shaded/
got=$(shasum -a 256 "$JAR" | cut -d' ' -f1)
[ "$got" = "$WANT_SHA256" ] || { log "입력 JAR sha256 불일치: $got (기록 $WANT_SHA256)"; exit 1; }
log "입력 JAR sha256 $got"

scab_maven_work "$ROOT/fixtures/maven-shade-relocated"
rm -f "$WORK/src/app.jar"
mkdir -p "$WORK/tools"
cp "$ROOT/truth/_lib/JarJavapSha1.java" "$WORK/tools/"
cp "$JAR" "$WORK/input.jar"

# 2) 다시 빌드, dependency:list, 원본 JAR 받기, javap 정규화 SHA-1
log "mvn package + dependency:list + copy-dependencies + javap ($MAVEN_IMAGE_JDK21)"
scab_maven_run "$MAVEN_IMAGE_JDK21" "$(scab_ca_java_hint)
mvn -B -ntp -DskipTests package > /w/build.log 2>&1 || { cat /w/build.log; exit 1; }
mvn -B -ntp $MAVEN_DEP_PLUGIN:list -DincludeScope=runtime -DoutputFile=/w/deps.txt \
  && mvn -B -ntp $MAVEN_DEP_PLUGIN:copy-dependencies -DincludeScope=runtime -DoutputDirectory=/w/lib \
  && unset JAVA_TOOL_OPTIONS \
  && java /w/tools/JarJavapSha1.java --strip $PREFIX /w/input.jar > /w/input.sha1 \
  && java /w/tools/JarJavapSha1.java /w/lib/*.jar > /w/lib.sha1"
REBUILT="$WORK/src/target/maven-shade-relocated-1.0.0-relocated.jar"
rb=$(shasum -a 256 "$REBUILT" | cut -d' ' -f1)
[ "$rb" = "$WANT_SHA256" ] || { log "다시 빌드한 JAR 이 커밋된 JAR 과 다르다: $rb"; exit 1; }
log "다시 빌드한 JAR 이 커밋된 JAR 과 같다"

# 3) 포함 목록 세 근거 대조
scab_maven_parse_list < "$WORK/deps.txt" > "$WORK/deps.rows"
awk '{ print "pkg:maven/" $1 "/" $2 "@" $3 }' "$WORK/deps.rows" | sort -u > "$WORK/runtime.purls"
sed -n 's/^\[INFO\] Including \([^:]*\):\([^:]*\):jar:\([^ ]*\) in the shaded jar\.$/pkg:maven\/\1\/\2@\3/p' "$WORK/build.log" \
  | grep -v '^pkg:maven/org\.openchain\.scab/' | sort -u > "$WORK/shade.purls"
unzip -Z1 "$JAR" | grep '^META-INF/maven/[^/]*/[^/]*/pom\.properties$' | while read -r e; do
  unzip -p "$JAR" "$e" | tr -d '\r' | awk -F= '
    $1 == "groupId" { g = $2 } $1 == "artifactId" { a = $2 } $1 == "version" { v = $2 }
    END { if (g != "org.openchain.scab") print "pkg:maven/" g "/" a "@" v }'
done | sort -u > "$WORK/jar.purls"
log "shade 포함 목록: $(tr '\n' ' ' < "$WORK/shade.purls")"
[ -s "$WORK/shade.purls" ] || { log "빌드 로그에서 shade 포함 목록을 찾지 못했다"; exit 1; }
for f in runtime jar; do
  if ! cmp -s "$WORK/shade.purls" "$WORK/$f.purls"; then
    log "shade 포함 목록과 $f 목록이 다르다"; diff "$WORK/shade.purls" "$WORK/$f.purls" >&2 || true; exit 1
  fi
done
log "shade 포함 목록, dependency:list, JAR 안 pom.properties 일치($(wc -l < "$WORK/shade.purls" | tr -d ' ')개)"
DRP="$WORK/src/target/dependency-reduced-pom.xml"
[ -s "$DRP" ] || { log "dependency-reduced-pom.xml 이 없다"; exit 1; }
tr -d ' \t\n\r' < "$DRP" | grep -o '<dependency><groupId>[^<]*</groupId><artifactId>[^<]*</artifactId>' \
  | sed 's#<dependency><groupId>\([^<]*\)</groupId><artifactId>\([^<]*\)</artifactId>#\1/\2#' | sort > "$WORK/drp.ga"
log "dependency-reduced-pom.xml 에 남은 의존성: $(tr '\n' ' ' < "$WORK/drp.ga")"
sed 's#^pkg:maven/##; s#@.*##' "$WORK/shade.purls" | sort > "$WORK/shade.ga"
if [ -n "$(comm -12 "$WORK/shade.ga" "$WORK/drp.ga")" ]; then log "shade 에 포함된 아티팩트가 dependency-reduced-pom.xml 에 남았다"; exit 1; fi

# 4) relocation 확인
unzip -Z1 "$JAR" | grep '\.class$' | grep -v -e '^org/openchain/scab/' -e '^META-INF/versions/9/module-info\.class$' \
  | grep -v "^$PREFIX" > "$WORK/unrelocated" || true
[ ! -s "$WORK/unrelocated" ] || { log "relocation 되지 않은 클래스: $(head -5 "$WORK/unrelocated" | tr '\n' ' ')"; exit 1; }
log "라이브러리 클래스가 모두 $PREFIX 아래에 있다"

# 5) javap 정규화 SHA-1 대조
log "원본 JAR: $(ls "$WORK/lib" | tr '\n' ' ')"
awk -v report="$WORK/report" '
  FILENAME ~ /deps\.rows$/ { j = $2 "-" $3 ($4 == "-" ? "" : "-" $4) ".jar"; purl[j] = "pkg:maven/" $1 "/" $2 "@" $3; next }
  FILENAME ~ /lib\.sha1$/ {
    key = $2 " " $3
    owner[key] = $1
    if ($3 != "META-INF/versions/9/module-info.class") total[$1]++
    next
  }
  {
    if ($3 ~ /^org\/openchain\/scab\//) { own++; next }
    key = $2 " " $3
    if (!(key in owner)) { print "원본 JAR 과 정규화 SHA-1 이 같은 클래스가 없음: " $3 > "/dev/stderr"; unmatched++; bad = 1; next }
    if ($3 != "META-INF/versions/9/module-info.class") found[owner[key]]++
    matched++
  }
  END {
    printf "입력 클래스 %d개 중 원본과 일치 %d개, 프로젝트 자신 %d개, 일치 없음 %d개\n", matched + own + unmatched, matched, own, unmatched + 0 > report
    for (j in total) {
      printf "%s 클래스 %d개 중 %d개 있음\n", j, total[j], found[j] + 0 > report
      if (found[j] != total[j]) { print j " 의 클래스가 일부 빠졌다" > "/dev/stderr"; bad = 1 }
      if (!(j in purl)) { print j " 를 의존성 목록과 맞추지 못함" > "/dev/stderr"; bad = 1 }
      else if (found[j] > 0) print purl[j]
    }
    exit bad
  }' "$WORK/deps.rows" "$WORK/lib.sha1" "$WORK/input.sha1" | sort -u > "$WORK/classes.purls"
while read -r l; do log "$l"; done < "$WORK/report"
cmp -s "$WORK/classes.purls" "$WORK/shade.purls" || { log "클래스 대조 결과와 shade 포함 목록이 다르다"; exit 1; }

# 6) 취약 클래스 존재 확인(relocation 한 이름)
for c in org/apache/commons/text/lookup/StringLookupFactory org/apache/commons/text/lookup/ScriptStringLookup \
         org/apache/commons/text/lookup/DnsStringLookup org/apache/commons/text/lookup/UrlStringLookup \
         org/apache/commons/lang3/ClassUtils org/yaml/snakeyaml/constructor/Constructor org/yaml/snakeyaml/Yaml; do
  unzip -Z1 "$JAR" "$PREFIX$c.class" >/dev/null 2>&1 || { log "취약 클래스 없음: $PREFIX$c.class"; exit 1; }
done
log "취약 클래스 7개가 $PREFIX 아래에 있다"
cat "$WORK/shade.purls"
