#!/bin/sh
# maven-patched-fork 정답 재도출: CVE-2022-42889 수정을 백포트해 다시 빌드한 commons-text 1.9 를 담은 uber JAR
# (fixtures/maven-patched-fork/app.jar)에 클래스가 들어간 라이브러리와, CVE-2022-42889 가 적용되지 않는 근거.
# 1) 입력 JAR 의 sha256 이 기록한 값과 같은지 확인한다.
# 2) build.sh --check 로 commons-text 백포트판과 app.jar 를 다시 빌드해 커밋된 파일과 바이트가 같은지 확인한다.
# 3) mvn dependency:list -DincludeScope=runtime 결과와 JAR 안 META-INF/maven/*/*/pom.properties 목록(프로젝트 자신
#    제외)이 같은지 대조한다. commons-text 는 repo/ 의 백포트판으로 해석되는지 확인한다(common.sh 의 pf_app_run).
# 4) 백포트의 범위 확인. 같은 소스를 패치 없이 같은 이미지와 설정으로 빌드한 대조판(control)을 만들고,
#    입력 JAR 안 commons-text 클래스와 비교한다.
#    - 입력 JAR 안 commons-text 클래스는 repo/ 의 백포트판 JAR 과 바이트가 같아야 한다.
#    - 대조판과 바이트가 다른 클래스는 StringLookupFactory.class 하나여야 한다.
#    - 그 클래스의 정규화한 javap -c -p 출력(truth/_lib/JarJavapSha1.java)은 addDefaultStringLookups 메서드만 달라야 한다.
#    Maven Central 원본 1.9 와도 비교한다(컴파일러가 JDK 1.8 대 17 로 다르다).
#    - 클래스 파일 바이트가 같은 것의 개수를 기록한다(다시 빌드하면 모두 달라진다).
#    - 정규화한 javap 출력이 다른 클래스 집합은 "대조판과 Central 의 차이(컴파일러 차이)"에 StringLookupFactory 를
#      더한 것과 같아야 하고, StringLookupFactory 는 대조판과 Central 의 javap 출력이 같아야 한다. 그래서 Central
#      대비 StringLookupFactory 의 차이는 백포트뿐이다. diff 를 기록에 남긴다.
# 5) 동작 확인(truth/maven-patched-fork/InterpolatorCheck.java). 입력 JAR 에서는 기본 조회 목록에 dns, script, url 이
#    없고 StringSubstitutor.createInterpolator() 가 세 조회를 치환하지 않아야 한다. Central 원본을 앞에 둔
#    클래스패스에서는 세 조회가 목록에 있고 dns, url 은 치환되며 script 는 조회를 시도해야 한다(JDK 21 에는
#    JavaScript 엔진이 없어 엔진을 찾다 실패한다).
# 6) 적용 CVE 두 건의 취약 클래스가 JAR 에 있는지 확인한다.
# 모두 맞으면 3)의 목록을 낸다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
SCAB_MAVEN_DOCKER_ARGS=$SCAB_CA_DOCKER_ARGS
. "$ROOT/truth/maven-patched-fork/common.sh"
JAR="$PF_FIX/app.jar"
WANT_SHA256=ed4f7739236c8c85ca70401fb53fa91254847e6d6df2b7cb73d5a9b5d0e4d5e2
CLS=org/apache/commons/text/lookup/StringLookupFactory.class
got=$(shasum -a 256 "$JAR" | cut -d' ' -f1)
[ "$got" = "$WANT_SHA256" ] || { log "입력 JAR sha256 불일치: $got (기록 $WANT_SHA256)"; exit 1; }
log "입력 JAR sha256 $got"

# 2) 재빌드
sh "$ROOT/truth/maven-patched-fork/build.sh" --check

scab_maven_work "$PF_FIX"
rm -f "$WORK/src/app.jar"
mkdir -p "$WORK/tools" "$WORK/jars"
cp "$ROOT/truth/_lib/JarJavapSha1.java" "$ROOT/truth/_lib/JarClassSha1.java" "$ROOT/truth/maven-patched-fork/InterpolatorCheck.java" "$WORK/tools/"
cp "$JAR" "$WORK/jars/input.jar"
cp "$PF_FIX/$PF_REPO_DIR/commons-text-1.9.jar" "$WORK/jars/patched.jar"
pf_fetch "$PF_CENTRAL_URL" "$PF_CENTRAL_SHA256" "$WORK/jars/central.jar"
log "Maven Central commons-text 1.9 sha256 $PF_CENTRAL_SHA256"

# 4) 대조판 빌드(패치 없음)
pf_ct_build control nopatch
cp "$WORK/control/target/commons-text-1.9.jar" "$WORK/jars/control.jar"

# 3) dependency:list, 5) 동작 확인, 4) 클래스 SHA-1 과 javap 출력(모두 JDK 21 컨테이너 한 번에)
log "dependency:list + 클래스 대조 + 동작 확인 ($MAVEN_IMAGE_JDK21)"
pf_app_run "mvn -B -ntp $MAVEN_DEP_PLUGIN:list -DincludeScope=runtime -DoutputFile=/w/deps.txt
unset JAVA_TOOL_OPTIONS
cd /w/jars
java /w/tools/JarClassSha1.java input.jar patched.jar control.jar central.jar > /w/class.sha1
java /w/tools/JarJavapSha1.java --dump /w/javap patched.jar control.jar central.jar > /w/javap.sha1
java -cp input.jar /w/tools/InterpolatorCheck.java > /w/check.input
java -cp central.jar:input.jar /w/tools/InterpolatorCheck.java > /w/check.central"

# 3) 포함 목록 대조
scab_maven_parse_list < "$WORK/deps.txt" > "$WORK/deps.rows"
[ -s "$WORK/deps.rows" ] || { log "dependency:list 결과가 비었다"; exit 1; }
awk '{ print "pkg:maven/" $1 "/" $2 "@" $3 }' "$WORK/deps.rows" | sort -u > "$WORK/runtime.purls"
unzip -Z1 "$JAR" | grep '^META-INF/maven/[^/]*/[^/]*/pom\.properties$' | while read -r e; do
  unzip -p "$JAR" "$e" | tr -d '\r' | awk -F= '
    $1 == "groupId" { g = $2 } $1 == "artifactId" { a = $2 } $1 == "version" { v = $2 }
    END { if (g != "org.openchain.scab") print "pkg:maven/" g "/" a "@" v }'
done | sort -u > "$WORK/jar.purls"
log "JAR 안 pom.properties: $(tr '\n' ' ' < "$WORK/jar.purls")"
if ! cmp -s "$WORK/runtime.purls" "$WORK/jar.purls"; then
  log "dependency:list 와 JAR 안 pom.properties 가 다르다"; diff "$WORK/runtime.purls" "$WORK/jar.purls" >&2 || true; exit 1
fi
log "dependency:list 와 JAR 안 pom.properties 일치($(wc -l < "$WORK/jar.purls" | tr -d ' ')개)"

# 4) 클래스 대조. class.sha1 행: <JAR> <SHA-1> <항목>
awk -v cls="$CLS" -v report="$WORK/report" '
  $3 !~ /^org\/apache\/commons\/text\// { next }
  { h[$1, $3] = $2; n[$3] = 1; if ($1 == "patched.jar") np++; if ($1 == "central.jar") nc++ }
  END {
    for (k in n) {
      if (h["input.jar", k] != h["patched.jar", k]) { print "입력 JAR 과 백포트판의 클래스가 다르다: " k > "/dev/stderr"; bad = 1 }
      if (h["patched.jar", k] != h["control.jar", k]) { diffc++; if (k != cls) { print "대조판과 다른 클래스: " k > "/dev/stderr"; bad = 1 } }
      if (h["patched.jar", k] == h["central.jar", k]) samec++
    }
    if (diffc != 1) { print "대조판과 다른 클래스가 StringLookupFactory 하나가 아니다(" diffc + 0 ")" > "/dev/stderr"; bad = 1 }
    if (np != nc) { print "백포트판과 Central 의 클래스 수가 다르다" > "/dev/stderr"; bad = 1 }
    printf "commons-text 클래스 %d개: 입력 JAR 과 백포트판 바이트 일치, 대조판과 다른 클래스 %d개(StringLookupFactory), Central 원본과 바이트가 같은 클래스 %d개\n", np, diffc, samec + 0 > report
    exit bad
  }' "$WORK/class.sha1"
while read -r l; do log "$l"; done < "$WORK/report"

# javap 정규화 대조. javap.sha1 행: <JAR> <SHA-1> <항목>
awk '{ h[$1, $3] = $2; n[$3] = 1 }
  END { for (k in n) {
    if (h["patched.jar", k] != h["central.jar", k]) print "pc", k
    if (h["control.jar", k] != h["central.jar", k]) print "cc", k
  } }' "$WORK/javap.sha1" | sort > "$WORK/javap.diffs"
sed -n 's/^pc //p' "$WORK/javap.diffs" | sort > "$WORK/javap.pc"
{ sed -n 's/^cc //p' "$WORK/javap.diffs"; echo "$CLS"; } | sort -u > "$WORK/javap.want"
log "javap 출력이 Central 과 다른 클래스: 백포트판 $(wc -l < "$WORK/javap.pc" | tr -d ' ')개, 대조판(컴파일러 차이) $(grep -c '^cc ' "$WORK/javap.diffs" || true)개"
cmp -s "$WORK/javap.pc" "$WORK/javap.want" || { log "Central 대비 javap 차이가 컴파일러 차이와 백포트로 설명되지 않는다"; diff "$WORK/javap.want" "$WORK/javap.pc" >&2 || true; exit 1; }
if grep -q "^cc $CLS\$" "$WORK/javap.diffs"; then log "StringLookupFactory 가 컴파일러 차이로도 달라 백포트만 가를 수 없다"; exit 1; fi
log "컴파일러 차이 클래스: $(sed -n 's#^cc org/apache/commons/text/##p' "$WORK/javap.diffs" | tr '\n' ' ')"
# StringLookupFactory: 메서드(빈 줄로 나뉜 블록) 가운데 addDefaultStringLookups 만 달라야 한다.
P="$WORK/javap/patched.jar/$CLS.javap"; C="$WORK/javap/central.jar/$CLS.javap"
split_methods() { awk -v out="$2" 'BEGIN { RS = ""; ORS = "\n\n" } { if ($0 ~ /addDefaultStringLookups\(/) print > (out ".method"); else print > (out ".rest") }' "$1"; }
split_methods "$P" "$WORK/sp"; split_methods "$C" "$WORK/sc"
cmp -s "$WORK/sp.rest" "$WORK/sc.rest" || { log "StringLookupFactory 의 addDefaultStringLookups 밖에서 Central 과 javap 출력이 다르다"; diff "$WORK/sc.rest" "$WORK/sp.rest" >&2 || true; exit 1; }
! cmp -s "$WORK/sp.method" "$WORK/sc.method" || { log "addDefaultStringLookups 가 Central 과 같다(패치가 빠졌다)"; exit 1; }
log "StringLookupFactory 는 Central 원본과 addDefaultStringLookups 만 다르다(javap 정규화 출력, - Central, + 백포트판):"
diff -u "$WORK/sc.method" "$WORK/sp.method" | tail -n +3 >&2 || true

# 5) 동작 확인
log "입력 JAR: $(tr '\n' ';' < "$WORK/check.input")"
log "Central 원본: $(tr '\n' ';' < "$WORK/check.central")"
for k in dns script url; do
  grep '^defaults ' "$WORK/check.input" | tr ', ' '\n\n' | grep -qx "$k" && { log "입력 JAR 기본 조회 목록에 $k 가 있다"; exit 1; }
  grep '^defaults ' "$WORK/check.central" | tr ', ' '\n\n' | grep -qx "$k" || { log "Central 원본 기본 조회 목록에 $k 가 없다"; exit 1; }
  grep -q "^$k not-interpolated " "$WORK/check.input" || { log "입력 JAR 이 $k 조회를 치환했다"; exit 1; }
done
grep -q '^dns interpolated ' "$WORK/check.central" && grep -q '^url interpolated scab-url-content' "$WORK/check.central" \
  && grep -q '^script attempted ' "$WORK/check.central" || { log "Central 원본에서 dns, url 치환 또는 script 조회 시도가 확인되지 않는다"; exit 1; }
log "입력 JAR 은 dns, script, url 을 기본 보간기에서 치환하지 않고, Central 원본 1.9 는 치환한다(script 는 조회 시도)"

# 6) 적용 CVE 의 취약 클래스
for c in org/apache/commons/lang3/ClassUtils org/yaml/snakeyaml/constructor/Constructor org/yaml/snakeyaml/Yaml; do
  unzip -Z1 "$JAR" "$c.class" >/dev/null 2>&1 || { log "취약 클래스 없음: $c.class"; exit 1; }
done
log "적용 CVE 2건의 취약 클래스 3개가 있다"
cat "$WORK/runtime.purls"
