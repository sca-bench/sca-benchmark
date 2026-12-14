#!/bin/sh
# maven-uber-jar-bare 정답 재도출: 메타데이터를 지운 uber JAR(fixtures/maven-uber-jar-bare/app.jar)에 클래스가
# 들어간 라이브러리. JAR 안에 라이브러리 이름과 버전이 없으므로 클래스 파일 내용으로 판정한다.
# 1) JAR 의 sha256 이 기록한 값과 같은지 확인한다(빌드는 truth/maven-uber-jar/build.sh).
# 2) maven-uber-jar 의 app.jar 와 항목을 대조해, 빠진 항목이 META-INF/maven/** 와 META-INF/MANIFEST.MF 뿐이고
#    남은 항목은 CRC-32 까지 같은지 확인한다(두 fixture 의 차이가 메타데이터 하나뿐임을 확인).
# 3) fixtures/maven-uber-jar 의 Maven 프로젝트에서 런타임 의존성 원본 JAR 을 Maven Central 에서 받는다
#    (mvn dependency:copy-dependencies -DincludeScope=runtime). 원본 JAR 과 입력 JAR 의 클래스 파일 SHA-1 을
#    항목 이름과 함께 대조한다(truth/_lib/JarClassSha1.java, 컨테이너 안 JDK 로 실행).
#    - 입력 JAR 의 클래스는 프로젝트 자신(org/openchain/scab/)을 빼면 모두 어떤 원본 JAR 의 클래스와 같아야 한다.
#    - 원본 JAR 마다 클래스가 모두 입력 JAR 에 있어야 한다. 단, 여러 JAR 에 같은 이름으로 있어 shade 가 하나만
#      남긴 META-INF/versions/9/module-info.class 는 셈에서 뺀다.
#    둘 중 하나라도 어긋나면 실패하고, 맞으면 클래스가 들어간 라이브러리 목록을 낸다.
# 이미지와 공통 절차는 truth/_lib/maven.sh, 사내 TLS 가로채기 대응은 truth/lib/ca.sh 를 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
SCAB_MAVEN_DOCKER_ARGS=$SCAB_CA_DOCKER_ARGS
JAR="$ROOT/fixtures/maven-uber-jar-bare/app.jar"
UBER="$ROOT/fixtures/maven-uber-jar/app.jar"
WANT_SHA256=2d0712ae03cb7f0cdd1c7022a5df6eab043b62ceefd374bba76a19ee4eda34cd
got=$(shasum -a 256 "$JAR" | cut -d' ' -f1)
[ "$got" = "$WANT_SHA256" ] || { log "입력 JAR sha256 불일치: $got (기록 $WANT_SHA256)"; exit 1; }
log "입력 JAR sha256 $got"

scab_maven_work "$ROOT/fixtures/maven-uber-jar"

# 2) uber JAR 과 항목 대조(이름과 CRC-32). unzip -Z -v 대신 unzip -lv 의 CRC 열과 이름 열을 쓴다.
entries() { unzip -lv "$1" | awk 'NF >= 8 && $7 ~ /^[0-9a-f]{8}$/ { print $8, $7 }' | sort; }
entries "$UBER" > "$WORK/uber.entries"
entries "$JAR" > "$WORK/bare.entries"
comm -13 "$WORK/uber.entries" "$WORK/bare.entries" > "$WORK/bare-only"
comm -23 "$WORK/uber.entries" "$WORK/bare.entries" | awk '{ print $1 }' > "$WORK/removed"
[ ! -s "$WORK/bare-only" ] || { log "uber JAR 에 없거나 내용이 다른 항목: $(tr '\n' ' ' < "$WORK/bare-only")"; exit 1; }
if grep -v -E '^META-INF/maven/|^META-INF/MANIFEST\.MF$' "$WORK/removed" >&2; then log "메타데이터가 아닌 항목이 빠졌다(위 목록)"; exit 1; fi
log "uber JAR 대비 빠진 항목 $(wc -l < "$WORK/removed" | tr -d ' ')개(META-INF/maven/**, META-INF/MANIFEST.MF), 나머지 $(wc -l < "$WORK/bare.entries" | tr -d ' ')개는 CRC-32 까지 같다"

# 3) 원본 JAR 받기와 클래스 SHA-1 계산
mkdir -p "$WORK/tools"
cp "$ROOT/truth/_lib/JarClassSha1.java" "$WORK/tools/"
cp "$JAR" "$WORK/input.jar"
log "mvn dependency:copy-dependencies + 클래스 SHA-1 ($MAVEN_IMAGE_JDK21)"
scab_maven_run "$MAVEN_IMAGE_JDK21" "$(scab_ca_java_hint)
mvn -B -ntp $MAVEN_DEP_PLUGIN:list -DincludeScope=runtime -DoutputFile=/w/deps.txt \
  && mvn -B -ntp $MAVEN_DEP_PLUGIN:copy-dependencies -DincludeScope=runtime -DoutputDirectory=/w/lib \
  && unset JAVA_TOOL_OPTIONS \
  && java /w/tools/JarClassSha1.java /w/input.jar > /w/input.sha1 \
  && java /w/tools/JarClassSha1.java /w/lib/*.jar > /w/lib.sha1"
scab_maven_parse_list < "$WORK/deps.txt" > "$WORK/deps.rows"
log "원본 JAR: $(ls "$WORK/lib" | tr '\n' ' ')"

awk -v report="$WORK/report" '
  FILENAME ~ /deps\.rows$/ { j = $2 "-" $3 ($4 == "-" ? "" : "-" $4) ".jar"; purl[j] = "pkg:maven/" $1 "/" $2 "@" $3; next }
  FILENAME ~ /lib\.sha1$/ {
    key = $2 " " $3
    if (key in owner && owner[key] != $1) dup[key] = 1
    owner[key] = $1
    if ($3 != "META-INF/versions/9/module-info.class") total[$1]++
    next
  }
  {
    if ($3 ~ /^org\/openchain\/scab\//) { own++; next }
    key = $2 " " $3
    if (!(key in owner)) { print "원본 JAR 에 없는 클래스: " $3 > "/dev/stderr"; unmatched++; bad = 1; next }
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
  }' "$WORK/deps.rows" "$WORK/lib.sha1" "$WORK/input.sha1" | sort -u > "$WORK/bare.purls"
while read -r l; do log "$l"; done < "$WORK/report"
cat "$WORK/bare.purls"
