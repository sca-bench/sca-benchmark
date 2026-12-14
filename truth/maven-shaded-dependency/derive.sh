#!/bin/sh
# maven-shaded-dependency 정답 재도출: 배포 런타임 클래스패스와, 그중 grpc-netty-shaded JAR 이 relocation 해 내장한
# 원본 컴포넌트.
# 1) mvn dependency:list -DincludeScope=runtime 으로 배포 런타임 클래스패스를 뽑는다(test scope 제외).
# 2) 해석된 grpc-netty-shaded JAR(로컬 저장소의 Maven Central 원본)에서 내장 버전의 가설을 세운다.
#    - grpc-netty 판: MANIFEST.MF 의 Implementation-Version 이 grpc-netty-shaded 판과 같은지 확인하고 그 판을 쓴다.
#    - Netty 판: META-INF/io.netty.versions.properties 의 *.version 값(하나여야 한다).
#    - netty-tcnative 판: 그 Netty 판의 netty-bom 이 정한 tcnative.version.
#    - 네이티브 라이브러리 분류자: META-INF/native 아래 파일 이름(..._epoll_<arch>.so, ..._tcnative_<os>_<arch>.*).
# 3) 가설 판의 원본 JAR(grpc-netty, Netty 모듈 전부, netty-tcnative-classes, 네이티브 분류자 JAR)을 Maven Central 에서
#    받아 내장 JAR 과 대조한다. 클래스는 relocation 접두사를 되돌려 javap -c -p 출력으로 비교하고
#    (truth/_lib/RelocatedClassDiff.java), 네이티브 라이브러리는 이름의 접두사를 되돌려 sha256 을 비교한다.
#    원본 클래스가 모두 있고 내용이 같으며, 내장 JAR 의 클래스와 네이티브 라이브러리가 모두 어떤 원본에서 왔을 때만 통과한다.
# 4) 앞뒤 판(Netty 패치 -1, +1, tcnative 패치 -1, +1, grpc-netty 마이너 -1, +1)으로 같은 대조를 해, 가설 판이
#    아니면 어긋난다는 것(판을 내용으로 가를 수 있다는 것)을 확인하고 모듈별 차이를 기록한다.
# 출력은 1)의 목록과 3)에서 확인한 내장 원본 컴포넌트, 그 원본 JAR 이 다시 내장한 컴포넌트(남은 pom.properties 근거)를
# 합친 purl 목록이다(분류자는 purl 에서 뺀다).
# 이미지와 공통 절차는 truth/_lib/maven.sh, 사내 TLS 가로채기 대응은 truth/lib/ca.sh 를 본다.
set -eu
. "$(dirname "$0")/../_lib/maven.sh"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
SCAB_MAVEN_DOCKER_ARGS=$SCAB_CA_DOCKER_ARGS
M2="$HOME/.cache/scab-truth/m2"
RULES='io/netty/=io/grpc/netty/shaded/io/netty/,io/grpc/netty/=io/grpc/netty/shaded/io/grpc/netty/'
NATIVE_PREFIX=io_grpc_netty_shaded_

scab_maven_work "$ROOT/fixtures/maven-shaded-dependency"

# 1) 배포 런타임 클래스패스
scab_maven_runtime_list "$MAVEN_IMAGE_JDK21" > "$WORK/runtime.purls"
G=$(awk '$1 == "io.grpc" && $2 == "grpc-netty-shaded" { print $3 }' "$WORK/deps.rows")
[ -n "$G" ] || { log "런타임 클래스패스에 grpc-netty-shaded 가 없다"; exit 1; }
SJAR="$M2/io/grpc/grpc-netty-shaded/$G/grpc-netty-shaded-$G.jar"
log "grpc-netty-shaded $G, sha256 $(shasum -a 256 "$SJAR" | cut -d' ' -f1)"

# 2) 내장 버전 가설
iv=$(unzip -p "$SJAR" META-INF/MANIFEST.MF | tr -d '\r' | sed -n 's/^Implementation-Version: //p')
[ "$iv" = "$G" ] || { log "MANIFEST.MF Implementation-Version($iv)이 grpc-netty-shaded 판($G)과 다르다"; exit 1; }
N=$(unzip -p "$SJAR" META-INF/io.netty.versions.properties | tr -d '\r' | sed -n 's/^[^#][^=]*\.version=//p' | sort -u)
[ "$(printf '%s\n' "$N" | wc -l | tr -d ' ')" = 1 ] && [ -n "$N" ] || { log "io.netty.versions.properties 의 판이 하나가 아니다: $N"; exit 1; }
log "io.netty.versions.properties: $(unzip -p "$SJAR" META-INF/io.netty.versions.properties | tr -d '\r' | grep '\.version=' | tr '\n' ' ')"
unzip -Z1 "$SJAR" | sed -n "s#^META-INF/native/\\(lib\\)\\{0,1\\}$NATIVE_PREFIX##p" > "$WORK/natives"
EPOLL_CLS=$(sed -n 's/^netty_transport_native_epoll_\(.*\)\.so$/linux-\1/p' "$WORK/natives" | sort -u)
TC_CLS=$(sed -n 's/^netty_tcnative_\([a-z]*\)_\(.*\)\.[a-z]*$/\1-\2/p' "$WORK/natives" | sort -u)
[ "$(wc -l < "$WORK/natives" | tr -d ' ')" = "$(printf '%s\n%s\n' "$EPOLL_CLS" "$TC_CLS" | wc -l | tr -d ' ')" ] \
  || { log "이름을 해석하지 못한 네이티브 라이브러리가 있다: $(tr '\n' ' ' < "$WORK/natives")"; exit 1; }
log "네이티브 분류자: epoll $(echo $EPOLL_CLS), tcnative $(echo $TC_CLS)"

scab_maven_run "$MAVEN_IMAGE_JDK21" "$(scab_ca_java_hint)
mvn -B -ntp -q $MAVEN_DEP_PLUGIN:copy -Dartifact=io.netty:netty-bom:$N:pom -DoutputDirectory=/w/bom"
TC=$(tr -d '\r' < "$WORK/bom/netty-bom-$N.pom" | sed -n 's#.*<tcnative.version>\(.*\)</tcnative.version>.*#\1#p' | sort -u)
[ "$(printf '%s\n' "$TC" | wc -l | tr -d ' ')" = 1 ] && [ -n "$TC" ] || { log "netty-bom $N 의 tcnative.version 이 하나가 아니다: $TC"; exit 1; }
log "가설: grpc-netty $G, Netty $N, netty-tcnative $TC(netty-bom $N)"

# 앞뒤 판. 4.1.110.Final 의 110, 2.0.65.Final 의 65, 1.70.0 의 70 을 하나씩 내리고 올린다.
bump() { echo "$1" | awk -F. -v i="$2" -v d="$3" 'BEGIN { OFS = "." } { $i = $i + d; if (i == 2) $3 = 0; print }'; }

# 3), 4) 원본 JAR 받기. 판 묶음마다 pom 하나를 만들어 copy-dependencies 로 받는다.
emb_pom() { # <디렉토리> <grpc-netty 판> <Netty 판> <tcnative 판>
  mkdir -p "$1"
  {
    cat <<EOF
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.openchain.scab.truth</groupId><artifactId>embedded</artifactId><version>0</version>
  <dependencyManagement><dependencies>
    <dependency><groupId>io.netty</groupId><artifactId>netty-bom</artifactId><version>$3</version><type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>io.grpc</groupId><artifactId>grpc-netty</artifactId><version>$2</version></dependency>
    <dependency><groupId>io.netty</groupId><artifactId>netty-tcnative-classes</artifactId><version>$4</version></dependency>
EOF
    for c in $EPOLL_CLS; do echo "    <dependency><groupId>io.netty</groupId><artifactId>netty-transport-native-epoll</artifactId><version>$3</version><classifier>$c</classifier></dependency>"; done
    for c in $TC_CLS; do echo "    <dependency><groupId>io.netty</groupId><artifactId>netty-tcnative-boringssl-static</artifactId><version>$4</version><classifier>$c</classifier></dependency>"; done
    echo "  </dependencies>"
    echo "</project>"
  } > "$1/pom.xml"
}
emb_pom "$WORK/emb/target" "$G" "$N" "$TC"
emb_pom "$WORK/emb/prev" "$(bump "$G" 2 -1)" "$(bump "$N" 3 -1)" "$(bump "$TC" 3 -1)"
emb_pom "$WORK/emb/next" "$(bump "$G" 2 1)" "$(bump "$N" 3 1)" "$(bump "$TC" 3 1)"
mkdir -p "$WORK/tools"
cp "$ROOT/truth/_lib/RelocatedClassDiff.java" "$WORK/tools/"
cp "$SJAR" "$WORK/shaded.jar"
log "원본 JAR 받기와 클래스 대조(target, prev, next, $MAVEN_IMAGE_JDK21)"
scab_maven_run "$MAVEN_IMAGE_JDK21" "$(scab_ca_java_hint)
set -e
for s in target prev next; do
  cd /w/emb/\$s
  mvn -B -ntp -q $MAVEN_DEP_PLUGIN:list -DoutputFile=/w/emb/\$s/deps.txt
  mvn -B -ntp -q $MAVEN_DEP_PLUGIN:copy-dependencies -DincludeGroupIds=io.netty -DoutputDirectory=/w/emb/\$s/lib
  mvn -B -ntp -q $MAVEN_DEP_PLUGIN:copy-dependencies -DincludeArtifactIds=grpc-netty -DexcludeTransitive=true -DoutputDirectory=/w/emb/\$s/lib
done
unset JAVA_TOOL_OPTIONS
for s in target prev next; do
  java /w/tools/RelocatedClassDiff.java /w/shaded.jar '$RULES' /w/emb/\$s/lib/*.jar > /w/emb/\$s/diff.txt
done"

# 네이티브 라이브러리 sha256 대조: 내장 JAR 의 파일마다 접두사를 뺀 이름의 원본이 있고 바이트가 같은가.
natives_check() { # <판 묶음 디렉토리> -> stdout "<원본 JAR> <파일>" 일치 목록, stderr 불일치
  for f in $(cat "$WORK/natives"); do
    se=$(unzip -Z1 "$SJAR" | grep -E "^META-INF/native/(lib)?$NATIVE_PREFIX$f\$")
    want=$(unzip -p "$SJAR" "$se" | shasum -a 256 | cut -d' ' -f1)
    hit=""
    for j in "$1"/lib/*.jar; do
      oe=$(unzip -Z1 "$j" | grep -E "^META-INF/native/(lib)?$f\$" || true)
      [ -n "$oe" ] || continue
      [ "$(unzip -p "$j" "$oe" | shasum -a 256 | cut -d' ' -f1)" = "$want" ] && hit="$(basename "$j") $f"
    done
    if [ -n "$hit" ]; then echo "$hit"; else echo "네이티브 불일치 $f" >&2; fi
  done
}

summ() { # <판 묶음> -> 클래스 대조 요약 한 줄
  awk '/^JAR / && $3 > 0 { printf "%s %d/%d/%d ", $2, $3, $4, $5 } /^SHADED / { s = $2 " " $3 } /^UNMATCHED / { u++ }
       END { printf "| 접두사 아래 클래스 %s, 원본에 없음 %d", s, u }' "$WORK/emb/$1/diff.txt"
}

# 가설 판: 모두 맞아야 한다.
d="$WORK/emb/target"
natives_check "$d" > "$d/natives.ok"
log "가설 판 클래스(원본 수/있음/같음): $(summ target)"
log "가설 판 네이티브 sha256 일치: $(awk '{ print $1 ":" $2 }' "$d/natives.ok" | tr '\n' ' ')"
bad=0
[ "$(wc -l < "$d/natives.ok" | tr -d ' ')" = "$(wc -l < "$WORK/natives" | tr -d ' ')" ] || { log "가설 판에서 네이티브 라이브러리가 어긋난다"; bad=1; }
if grep -E '^(MISSING|DIFF|UNMATCHED) ' "$d/diff.txt" >&2; then log "가설 판에서 클래스가 어긋난다(위 목록)"; bad=1; fi
awk '/^SHADED / && $2 != $3 { exit 1 }' "$d/diff.txt" || { log "relocation 접두사 밖에 클래스가 있다"; bad=1; }
# 받은 원본 JAR 마다 클래스나 네이티브 라이브러리가 하나라도 내장돼야 한다(쓸모없는 컴포넌트를 정답에 넣지 않는다).
for j in "$d"/lib/*.jar; do
  b=$(basename "$j")
  if ! awk -v b="$b" '$1 == "JAR" && $2 == b && $4 > 0 { f = 1 } END { exit !f }' "$d/diff.txt" && ! grep -q "^$b " "$d/natives.ok"; then
    log "$b 는 내장 JAR 에 클래스도 네이티브 라이브러리도 없다"; bad=1
  fi
done
[ "$bad" = 0 ] || exit 1

# 앞뒤 판: 가설 판이 아니면 어긋나야 한다. 모듈마다 같은 클래스 수를 기록한다.
for s in prev next; do
  natives_check "$WORK/emb/$s" > "$WORK/emb/$s/natives.ok" 2>/dev/null
  diffs=$(grep -c -E '^(MISSING|DIFF|UNMATCHED) ' "$WORK/emb/$s/diff.txt" || true)
  nok=$(wc -l < "$WORK/emb/$s/natives.ok" | tr -d ' ')
  log "$s 판($(sed -n 's#.*<artifactId>grpc-netty</artifactId><version>\([^<]*\)<.*#grpc-netty \1#p; s#.*<artifactId>netty-bom</artifactId><version>\([^<]*\)<.*#Netty \1#p; s#.*<artifactId>netty-tcnative-classes</artifactId><version>\([^<]*\)<.*#tcnative \1#p' "$WORK/emb/$s/pom.xml" | tr '\n' ' ')): $(summ "$s"), 어긋난 클래스 ${diffs}개, 네이티브 일치 ${nok}/$(wc -l < "$WORK/natives" | tr -d ' ') ($(awk '{ print $1 }' "$WORK/emb/$s/natives.ok" | sort -u | tr '\n' ' '))"
  [ "$diffs" -gt 0 ] || [ "$nok" -lt "$(wc -l < "$WORK/natives" | tr -d ' ')" ] || { log "$s 판도 내장 JAR 과 모두 같다: 판을 내용으로 가를 수 없다"; exit 1; }
done

# 출력: 런타임 클래스패스와 내장 원본 컴포넌트(가설 판 dependency:list 에서 받은 JAR 만, 분류자 제외)
scab_maven_parse_list < "$d/deps.txt" > "$d/deps.rows"
ls "$d/lib" > "$d/lib.txt"
awk '
  NR == FNR { j = $2 "-" $3 ($4 == "-" ? "" : "-" $4) ".jar"; m[j] = "pkg:maven/" $1 "/" $2 "@" $3; next }
  { if ($0 in m) print m[$0]; else { print "받은 JAR 을 의존성과 맞추지 못함: " $0 > "/dev/stderr"; bad = 1 } }
  END { exit bad }' "$d/deps.rows" "$d/lib.txt" | sort -u > "$WORK/embedded.purls"
# 원본 JAR 이 다시 내장한 컴포넌트: 원본 JAR 안에 자기 것이 아닌 META-INF/maven/*/*/pom.properties 가 있으면
# 그 코드도 원본 클래스로 대조를 통과한 것이므로(위 대조) 원래 좌표로 더한다. 예: netty-common 은 JCTools 를
# io.netty.util.internal.shaded.org.jctools 로 내장하고 jctools-core 의 pom.properties 를 남긴다.
for j in "$d"/lib/*.jar; do
  unzip -Z1 "$j" | grep '^META-INF/maven/[^/]*/[^/]*/pom\.properties$' | while read -r e; do
    unzip -p "$j" "$e" | tr -d '\r' | awk -F= -v jar="$(basename "$j")" '
      $1 == "groupId" { g = $2 } $1 == "artifactId" { a = $2 } $1 == "version" { v = $2 }
      END { if (index(jar, a "-" v) != 1) print "pkg:maven/" g "/" a "@" v }'
  done
done | sort -u > "$WORK/nested.purls"
if [ -s "$WORK/nested.purls" ]; then
  log "원본 JAR 이 다시 내장한 컴포넌트: $(tr '\n' ' ' < "$WORK/nested.purls")"
  sort -u "$WORK/embedded.purls" "$WORK/nested.purls" > "$WORK/embedded.all" && mv "$WORK/embedded.all" "$WORK/embedded.purls"
fi
log "내장 원본 컴포넌트 $(wc -l < "$WORK/embedded.purls" | tr -d ' ')개, 런타임 클래스패스 $(wc -l < "$WORK/runtime.purls" | tr -d ' ')개"
sort -u "$WORK/runtime.purls" "$WORK/embedded.purls"
