#!/bin/sh
# Maven fixture 정답 재도출 공통 함수. derive.sh 가 `. "<경로>/_lib/maven.sh"` 로 읽는다.
#
# 이미지(공식 maven 이미지, 다중 플랫폼 인덱스의 sha256 해시로 고정, linux/amd64 변형을 쓴다):
#   MAVEN_IMAGE_JDK21  maven:3.9.16-eclipse-temurin-21  (Maven 3.9.16, Temurin 21)
#   MAVEN_IMAGE_JDK17  maven:3.9.16-eclipse-temurin-17  (Maven 3.9.16, Temurin 17)
# maven-dependency-plugin 은 판을 명령에 적어 고정한다(MAVEN_DEP_PLUGIN).
#
# 절차: fixture 를 $HOME/.cache/scab-truth 아래 임시 디렉토리로 복사하고(colima 는 홈만 공유, fixture 에
# target/ 같은 빌드 부산물을 남기지 않는다) 컨테이너 안에서 빌드한다. 로컬 저장소는 실행 사이에
# $HOME/.cache/scab-truth/m2 를 함께 쓴다(내려받기 시간 절약용, 결과에는 영향 없음).
# 컨테이너는 실행 사용자의 uid:gid 로 돌려 산출물을 그대로 지울 수 있게 한다.
#
# 출력 함수는 stdout 에 pkg:maven/<group>/<artifact>@<version> 을 한 줄씩(정렬) 낸다. 진행 기록은 stderr.
set -eu

MAVEN_IMAGE_JDK21=maven:3.9.16-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320
MAVEN_IMAGE_JDK17=maven:3.9.16-eclipse-temurin-17@sha256:1a352420f7aba21f5ad08df31bab55f74c013fb491f1ae8ab1dd7ff9ed698584
MAVEN_DEP_PLUGIN=org.apache.maven.plugins:maven-dependency-plugin:3.8.1

log() { echo "[truth] $*" >&2; }

# scab_maven_work <fixture 디렉토리(절대 경로)>: 임시 작업 디렉토리를 만들고 fixture 를 WORK/src 로 복사한다.
scab_maven_work() {
  [ -d "$1" ] || { log "fixture 없음: $1"; exit 2; }
  mkdir -p "$HOME/.cache/scab-truth/m2"
  WORK=$(mktemp -d "$HOME/.cache/scab-truth/maven.XXXXXX")
  trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT INT TERM
  mkdir -p "$WORK/src" "$WORK/home"
  cp -R "$1/." "$WORK/src/"
}

# scab_maven_run <이미지> <sh 명령>: /w/src 에서 명령을 실행한다. 로컬 저장소는 /m2.
# SCAB_MAVEN_DOCKER_ARGS 에 docker run 인자를 더할 수 있다(예: truth/lib/ca.sh 의 $SCAB_CA_DOCKER_ARGS).
scab_maven_run() {
  _img=$1; shift
  # shellcheck disable=SC2086
  docker run --rm --platform linux/amd64 --memory 2g --user "$(id -u):$(id -g)" ${SCAB_MAVEN_DOCKER_ARGS:-} \
    -v "$WORK:/w" -v "$HOME/.cache/scab-truth/m2:/m2" -w /w/src \
    -e HOME=/w/home -e MAVEN_CONFIG=/w/home/.m2 \
    -e MAVEN_OPTS="-Xmx1g -Duser.home=/w/home -Dmaven.repo.local=/m2" \
    "$_img" sh -c "$*" >&2
}

# dependency:list 결과 파일(stdin)을 "g a v classifier optional" 행으로 바꾼다.
#   형식: group:artifact:type[:classifier]:version:scope[ -- module x][ (optional)]
scab_maven_parse_list() {
  awk '
    /^ +[^ ]+:[^ ]+:[^ ]+:[^ ]+/ {
      line = $0; opt = (line ~ /\(optional\)/) ? "optional" : "-"
      sub(/^ +/, "", line); split(line, w, " "); n = split(w[1], f, ":")
      if (n == 5) print f[1], f[2], f[4], "-", opt
      else if (n == 6) print f[1], f[2], f[5], f[4], opt
    }'
}

# scab_maven_runtime_list <이미지>: mvn dependency:list -DincludeScope=runtime 결과(compile, runtime scope 해석,
# test, provided, system 제외)를 purl 로 낸다. jar 패키징 fixture 의 배포 런타임 클래스패스.
scab_maven_runtime_list() {
  log "mvn dependency:list -DincludeScope=runtime ($1)"
  scab_maven_run "$1" "mvn -B -ntp $MAVEN_DEP_PLUGIN:list -DincludeScope=runtime -DoutputFile=/w/deps.txt"
  scab_maven_parse_list < "$WORK/deps.txt" > "$WORK/deps.rows"
  [ -s "$WORK/deps.rows" ] || { log "dependency:list 결과가 비었다"; exit 1; }
  awk '{ print "pkg:maven/" $1 "/" $2 "@" $3 }' "$WORK/deps.rows" | sort -u
}

# scab_maven_war_lib <이미지>: mvn package 로 war 를 만들고 WEB-INF/lib 에 실제로 들어간 jar 를 purl 로 낸다.
# jar 파일 이름(artifact-version[-classifier].jar)을 같은 실행의 dependency:list 결과와 맞춰 group 을 붙이고,
# 맞출 수 없는 jar 가 있으면 실패한다.
scab_maven_war_lib() {
  log "mvn package + dependency:list ($1)"
  scab_maven_run "$1" "mvn -B -ntp -DskipTests package $MAVEN_DEP_PLUGIN:list -DincludeScope=runtime -DoutputFile=/w/deps.txt \
    && jar tf target/*.war | sed -n 's#^WEB-INF/lib/\([^/]*\.jar\)\$#\1#p' | sort > /w/war-lib.txt"
  log "WEB-INF/lib: $(tr '\n' ' ' < "$WORK/war-lib.txt")"
  scab_maven_parse_list < "$WORK/deps.txt" > "$WORK/deps.rows"
  awk '
    NR == FNR { j = $2 "-" $3 ($4 == "-" ? "" : "-" $4) ".jar"; m[j] = "pkg:maven/" $1 "/" $2 "@" $3; next }
    { if ($0 in m) print m[$0]; else { print "WEB-INF/lib 의 jar 를 의존성과 맞추지 못함: " $0 > "/dev/stderr"; bad = 1 } }
    END { exit bad }' "$WORK/deps.rows" "$WORK/war-lib.txt" > "$WORK/war-lib.purls"
  sort -u "$WORK/war-lib.purls"
}
