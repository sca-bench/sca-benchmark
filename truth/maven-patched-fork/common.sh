#!/bin/sh
# maven-patched-fork 의 build.sh 와 derive.sh 가 함께 쓰는 값과 함수. truth/_lib/maven.sh 와 truth/lib/ca.sh 를
# 먼저 읽고, scab_maven_work 로 WORK 를 만든 뒤 `. "<경로>/common.sh"` 로 읽는다.
#
# Apache Commons Text 1.9 소스: 공식 태그 rel/commons-text-1.9 가 가리키는 커밋의 GitHub 압축 파일(sha256 고정).
# 빌드 이미지는 Maven Central 판(Build-Jdk-Spec 1.8)과 다른 컴파일러인 Temurin 17(MAVEN_IMAGE_JDK17)이다.
# 테스트와 검사 플러그인(javadoc, rat, jacoco, checkstyle, spotbugs, pmd, animal-sniffer, japicmp)은 산출 JAR 과
# 무관해 건너뛴다. commons-parent 51 의 maven-bundle-plugin 4.2.1 은 매니페스트에 빌드 시각(Bnd-LastModified)을
# 넣어 재현되지 않으므로 project.build.outputTimestamp 를 따르는 5.1.9 로 바꾼다(매니페스트 OSGi 헤더만 영향).
PF_FIX="$ROOT/fixtures/maven-patched-fork"
PF_CT_COMMIT=cb85bed468e99d34b88d0c81fe20eb3b1615660e
PF_CT_URL=https://github.com/apache/commons-text/archive/$PF_CT_COMMIT.tar.gz
PF_CT_SHA256=e8caa5eb0edb17a7bc50bb40c23084b3321c7b813331525bfc1929d382dd0b82
PF_CT_TIMESTAMP=2026-12-15T00:00:00Z
PF_PATCH="$PF_FIX/patches/CVE-2022-42889.patch"
PF_REPO_DIR=repo/org/apache/commons/commons-text/1.9
# Maven Central 의 원본 commons-text 1.9(대조용). sha256 은 2026-12-15 에 받은 파일의 값이고 SHA-1 은 Central 의 .sha1 과 같다.
PF_CENTRAL_URL=https://repo1.maven.org/maven2/org/apache/commons/commons-text/1.9/commons-text-1.9.jar
PF_CENTRAL_SHA256=0812f284ac5dd0d617461d9a2ab6ac6811137f25122dfffd4788a4871e732d00
# 앱 빌드 전용 로컬 저장소. 다른 fixture 가 Central 에서 받아 둔 같은 좌표의 원본 JAR 이 섞이지 않도록 공유 저장소와
# 나누고, 쓰기 전마다 commons-text 를 지워 pom.xml 의 파일 저장소(repo/)에서 다시 받게 한다.
PF_APP_M2="$HOME/.cache/scab-truth/m2-patched-fork"

# pf_fetch <URL> <sha256> <출력 파일>: 받아서 sha256 을 대조한다.
pf_fetch() {
  curl -fsSL --cacert "$SCAB_CA_BUNDLE" -o "$3" "$1"
  _got=$(shasum -a 256 "$3" | cut -d' ' -f1)
  [ "$_got" = "$2" ] || { log "sha256 불일치 $1: $_got (기록 $2)"; exit 1; }
}

# pf_ct_build <WORK 아래 디렉토리 이름> <patch|nopatch>: 소스를 풀고(선택적으로 패치를 적용하고) 빌드한다.
# 결과는 $WORK/<이름>/target/commons-text-1.9.jar.
pf_ct_build() {
  [ -s "$WORK/ct.tar.gz" ] || { log "commons-text 소스 받기 $PF_CT_URL"; pf_fetch "$PF_CT_URL" "$PF_CT_SHA256" "$WORK/ct.tar.gz"; }
  rm -rf "${WORK:?}/$1"; mkdir -p "$WORK/$1"
  tar xzf "$WORK/ct.tar.gz" -C "$WORK/$1" --strip-components 1
  if [ "$2" = patch ]; then (cd "$WORK/$1" && patch -p1 --no-backup-if-mismatch < "$PF_PATCH") >&2; fi
  log "commons-text 1.9 빌드($2, $MAVEN_IMAGE_JDK17)"
  scab_maven_run "$MAVEN_IMAGE_JDK17" "$(scab_ca_java_hint)
cd /w/$1 && mvn -B -ntp -DskipTests -Dproject.build.outputTimestamp=$PF_CT_TIMESTAMP \
  -Dmaven.javadoc.skip=true -Drat.skip=true -Djacoco.skip=true -Dcheckstyle.skip=true -Dspotbugs.skip=true \
  -Dpmd.skip=true -Dcpd.skip=true -Danimal.sniffer.skip=true -Djapicmp.skip=true -Dmaven.source.skip=true \
  -Dcommons.felix.version=5.1.9 package"
  [ -s "$WORK/$1/target/commons-text-1.9.jar" ] || { log "commons-text-1.9.jar 가 없다($1)"; exit 1; }
  log "$1 commons-text-1.9.jar sha256 $(shasum -a 256 "$WORK/$1/target/commons-text-1.9.jar" | cut -d' ' -f1)"
}

# pf_app_run <sh 명령>: 앱 빌드 전용 로컬 저장소에서 commons-text 를 지운 뒤 /w/src 에서 JDK 21 이미지로 명령을 실행한다.
pf_app_run() {
  mkdir -p "$PF_APP_M2"
  rm -rf "$PF_APP_M2/org/apache/commons/commons-text"
  # shellcheck disable=SC2086
  docker run --rm --platform linux/amd64 --memory 2g --user "$(id -u):$(id -g)" ${SCAB_MAVEN_DOCKER_ARGS:-} \
    -v "$WORK:/w" -v "$PF_APP_M2:/m2" -w /w/src \
    -e HOME=/w/home -e MAVEN_CONFIG=/w/home/.m2 \
    -e MAVEN_OPTS="-Xmx1g -Duser.home=/w/home -Dmaven.repo.local=/m2" \
    "$MAVEN_IMAGE_JDK21" sh -c "$(scab_ca_java_hint)
$*" >&2
  _r="$PF_APP_M2/org/apache/commons/commons-text/1.9/commons-text-1.9.jar"
  cmp -s "$_r" "$WORK/src/$PF_REPO_DIR/commons-text-1.9.jar" || { log "앱 빌드가 해석한 commons-text-1.9.jar 가 repo/ 의 백포트판이 아니다"; exit 1; }
  log "앱 빌드가 해석한 commons-text-1.9.jar 가 repo/ 의 백포트판과 같다"
}
