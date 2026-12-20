#!/bin/sh
# Gradle fixture 정답 재도출 공통 함수. derive.sh 가 `. "<경로>/_lib/gradle.sh"` 로 읽는다.
#
# 이미지(공식 eclipse-temurin 이미지, 다중 플랫폼 인덱스의 sha256 해시로 고정, linux/amd64 변형을 쓴다):
#   TEMURIN_IMAGE_11  eclipse-temurin:11-jdk  (Gradle 6.9.4 wrapper 용. Gradle 6 은 JDK 17 이상에서 스크립트 컴파일 실패)
#   TEMURIN_IMAGE_17  eclipse-temurin:17-jdk
#   TEMURIN_IMAGE_25  eclipse-temurin:25-jdk  (Java 25 툴체인 선언 빌드용)
# Gradle 판은 fixture 의 wrapper(gradle/wrapper/gradle-wrapper.properties)가 정한다. wrapper 가 배포판을
# services.gradle.org 에서 받고 wrapper 자신이 sha256 검증 설정을 따른다.
#
# 절차: fixture 를 $HOME/.cache/scab-truth 아래 임시 디렉토리로 복사하고(colima 는 홈만 공유, fixture 에
# .gradle/, build/ 같은 부산물을 남기지 않는다) 컨테이너 안에서 ./gradlew 를 실행한다. fixture 밖에 둔
# init 스크립트가 대상 프로젝트에 scabTruth 작업을 붙이고, 이 작업이 runtimeClasspath 를 해석해
# 실제 클래스패스에 놓이는 아티팩트(jar 파일)의 모듈 좌표를 기록한다. 따라서 BOM constraint 처럼
# 파일이 없는 항목, Kotlin 멀티플랫폼 루트 모듈(okio 등)처럼 다른 모듈로 대체되는 항목, 프로젝트 자신과
# 다른 하위 프로젝트(프로젝트 의존성)는 결과에 없다. testImplementation 은 runtimeClasspath 에 없다.
# GRADLE_USER_HOME 은 실행 사이에 $HOME/.cache/scab-truth/gradle-home 을 함께 쓴다(내려받기 시간 절약용).
# 컨테이너는 실행 사용자의 uid:gid 로 돌려 산출물을 그대로 지울 수 있게 한다.
#
# 출력 함수는 stdout 에 pkg:maven/<group>/<artifact>@<version> 을 한 줄씩(정렬) 낸다. 진행 기록은 stderr.
set -eu

TEMURIN_IMAGE_11=eclipse-temurin:11-jdk@sha256:a03ee444ecf147b139b84f7b920ce004a4197a3fae368c7a9ddf01e76e0ed339
TEMURIN_IMAGE_17=eclipse-temurin:17-jdk@sha256:1d0ac6d98a063ae0e3971141faa815077dbf7a76aff7759fd1123d7256307ca9
TEMURIN_IMAGE_25=eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677

log() { echo "[truth] $*" >&2; }

# scab_gradle_work <fixture 디렉토리(절대 경로)>: 임시 작업 디렉토리를 만들고 fixture 를 WORK/src 로 복사한다.
scab_gradle_work() {
  [ -d "$1" ] || { log "fixture 없음: $1"; exit 2; }
  mkdir -p "$HOME/.cache/scab-truth/gradle-home"
  WORK=$(mktemp -d "$HOME/.cache/scab-truth/gradle.XXXXXX")
  trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT INT TERM
  mkdir -p "$WORK/src" "$WORK/home"
  cp -R "$1/." "$WORK/src/"
  cat > "$WORK/scab-truth.init.gradle" <<'GRADLE'
allprojects { p ->
  p.afterEvaluate {
    def cfg = p.configurations.findByName('runtimeClasspath')
    if (cfg == null) return
    def arts = cfg.incoming.artifacts
    p.tasks.register('scabTruth') {
      doLast {
        def lines = new TreeSet<String>()
        arts.artifacts.each { a ->
          def id = a.id.componentIdentifier
          if (id instanceof org.gradle.api.artifacts.component.ModuleComponentIdentifier) {
            lines << "pkg:maven/${id.group}/${id.module}@${id.version}\t${a.file.name}".toString()
          }
        }
        new File(System.getProperty('scab.out')).text = lines.join('\n') + '\n'
      }
    }
  }
}
GRADLE
}

# scab_gradle_runtime <이미지> <프로젝트 경로(:, :demo 등)>: 해당 프로젝트의 runtimeClasspath 아티팩트를 purl 로 낸다.
# 비교용으로 같은 실행에서 ./gradlew <프로젝트>:dependencies --configuration runtimeClasspath 트리를 stderr 에 남긴다.
scab_gradle_runtime() {
  _img=$1
  _proj=${2%:}
  log "./gradlew ${_proj}:dependencies, ${_proj}:scabTruth ($_img)"
  docker run --rm --platform linux/amd64 --memory 3g --user "$(id -u):$(id -g)" \
    -v "$WORK:/w" -v "$HOME/.cache/scab-truth/gradle-home:/gradle-home" -w /w/src \
    -e HOME=/w/home -e GRADLE_USER_HOME=/gradle-home \
    -e GRADLE_OPTS="-Xmx256m -Duser.home=/w/home" \
    "$_img" sh -c "java -version && ./gradlew --no-daemon --console=plain -Dorg.gradle.jvmargs=-Xmx1g \
      -I /w/scab-truth.init.gradle -Dscab.out=/w/artifacts.txt \
      ${_proj}:dependencies --configuration runtimeClasspath ${_proj}:scabTruth" >&2
  [ -s "$WORK/artifacts.txt" ] || { log "아티팩트 목록이 비었다"; exit 1; }
  log "runtimeClasspath 파일: $(cut -f2 "$WORK/artifacts.txt" | tr '\n' ' ')"
  cut -f1 "$WORK/artifacts.txt" | sort -u
}
