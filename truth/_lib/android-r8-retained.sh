#!/bin/sh
# Android fixture 정답 재도출 공통 절차(R8 축소 후 release APK 에 클래스를 남기는 라이브러리).
#
# 사용: android-r8-retained.sh <fixture> <assemble 작업> <런타임 구성> <mapping 변형 디렉토리>
#   예: android-r8-retained.sh android-app :app:assembleRelease releaseRuntimeClasspath release
#
# 절차:
#   1. fixtures/<fixture> 를 $HOME 아래 임시 디렉토리로 복사한다(colima 는 홈만 공유, fixture 에 산출물을 남기지 않는다).
#   2. Android SDK 빌드 이미지 안에서 gradle wrapper 로 R8 축소 release APK 를 빌드하고,
#      같은 실행에서 배포 런타임 구성의 해석 아티팩트(group:artifact:version 과 파일)를 기록한다.
#   3. R8 mapping.txt 의 원본 클래스 이름과 각 아티팩트(JAR, AAR 의 classes.jar 와 libs/*.jar)의 클래스를
#      교집합해 클래스가 하나라도 남은 아티팩트만 purl 로 출력한다.
#
# 이미지: truth/_lib/android-sdk34.Dockerfile 로 직접 빌드한다(Android SDK 는 약관상 이미지를 배포하지 않는다.
#   빌드하면 SDK 라이선스에 동의하게 된다). 기본 태그는 scab-truth-android-sdk34 이고, 다른 이미지는
#   SCAB_ANDROID_IMAGE 로 넘긴다. 이미지가 없으면 빌드 명령을 안내하고 끝난다. TLS 를 가로채는 프록시가
#   있으면 CA 파일 경로를 SCAB_ANDROID_CA_FILE 에 두고 안내에 나오는 CA 빌드 명령을 쓴다.
# 출력: stdout 에 pkg:maven/<group>/<artifact>@<version> 한 줄씩(정렬). 진행 기록은 stderr.
set -eu

FIXTURE=$1
TASK=$2
CONFIG=$3
VARIANT=$4
IMAGE=${SCAB_ANDROID_IMAGE:-scab-truth-android-sdk34}

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SRC="$ROOT/fixtures/$FIXTURE"
[ -d "$SRC" ] || { echo "fixture 없음: $SRC" >&2; exit 2; }
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  cat >&2 <<MSG
Android 빌드 이미지가 없습니다: $IMAGE
저장소 루트에서 빌드한 뒤 다시 실행하세요(Android SDK 라이선스에 동의하게 됩니다).
  docker build -t scab-truth-android-sdk34 -f truth/_lib/android-sdk34.Dockerfile truth/_lib
TLS 를 가로채는 프록시가 있으면 CA 파일 경로를 SCAB_ANDROID_CA_FILE 에 두고 다음으로 빌드하세요.
  docker build -t scab-truth-android-sdk34 -f truth/_lib/android-sdk34.Dockerfile --build-arg CA_BASE64="\$(base64 < "\$SCAB_ANDROID_CA_FILE" | tr -d '\n')" truth/_lib
이미 있는 다른 이미지를 쓰려면 SCAB_ANDROID_IMAGE=<이미지> 를 지정하세요.
MSG
  exit 2
fi
# 호스트가 신뢰하는 CA 묶음을 컨테이너에 넘긴다(사내 프록시의 TLS 가로채기 대비, 해석 결과에는 영향 없음).
. "$ROOT/truth/lib/ca.sh"

CACHE="$HOME/.cache/scab-truth"
mkdir -p "$CACHE/android-gradle-home"

# AAPT2(Maven 배포본)와 SDK build-tools 는 linux x86_64 바이너리뿐이다. 빌드 이미지가 aarch64(Apple Silicon 의 colima)면
# AAPT2 만 qemu-x86_64(binfmt)로 돌리도록 x86_64 glibc 루트(debian bookworm-slim amd64)를 꺼내 QEMU_LD_PREFIX 로 넘긴다.
# 이미지 아키텍처가 amd64 면 이 단계는 쓰지 않는다. AAPT2 는 리소스 처리만 하므로 R8 결과(정답)에는 영향이 없다.
X86_ROOTFS_IMAGE=docker.io/library/debian@sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f
X86_ARGS=""
if [ "$(docker image inspect --format '{{.Architecture}}' "$IMAGE")" != "amd64" ]; then
  X86_ROOT="$CACHE/x86_64-rootfs-311f7a192fd9"
  if [ ! -x "$X86_ROOT/lib64/ld-linux-x86-64.so.2" ] && [ ! -L "$X86_ROOT/lib64/ld-linux-x86-64.so.2" ]; then
    echo "x86_64 glibc 루트 준비: $X86_ROOTFS_IMAGE" >&2
    rm -rf "$X86_ROOT.tmp"; mkdir -p "$X86_ROOT.tmp"
    cid=$(docker create --platform linux/amd64 "$X86_ROOTFS_IMAGE" true)
    docker export "$cid" | tar -x -C "$X86_ROOT.tmp" -f - 2>/dev/null || true
    docker rm "$cid" >/dev/null
    # 로더 심볼릭 링크가 절대 경로라 컨테이너의 aarch64 /lib64 로 풀린다. 루트 안을 가리키도록 상대 경로로 바꾼다.
    ln -sfn ../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$X86_ROOT.tmp/usr/lib64/ld-linux-x86-64.so.2"
    rm -rf "$X86_ROOT"; mv "$X86_ROOT.tmp" "$X86_ROOT"
  fi
  X86_ARGS="-v $X86_ROOT:/x86root:ro -e QEMU_LD_PREFIX=/x86root"
fi
WORK=$(mktemp -d "$CACHE/android-XXXXXX")
cleanup() {
  # 컨테이너가 root 로 만든 파일이 남을 수 있어 소유권을 돌린 뒤 지운다.
  rm -rf "$WORK" 2>/dev/null || docker run --rm -v "$WORK:/w" --entrypoint sh "$IMAGE" -c 'rm -rf /w/*' >/dev/null 2>&1 || true
  rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

mkdir -p "$WORK/src" "$WORK/out"
cp -R "$SRC/." "$WORK/src/"
scab_ca_java_hint > "$WORK/ca-java.sh"
rm -f "$WORK/src/local.properties"

# 배포 런타임 구성의 해석 아티팩트를 기록하는 init 스크립트(fixture 밖에 둔다).
cat > "$WORK/scab-truth.init.gradle" <<'GRADLE'
allprojects { p ->
  p.afterEvaluate {
    if (p.path == ':app') {
      p.tasks.register('scabTruthArtifacts') {
        doLast {
          def cfg = p.configurations.getByName(System.getProperty('scab.cfg'))
          def out = new File(System.getProperty('scab.out'))
          def sb = new StringBuilder()
          cfg.incoming.artifacts.artifacts.each { a ->
            def id = a.id.componentIdentifier
            if (id instanceof org.gradle.api.artifacts.component.ModuleComponentIdentifier) {
              sb.append("${id.group}:${id.module}:${id.version}\t${a.file}\n")
            }
          }
          out.text = sb.toString()
        }
      }
    }
  }
}
GRADLE

cat > "$WORK/retained.py" <<'PY'
import sys, zipfile, io
mapping_path, artifacts_path = sys.argv[1], sys.argv[2]
kept = set()
for line in open(mapping_path, encoding="utf-8"):
    if line.startswith(("#", " ", "\t")) or " -> " not in line:
        continue
    kept.add(line.split(" -> ", 1)[0].strip())

def classes_of_jar(zf):
    return {n[:-6].replace("/", ".") for n in zf.namelist()
            if n.endswith(".class") and not n.startswith("META-INF/") and not n.endswith("module-info.class")}

rows = [l.rstrip("\n").split("\t", 1) for l in open(artifacts_path, encoding="utf-8") if l.strip()]
out = set()
for gav, f in rows:
    names = set()
    with zipfile.ZipFile(f) as z:
        if f.endswith(".aar"):
            for n in z.namelist():
                if n == "classes.jar" or (n.startswith("libs/") and n.endswith(".jar")):
                    names |= classes_of_jar(zipfile.ZipFile(io.BytesIO(z.read(n))))
        else:
            names = classes_of_jar(z)
    hit = len(names & kept)
    g, a, v = gav.split(":")
    print(f"{gav}\tclasses={len(names)}\tretained={hit}", file=sys.stderr)
    if hit:
        out.add(f"pkg:maven/{g}/{a}@{v}")
print(f"mapping 원본 클래스 {len(kept)}개, 해석 아티팩트 {len(rows)}개, 잔존 {len(out)}개", file=sys.stderr)
for p in sorted(out):
    print(p)
PY

echo "[$FIXTURE] $TASK 빌드(image $IMAGE)" >&2
docker run --rm \
  -v "$WORK:/w" -v "$CACHE/android-gradle-home:/gradle-home" $X86_ARGS $SCAB_CA_DOCKER_ARGS \
  -e GRADLE_USER_HOME=/gradle-home -e GRADLE_OPTS="-Xmx512m" \
  -e LC_ALL=C.UTF-8 -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  -w /w/src --entrypoint sh "$IMAGE" -c "
    set -e
    . /w/ca-java.sh
    printf 'sdk.dir=/opt/android-sdk\n' > local.properties
    status=0
    sh ./gradlew --no-daemon --max-workers=2 --console=plain -q \
      -Dorg.gradle.jvmargs=-Xmx2g \
      -I /w/scab-truth.init.gradle -Dscab.cfg=$CONFIG -Dscab.out=/w/out/artifacts.tsv \
      $TASK :app:scabTruthArtifacts 1>&2 || status=\$?
    if [ \$status -eq 0 ]; then
      cp app/build/outputs/mapping/$VARIANT/mapping.txt /w/out/mapping.txt
      python3 /w/retained.py /w/out/mapping.txt /w/out/artifacts.tsv > /w/out/retained.txt || status=\$?
    fi
    chown -R \$HOST_UID:\$HOST_GID /w 2>/dev/null || true
    exit \$status
  "

LC_ALL=C sort -u "$WORK/out/retained.txt"
