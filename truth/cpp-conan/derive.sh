#!/bin/sh
# cpp-conan 정답 재도출: Conan 2 로 의존성을 받아 linux/amd64 실행 파일을 실제로 빌드하고,
# 실행 파일에 링크된 라이브러리만 purl(pkg:conan/<name>@<version>)로 낸다.
#
# 절차(컨테이너 안, 매 실행마다 빈 Conan 캐시):
#   1. python:3.12-slim(linux/amd64, sha256 해시 고정)에 g++, cmake, make, binutils 를 apt 로 판을 고정해 설치하고
#      conan 2.34.0 을 pip 로 설치한다. conancenter 원격은 center2.conan.io 를 쓴다.
#   2. fixture 사본에서 conan profile detect 후 conan install . --build=missing 으로 의존성을 받고(없는 바이너리는
#      소스에서 빌드), conan_toolchain.cmake 로 실행 파일을 빌드한다(CMake 생성기는 Ninja, 즉 tool_requires 의
#      ninja 를 conanbuild.sh 로 PATH 에 올려 실제로 쓴다).
#   3. conan install --format=json 의 그래프에서 host 컨텍스트 노드(루트 제외)를 고르고, 각 패키지의 정적 라이브러리가
#      정의하는 전역 함수 심볼(nm 의 T)이 실행 파일에도 정의돼 있는지로 실제 링크를 확인한다.
#      build 컨텍스트 노드(tool_requires 와 그 전이)는 정답에서 빼고 stderr 에 기록만 한다.
#      host 노드인데 실행 파일에 심볼이 하나도 없으면 실패한다(정답 기준이 흔들린 것이므로 사람이 판단한다).
# 병렬 빌드는 2개로 묶는다(--memory 3g 안에서 컴파일러가 메모리 부족으로 간헐적으로 실패하는 것을 막는다).
# 출력은 stdout 에 purl 한 줄씩(정렬), 진행 기록은 stderr. 빌드 부산물은 컨테이너 안 /tmp 에만 생긴다.
set -eu
FIXTURE=cpp-conan
IMAGE="python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016" # python:3.12-slim (Debian 13, linux/amd64)
CONAN_VERSION=2.34.0
APT_PKGS="g++=4:14.2.0-1 cmake=3.31.6-2 make=4.4.1-2 binutils=2.44-3"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/$FIXTURE.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir "$WORK/src" "$WORK/bin"
cp -R "$ROOT/fixtures/$FIXTURE/." "$WORK/src/"

# 컨테이너 안 스크립트(설치 명령을 파일로 넘긴다).
cat > "$WORK/bin/build.sh" <<'SH'
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >&2
apt-get -qq -y --no-install-recommends install $APT_PKGS >&2
pip install -q --disable-pip-version-check --root-user-action=ignore --timeout 120 --retries 5 "conan==$CONAN_VERSION" >&2
export CONAN_HOME=/tmp/conan-home
conan --version >&2
conan profile detect >&2
printf 'core.net.http:cacert_path=%s\n' "$SSL_CERT_FILE" > "$CONAN_HOME/global.conf"
conan remote update conancenter --url https://center2.conan.io >&2
cp -R /src /tmp/w
cd /tmp/w
conan install . --build=missing -s build_type=Release -c tools.build:jobs=2 --format=json > /tmp/graph.json
# conanbuild.sh 가 build 컨텍스트(tool_requires)의 ninja 를 PATH 에 올린다.
. build/Release/generators/conanbuild.sh
command -v ninja >&2
cmake -S . -B build/Release -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE=build/Release/generators/conan_toolchain.cmake >&2
cmake --build build/Release -j 2 >&2
EXE=$(find /tmp/w/build -type f -name scab-cpp-conan -perm -u+x | head -n 1)
[ -n "$EXE" ] || { echo "실행 파일이 없다" >&2; exit 1; }
"$EXE" >&2
# 전이 zlib 의 버전은 libpng recipe 의 버전 범위로 정해진다(기록용).
grep -n 'zlib/' "$(conan cache path libpng/1.6.55)/conanfile.py" >&2 || true
python3 /bin-scab/extract.py /tmp/graph.json "$EXE"
SH

cat > "$WORK/bin/extract.py" <<'PY'
import json, subprocess, sys, glob, os

graph_path, exe = sys.argv[1], sys.argv[2]
nodes = json.load(open(graph_path))["graph"]["nodes"]
root = nodes["0"]
direct = {d["ref"].split("#")[0] for d in root.get("dependencies", {}).values() if d.get("direct") and not d.get("build")}

def defined_text(path):
    out = subprocess.run(["nm", "-g", "--defined-only", "--format=posix", path], capture_output=True, text=True).stdout
    return {l.split()[0] for l in out.splitlines() if len(l.split()) >= 2 and l.split()[1] == "T"}

exe_syms = defined_text(exe)
bad = False
for nid, n in sorted(nodes.items(), key=lambda kv: int(kv[0])):
    if nid == "0":
        continue
    ref = n["ref"]
    name, version = ref.split("#")[0].split("/")[:2]
    rrev = ref.split("#")[1] if "#" in ref else "-"
    if n.get("context") != "host":
        print(f"[cpp-conan] build 컨텍스트 제외: {ref}", file=sys.stderr)
        continue
    libs = glob.glob(os.path.join(n["package_folder"], "lib", "*.a"))
    hit = set()
    for lib in libs:
        hit |= defined_text(lib) & exe_syms
    kind = "direct" if f"{name}/{version}" in direct else "transitive"
    print(f"[cpp-conan] host {kind} {ref} license={n.get('license')} 라이브러리 {len(libs)}개, 실행 파일과 공유하는 정의 심볼 {len(hit)}개", file=sys.stderr)
    if not hit:
        print(f"[cpp-conan] 링크 확인 실패: {ref}", file=sys.stderr)
        bad = True
        continue
    print(f"pkg:conan/{name}@{version}")
sys.exit(1 if bad else 0)
PY

echo "[$FIXTURE] conan $CONAN_VERSION 로 빌드 중 ($IMAGE)" >&2
docker run --rm $SCAB_CA_DOCKER_ARGS --platform linux/amd64 --memory 3g \
  -e APT_PKGS="$APT_PKGS" -e CONAN_VERSION="$CONAN_VERSION" \
  -v "$WORK/src:/src:ro" -v "$WORK/bin:/bin-scab:ro" \
  "$IMAGE" sh /bin-scab/build.sh > "$WORK/out"
sort -u "$WORK/out"
