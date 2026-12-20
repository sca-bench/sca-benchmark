#!/bin/sh
# 측정 도구를 고정 버전으로 전역 설치와 분리된 경로에 설치한다.
# 러너는 $SCAB_TOOLS_HOME/bin 을 PATH 앞에 두므로, 전역에 설치된 다른 버전과 섞이지 않는다.
#
#   sh scripts/install-tools.sh            # 전체 설치(이미 있으면 건너뜀)
#   sh scripts/install-tools.sh scancode   # ScanCode Toolkit(이름을 줘야 설치한다. Python 필요)
#   sh scripts/install-tools.sh syft trivy # 일부만
#
# 버전은 tools.lock 이 단일 원천이다. 측정 회차를 바꿀 때 tools.lock 만 고친다.
# 필요: curl, tar, unzip, go(scalibr), python3(scancode. SCAB_PYTHON 으로 실행 파일 지정). ORT 94 이상은 Java 25 가 필요하다(SCAB_ORT_JAVA_HOME). macOS 와 Linux(amd64/arm64)를 지원한다.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TOOLS_HOME=${SCAB_TOOLS_HOME:-"$HOME/.local/share/sca-benchmark/tools"}
BIN="$TOOLS_HOME/bin"
mkdir -p "$BIN"

lock() { sed -n "s/^$1=//p" "$ROOT/tools.lock"; }

case "$(uname -s)" in
  Darwin) OS=darwin ;;
  Linux) OS=linux ;;
  *) echo "[ERROR] 지원하지 않는 OS: $(uname -s). macOS 나 Linux(WSL2 포함)에서 실행하세요." >&2; exit 1 ;;
esac
case "$(uname -m)" in
  arm64|aarch64) ARCH=arm64 ;;
  x86_64|amd64) ARCH=amd64 ;;
  *) echo "[ERROR] 지원하지 않는 아키텍처: $(uname -m)" >&2; exit 1 ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }

# 이미 그 버전이 설치돼 있으면 건너뛴다(디렉터리 이름에 버전을 넣는다).
# 빈 폴더(설치 도중 실패한 흔적)는 설치되지 않은 것으로 본다.
installed() { [ -n "$(ls -A "$TOOLS_HOME/$1" 2>/dev/null)" ]; }

link() { ln -sf "$1" "$BIN/$2"; }

install_anchore() { # syft | grype
  name=$1; v=$(lock "$name"); dir="$name-$v"
  installed "$dir" || {
    fetch "https://github.com/anchore/$name/releases/download/v$v/${name}_${v}_${OS}_${ARCH}.tar.gz" "$TMP/$name.tgz"
    mkdir -p "$TOOLS_HOME/$dir" && tar -xzf "$TMP/$name.tgz" -C "$TOOLS_HOME/$dir" "$name"
  }
  link "$TOOLS_HOME/$dir/$name" "$name"
}

install_trivy() {
  v=$(lock trivy); dir="trivy-$v"
  case "$OS-$ARCH" in
    darwin-arm64) a=macOS-ARM64 ;; darwin-amd64) a=macOS-64bit ;;
    linux-arm64) a=Linux-ARM64 ;; linux-amd64) a=Linux-64bit ;;
  esac
  installed "$dir" || {
    fetch "https://github.com/aquasecurity/trivy/releases/download/v$v/trivy_${v}_$a.tar.gz" "$TMP/trivy.tgz"
    mkdir -p "$TOOLS_HOME/$dir" && tar -xzf "$TMP/trivy.tgz" -C "$TOOLS_HOME/$dir" trivy
  }
  link "$TOOLS_HOME/$dir/trivy" trivy
}

install_osv_scanner() {
  v=$(lock osv-scanner); dir="osv-scanner-$v"
  installed "$dir" || {
    mkdir -p "$TOOLS_HOME/$dir"
    fetch "https://github.com/google/osv-scanner/releases/download/v$v/osv-scanner_${OS}_$ARCH" "$TOOLS_HOME/$dir/osv-scanner"
    chmod +x "$TOOLS_HOME/$dir/osv-scanner"
  }
  link "$TOOLS_HOME/$dir/osv-scanner" osv-scanner
}

install_scalibr() {
  v=$(lock scalibr); dir="scalibr-$v"
  installed "$dir" || {
    command -v go >/dev/null || { echo "[ERROR] scalibr 설치에는 go 가 필요합니다." >&2; exit 1; }
    mkdir -p "$TOOLS_HOME/$dir"
    # 호스트 go 가 scalibr 가 선언한 판보다 새로우면 의존성 빌드가 깨질 수 있다(go 1.27 에서 grpc 와 x/net 불일치).
    # 그 판의 go.mod 에 적힌 go 판을 툴체인으로 쓴다. 이미 GOTOOLCHAIN 을 줬으면 그대로 둔다.
    gover=$(curl -fsSL "https://raw.githubusercontent.com/google/osv-scalibr/v$v/go.mod" | sed -n 's/^go //p' || true)
    # macOS 에서 cgo 로 빌드한 0.5.4 가 시작하자마자 SIGSEGV 로 죽었다(go1.27.1, go1.27.3 모두). CGO 없이 빌드한다.
    CGO_ENABLED=0 GOTOOLCHAIN=${GOTOOLCHAIN:-${gover:+go$gover}} GOBIN="$TOOLS_HOME/$dir" go install "github.com/google/osv-scalibr/binary/scalibr@v$v"
  }
  [ -x "$TOOLS_HOME/$dir/scalibr" ] || { echo "[ERROR] scalibr 실행 파일이 없습니다: $TOOLS_HOME/$dir" >&2; exit 1; }
  link "$TOOLS_HOME/$dir/scalibr" scalibr
}

install_cdxgen() {
  # v13 부터 npm 에 올라오지 않고 GitHub 릴리스의 단일 실행 파일로만 배포된다. 함께 올라오는 sha256 으로 검증한다.
  v=$(lock cdxgen); dir="cdxgen-$v"
  installed "$dir" || {
    url="https://github.com/cdxgen/cdxgen/releases/download/v$v/cdxgen-${OS}-$ARCH"
    fetch "$url" "$TMP/cdxgen" && fetch "$url.sha256" "$TMP/cdxgen.sha256"
    want=$(awk '{print $1}' "$TMP/cdxgen.sha256")
    got=$( (sha256sum "$TMP/cdxgen" 2>/dev/null || shasum -a 256 "$TMP/cdxgen") | awk '{print $1}')
    [ "$want" = "$got" ] || { echo "[ERROR] cdxgen sha256 불일치(기대 $want, 실제 $got). 다운로드를 다시 시도하세요." >&2; exit 1; }
    mkdir -p "$TOOLS_HOME/$dir" && mv "$TMP/cdxgen" "$TOOLS_HOME/$dir/cdxgen" && chmod +x "$TOOLS_HOME/$dir/cdxgen"
  }
  link "$TOOLS_HOME/$dir/cdxgen" cdxgen
}

install_ort() {
  v=$(lock ort); dir="ort-$v"
  installed "$dir" || {
    fetch "https://github.com/oss-review-toolkit/ort/releases/download/$v/ort-$v.tgz" "$TMP/ort.tgz"
    mkdir -p "$TOOLS_HOME/$dir" && tar -xzf "$TMP/ort.tgz" -C "$TOOLS_HOME/$dir" --strip-components 1
  }
  link "$TOOLS_HOME/$dir/bin/ort" ort
}

install_dependency_check() {
  v=$(lock dependency-check); dir="dependency-check-$v"
  installed "$dir" || {
    fetch "https://github.com/dependency-check/DependencyCheck/releases/download/v$v/dependency-check-$v-release.zip" "$TMP/dc.zip"
    mkdir -p "$TOOLS_HOME/$dir" && unzip -q "$TMP/dc.zip" -d "$TMP/dc" && cp -R "$TMP/dc/dependency-check/." "$TOOLS_HOME/$dir/"
  }
  link "$TOOLS_HOME/$dir/bin/dependency-check.sh" dependency-check
}

# 실행 파일이 아니라 저장소 루트의 파이썬 가상 환경에 설치한다(adapters/scancode.ts 가 그 경로를 읽는다).
VENV_BIN=${SCAB_TOOLS_VENV:-"$ROOT/.tools-venv/bin"}
install_scancode() {
  v=$(lock scancode)
  # licensedcode-data 는 [licenses] extra 로 들어오는 패키지다. 없으면 m.version 이 실패해 다시 설치한다.
  "$VENV_BIN/python" -c "import importlib.metadata as m, sys; m.version('licensedcode-data'); sys.exit(m.version('scancode-toolkit') != '$v')" 2>/dev/null && return 0
  py=${SCAB_PYTHON:-$(command -v python3.11 || command -v python3 || true)}
  [ -n "$py" ] || { echo "[ERROR] scancode 설치에는 python3 가 필요합니다." >&2; exit 1; }
  [ -x "$VENV_BIN/python" ] || "$py" -m venv "${VENV_BIN%/bin}"
  # 33.0.0 부터 라이선스 데이터가 별도 패키지라 [licenses] 없이 설치하면 모든 스캔이 실패한다.
  "$VENV_BIN/pip" install -q "scancode-toolkit[licenses]==$v"
}

ALL="syft grype trivy osv-scanner scalibr cdxgen ort dependency-check"
for t in ${*:-$ALL}; do
  case "$t" in
    syft|grype) install_anchore "$t" ;;
    trivy) install_trivy ;;
    osv-scanner) install_osv_scanner ;;
    scalibr) install_scalibr ;;
    cdxgen) install_cdxgen ;;
    ort) install_ort ;;
    dependency-check) install_dependency_check ;;
    scancode) install_scancode ;;
    *) echo "[ERROR] 모르는 도구: $t (가능: $ALL scancode)" >&2; exit 1 ;;
  esac
  dest="$BIN/$t"; [ "$t" = scancode ] && dest="$VENV_BIN/scancode"
  echo "  ✓ $t $(lock "$t") → $dest"
done
echo "설치 경로: $TOOLS_HOME (러너가 $BIN 을 PATH 앞에 둔다)"
