#!/bin/sh
# image-log4shell 정답 재도출: 고정 이미지의 파일시스템을 꺼내 OS 패키지 데이터베이스가 없음을 확인하고,
# 모든 jar 의 META-INF/maven/*/*/pom.properties(groupId, artifactId, version)를 직접 읽어 maven purl 로 낸다.
# jar 읽기는 고정한 python 이미지의 zipfile 로 한다. SCA 도구를 쓰지 않는다.
set -eu
IMG='ghcr.io/haksungjang/scab-log4shell:1.0@sha256:46d9c72ec86b53fe9ad58f2aab7649ffe6aacd78eae31c644982df9600f2f5d1'
PY='python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016'
PY_PLATFORM='linux/amd64'

log() { printf '%s\n' "$*" >&2; }
mkdir -p "$HOME/.cache/scab-truth"
TMP=$(mktemp -d "$HOME/.cache/scab-truth/XXXXXX")
CID=''
cleanup() {
  if [ -n "$CID" ]; then docker rm -f "$CID" >/dev/null 2>&1 || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

docker image inspect "$IMG" >/dev/null 2>&1 || docker pull "$IMG" >&2
docker image inspect "$PY" >/dev/null 2>&1 || docker pull --platform "$PY_PLATFORM" "$PY" >&2

# FROM scratch 이미지라 실행할 명령이 없으므로 create 에 임의 명령을 준다(실행하지 않는다).
CID=$(docker create "$IMG" /none)
docker export "$CID" > "$TMP/rootfs.tar"
docker rm -f "$CID" >/dev/null; CID=''

tar -tf "$TMP/rootfs.tar" > "$TMP/files.txt"
log "이미지 파일 수: $(grep -vc '/$' "$TMP/files.txt")"
if grep -Eq '^(lib/apk/db/installed|var/lib/dpkg/status|var/lib/rpm/)' "$TMP/files.txt"; then
  log "OS 패키지 데이터베이스가 있다(정답은 OS 패키지 0 을 전제한다)"; exit 1
fi
grep -E '\.(jar|war|ear)$' "$TMP/files.txt" > "$TMP/jars.txt" || true
[ -s "$TMP/jars.txt" ] || { log "jar 가 없다"; exit 1; }
log "jar: $(tr '\n' ' ' < "$TMP/jars.txt")"

mkdir -p "$TMP/fs"
# shellcheck disable=SC2046
tar -xf "$TMP/rootfs.tar" -C "$TMP/fs" $(cat "$TMP/jars.txt")

cat > "$TMP/pomprops.py" <<'PYEOF'
import sys, zipfile
for jar in sys.argv[1:]:
    with zipfile.ZipFile(jar) as z:
        props = [n for n in z.namelist() if n.startswith("META-INF/maven/") and n.endswith("/pom.properties")]
        if not props:
            print(f"pom.properties 없음: {jar}", file=sys.stderr); sys.exit(1)
        for n in props:
            kv = {}
            for line in z.read(n).decode("utf-8", "replace").splitlines():
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.split("=", 1); kv[k.strip()] = v.strip()
            print(f"pkg:maven/{kv['groupId']}/{kv['artifactId']}@{kv['version']}")
PYEOF
JARARGS=$(sed 's|^|/w/fs/|' "$TMP/jars.txt" | tr '\n' ' ')
# shellcheck disable=SC2086
docker run --rm --platform "$PY_PLATFORM" --network none -v "$TMP:/w:ro" "$PY" python -I /w/pomprops.py $JARARGS | LC_ALL=C sort -u
