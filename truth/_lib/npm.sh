#!/bin/sh
# npm 계열(npm, pnpm, Bun) fixture 정답 재도출 공통 함수. derive.sh 가 `. "$(dirname "$0")/../_lib/npm.sh"` 로 읽는다.
#
# 이미지(다중 플랫폼 인덱스의 sha256 해시로 고정, linux/amd64 변형을 쓴다):
#   NODE_IMAGE  node:22-alpine     (node v22.24.0, npm 10.9.9). pnpm 은 이 이미지에 npm 으로 판을 고정해 설치한다.
#   BUN_IMAGE   oven/bun:1-alpine  (bun 1.4.5)
#
# 절차: fixture 를 $HOME/.cache/scab-truth 아래 임시 디렉토리로 복사하고(colima 는 홈만 공유, fixture 에
# 설치 부산물을 남기지 않는다), 컨테이너 안에서 운영 의존성만 설치한 뒤 설치 결과인 node_modules 를 훑어
# 실제로 설치된 패키지(심볼릭 링크가 아닌 node_modules/<이름> 디렉토리의 package.json)를 purl 로 낸다.
# 워크스페이스 패키지는 심볼릭 링크로만 놓이므로 자연히 빠지고, 루트 패키지는 node_modules 밖이라 빠진다.
#
# TLS: truth/lib/ca.sh 가 실행 기기가 신뢰하는 CA 묶음을 붙이고 NODE_EXTRA_CA_CERTS 를 설정한다(사내 프록시가
# 인증서를 바꿔 끼우는 환경 대응, 정답에는 영향 없음). 인증서 검증은 끄지 않는다.
set -eu

NODE_IMAGE=node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498
BUN_IMAGE=oven/bun:1-alpine@sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b
PNPM_VERSION=9.15.9

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"

log() { echo "[truth] $*" >&2; }

# scab_npm_work <fixture>: 임시 작업 디렉토리를 만들고 fixtures/<fixture> 를 WORK/src 로 복사한다.
scab_npm_work() {
  _src="$ROOT/fixtures/$1"
  [ -d "$_src" ] || { log "fixture 없음: $_src"; exit 2; }
  mkdir -p "$HOME/.cache/scab-truth"
  WORK=$(mktemp -d "$HOME/.cache/scab-truth/$1.XXXXXX")
  trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT INT TERM
  mkdir -p "$WORK/src" "$WORK/home"
  cp -R "$_src/." "$WORK/src/"
  # 노드 모듈 목록 스크립트(node 와 bun 모두 실행 가능). fixture 밖 WORK 에 둔다.
  cat > "$WORK/list.js" <<'JS'
const fs = require("fs"), path = require("path");
const out = new Set();
function walk(nm) {
  let ents;
  try { ents = fs.readdirSync(nm, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    const p = path.join(nm, e.name);
    if (e.name === ".pnpm") {
      // pnpm 저장소: .pnpm/<이름>@<판>/node_modules 아래에 실제 디렉토리가 있다.
      for (const s of fs.readdirSync(p, { withFileTypes: true })) if (s.isDirectory()) walk(path.join(p, s.name, "node_modules"));
      continue;
    }
    if (e.name.startsWith(".") || e.isSymbolicLink() || !e.isDirectory()) continue;
    if (e.name.startsWith("@")) { walk(p); continue; }
    const pj = path.join(p, "package.json");
    if (fs.existsSync(pj)) {
      const j = JSON.parse(fs.readFileSync(pj, "utf8"));
      if (j.name && j.version) {
        const n = j.name.startsWith("@") ? "%40" + j.name.slice(1) : j.name;
        out.add(`pkg:npm/${n}@${j.version}`);
      }
    }
    walk(path.join(p, "node_modules"));
  }
}
for (const d of process.argv.slice(2)) walk(d);
console.log([...out].sort().join("\n"));
JS
}

# scab_npm_run <이미지> <sh 명령>: /w/src 에서 실행 사용자의 uid:gid 로 명령을 실행한다.
scab_npm_run() {
  _img=$1; _cmd=$2
  # shellcheck disable=SC2086
  docker run --rm --platform linux/amd64 --memory 1g --user "$(id -u):$(id -g)" \
    -v "$WORK:/w" -w /w/src $SCAB_CA_DOCKER_ARGS \
    -e HOME=/w/home -e npm_config_cache=/w/home/.npm -e npm_config_update_notifier=false \
    -e npm_config_fund=false -e npm_config_audit=false \
    --entrypoint sh "$_img" -c "$_cmd"
}
