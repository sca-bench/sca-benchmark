#!/bin/sh
# npm-vuln-transitive 정답 재도출: package-lock.json 그대로 운영 의존성만 설치(npm ci --omit=dev)하고 설치된 패키지를 purl 로 낸다.
# devDependencies(lodash)는 설치되지 않아 목록에서 빠진다. mkdirp 아래에 중첩 설치되는 minimist 0.0.8 도 목록에 들어간다.
set -eu
. "$(dirname "$0")/../_lib/npm.sh"
scab_npm_work npm-vuln-transitive
log "npm-vuln-transitive: npm ci --omit=dev ($NODE_IMAGE)"
scab_npm_run "$NODE_IMAGE" 'npm -v >&2 && npm ci --omit=dev --ignore-scripts >&2 && node /w/list.js node_modules'
