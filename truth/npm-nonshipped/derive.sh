#!/bin/sh
# npm-nonshipped 정답 재도출: 배포 대상인 루트 패키지만 package-lock.json 그대로 운영 의존성으로 설치(npm ci --omit=dev)하고
# 설치된 패키지를 purl 로 낸다. examples/demo 와 test/fixtures/app 은 배포되지 않으므로 설치하지 않는다.
set -eu
. "$(dirname "$0")/../_lib/npm.sh"
scab_npm_work npm-nonshipped
log "npm-nonshipped: 루트에서 npm ci --omit=dev ($NODE_IMAGE)"
scab_npm_run "$NODE_IMAGE" 'npm -v >&2 && npm ci --omit=dev --ignore-scripts >&2 && node /w/list.js node_modules'
