#!/bin/sh
# npm-nolock 정답 재도출: lockfile 이 없으므로 레지스트리에서 해석해 운영 의존성만 설치(npm install --omit=dev)하고
# 설치된 패키지를 purl 로 낸다. 직접 의존성이 정확한 판으로 고정돼 있고 debug 4.3.1 이 ms 2.1.2 를 정확히 고정하므로
# 해석 결과는 레지스트리 시점과 무관하게 같아야 한다. 임시 사본에서만 설치한다(fixture 에 lockfile 을 남기지 않는다).
set -eu
. "$(dirname "$0")/../_lib/npm.sh"
scab_npm_work npm-nolock
[ ! -e "$WORK/src/package-lock.json" ] || { log "fixture 에 package-lock.json 이 있다(오염)"; exit 3; }
log "npm-nolock: npm install --omit=dev ($NODE_IMAGE)"
scab_npm_run "$NODE_IMAGE" 'npm -v >&2 && npm install --omit=dev --ignore-scripts >&2 && node /w/list.js node_modules'
