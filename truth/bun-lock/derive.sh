#!/bin/sh
# bun-lock 정답 재도출: bun.lock 그대로 운영 의존성만 설치(bun install --frozen-lockfile --production)하고
# 설치된 패키지를 purl 로 낸다.
set -eu
. "$(dirname "$0")/../_lib/npm.sh"
scab_npm_work bun-lock
log "bun-lock: bun install --frozen-lockfile --production ($BUN_IMAGE)"
scab_npm_run "$BUN_IMAGE" 'bun --version >&2 && bun install --frozen-lockfile --production --ignore-scripts >&2 && bun /w/list.js node_modules'
