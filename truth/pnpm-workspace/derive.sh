#!/bin/sh
# pnpm-workspace 정답 재도출: pnpm-lock.yaml 그대로 워크스페이스 전체의 운영 의존성만 설치
# (pnpm install --frozen-lockfile --prod)하고, 설치된 패키지(node_modules/.pnpm 저장소와 각 node_modules)를 purl 로 낸다.
# 워크스페이스 패키지(@scab/*)는 심볼릭 링크로만 놓여 빠진다. pnpm 은 판을 고정해 npm 으로 받는다.
set -eu
. "$(dirname "$0")/../_lib/npm.sh"
scab_npm_work pnpm-workspace
log "pnpm-workspace: pnpm@$PNPM_VERSION install --frozen-lockfile --prod ($NODE_IMAGE)"
scab_npm_run "$NODE_IMAGE" "npm install -g --prefix /w/home/pnpm pnpm@$PNPM_VERSION >&2 && P=/w/home/pnpm/bin/pnpm && \$P --version >&2 && \
  \$P install --frozen-lockfile --prod --ignore-scripts --store-dir /w/home/store >&2 && \
  node /w/list.js node_modules packages/*/node_modules"
