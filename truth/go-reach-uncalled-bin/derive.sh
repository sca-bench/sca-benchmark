#!/bin/sh
# go-reach-uncalled-bin 정답 재도출: 커밋된 바이너리의 buildinfo(go version -m)로 컴포넌트를, 심볼 표(go tool nm)로 도달성 라벨을 대조한다.
# 절차와 이미지는 truth/_lib/go-reach-xtext.sh 와 truth/_lib/go.sh 머리말을 본다.
set -eu
exec sh "$(dirname "$0")/../_lib/go-reach-xtext.sh" go-reach-uncalled-bin binary
