#!/bin/sh
# go-reach-uncalled 정답 재도출: 소스를 linux/amd64 로 빌드해 컴포넌트(go list -deps)와 도달성 라벨(패키지 목록, 심볼 표)을 대조한다.
# 절차와 이미지는 truth/_lib/go-reach-xtext.sh 와 truth/_lib/go.sh 머리말을 본다.
set -eu
exec sh "$(dirname "$0")/../_lib/go-reach-xtext.sh" go-reach-uncalled source
