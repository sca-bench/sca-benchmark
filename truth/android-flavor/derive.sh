#!/bin/sh
# android-flavor 정답 재도출: free 플레이버 R8 축소 release APK(:app:assembleFreeRelease)에 클래스를 남기는 라이브러리.
# freeReleaseRuntimeClasspath 해석 아티팩트의 클래스와 R8 mapping.txt 의 원본 클래스를 교집합한다.
# 절차와 이미지(로컬 빌드, 이미지 ID 고정, 다시 만드는 방법)는 truth/_lib/android-r8-retained.sh 머리말을 본다.
set -eu
exec sh "$(dirname "$0")/../_lib/android-r8-retained.sh" android-flavor :app:assembleFreeRelease freeReleaseRuntimeClasspath freeRelease
