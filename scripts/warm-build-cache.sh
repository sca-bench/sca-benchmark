#!/bin/sh
# 공식 측정(.github/workflows/measure.yml) 전에 빌드 도구의 로컬 캐시를 채운다.
# 도구(cdxgen, trivy)는 측정 중에 Maven, Gradle, Go 의존성을 원격 저장소에서 받는데, 공유 러너에서는 이 해석이
# 가끔 오류 없이 실패해 점수가 실행마다 달라진다(2026-12-16 시험: cdxgen 의 Maven, Gradle fixture 11칸 안팎).
# 미리 받아 두면 측정 중에는 캐시를 읽는다. 받는 것은 fixture 가 선언한 의존성 그대로라 결과를 바꾸지 않는다.
# fixture 안에 build/, target/, .gradle/ 이 생기면 스캔 대상이 달라지므로 임시 사본에서 돈다.
#
# 사용: sh scripts/warm-build-cache.sh maven gradle go   (필요한 것만)
set -u
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
want() { for k in "$@"; do case " $KINDS " in *" $k "*) return 0 ;; esac; done; return 1; }
KINDS=" $* "
for d in fixtures/*/; do
  name=$(basename "$d")
  if want maven && [ -f "$d/pom.xml" ]; then
    cp -R "$d" "$TMP/$name-m" && ( cd "$TMP/$name-m" && timeout 600 mvn -q -B dependency:go-offline > /dev/null 2>&1 ); echo "maven $name $?"
  fi
  if want gradle && { [ -f "$d/build.gradle" ] || [ -f "$d/build.gradle.kts" ] || [ -f "$d/settings.gradle" ] || [ -f "$d/settings.gradle.kts" ]; }; then
    cp -R "$d" "$TMP/$name-g"
    g=gradle; [ -f "$TMP/$name-g/gradlew" ] && { chmod +x "$TMP/$name-g/gradlew"; g=./gradlew; }
    ( cd "$TMP/$name-g" && timeout 900 $g --no-daemon -q dependencies > /dev/null 2>&1 ); echo "gradle $name $?"
  fi
  if want go && [ -f "$d/go.mod" ]; then
    ( cd "$d" && timeout 600 go mod download > /dev/null 2>&1 ); echo "go $name $?"
  fi
done
exit 0
