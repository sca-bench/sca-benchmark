#!/bin/sh
# php-nolock 정답 재도출: composer update --no-install --no-scripts --no-plugins 로 composer.lock 을 해석하고,
# 그중 운영 의존성("packages")만 purl 로 낸다. require-dev 로만 들어온 것("packages-dev")은
# composer install --no-dev 가 설치하지 않으므로 뺀다. php 같은 플랫폼 요구와 루트 패키지는 lock 의 packages 에 없다.
set -eu
FIXTURE=php-nolock
IMAGE="composer@sha256:5248900ab8b5f7f880c2d62180e40960cd87f60149ec9a1abfd62ac72a02577c" # composer:2.8
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/$FIXTURE.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir "$WORK/src"
cp -R "$ROOT/fixtures/$FIXTURE/." "$WORK/src/"
echo "[$FIXTURE] composer update --no-install ($IMAGE)" >&2
docker run --rm $SCAB_CA_DOCKER_ARGS --memory 1g -e COMPOSER_HOME=/tmp/composer -v "$WORK/src:/src:ro" "$IMAGE" sh -c '
  set -e
  cp -R /src /tmp/w && cd /tmp/w
  composer --version >&2
  composer config -g cafile /scab-ca/ca-bundle.pem
  composer update --no-install --no-scripts --no-plugins --no-interaction --no-progress >&2
  php -r '\''
    $lock = json_decode(file_get_contents("composer.lock"), true);
    foreach ($lock["packages"] as $p) {
      $v = preg_replace("/^v(?=\d)/", "", $p["version"]);
      echo "pkg:composer/" . strtolower($p["name"]) . "@" . $v . "\n";
    }
    foreach ($lock["packages-dev"] as $p) {
      fwrite(STDERR, "# require-dev(제외) " . $p["name"] . " " . $p["version"] . "\n");
    }
  '\''
' > "$WORK/out"
sort -u "$WORK/out"
