#!/bin/sh
# app-bookstack 정답 재도출: BookStack v26.12(고정 커밋, 원격 소스 fixture)의 운영 배포물에 들어가는 구성요소를 낸다.
# 배포 방식은 BookStack 설치 안내와 같다(릴리스 소스를 그대로 두고 composer install --no-dev). 배포물은 세 부분이다.
#
# 1. Composer 패키지: composer.lock 의 운영 패키지("packages")를 읽고, 고정한 PHP 8.3 이미지에서
#    composer install --no-dev 로 실제 설치한 vendor/composer/installed.json 이 같은 목록인지 대조한다.
#    require-dev 로만 들어온 "packages-dev" 는 설치되지 않는다(stderr 에 남긴다).
# 2. public/dist 의 JavaScript 묶음: 릴리스 소스에 빌드된 채로 커밋돼 있다. 고정한 node 이미지에서 npm ci 후
#    저장소의 빌드 스크립트(dev/build/esbuild.mjs production)로 다시 빌드해, 결과가 커밋된 public/dist 의 .js 와
#    바이트 단위로 같은지 확인하고, esbuild 메타파일(esbuild-meta.json)의 입력 가운데 실제로 묶음에 들어간
#    node_modules 패키지를 낸다. 묶음에 코드가 없는 운영 의존성과 빌드 도구(devDependencies)는 빠진다.
#    BookStack 이 Lexical v0.17.1 을 복사해 고쳐 쓰는 resources/js/wysiwyg/lexical 도 같은 메타파일로, 묶음에 코드가
#    들어간 하위 디렉토리를 원본 패키지 이름(lexical, @lexical/<하위>)과 원본 판으로 낸다.
# 3. public/libs/tinymce: 패키지 관리자 없이 복사해 둔 TinyMCE 배포본이다. tinymce.min.js 머리의 판 표기를 읽는다.
#
# 출력은 purl 한 줄에 하나다. SCAB_TRUTH_LICENSES 에 파일 경로를 주면 "purl<TAB>scope<TAB>라이선스" 를 그 파일에 쓴다
# (Composer 는 lock 의 license 배열, npm 은 설치된 package.json 의 license 필드 그대로. 정답 표기 규칙은 정답 notes).
# 실행 시간은 빈 캐시에서 약 3분 30초다(Composer 패키지와 npm 패키지 내려받기 포함).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
. "$ROOT/truth/lib/source.sh"

# php:8.3-cli-alpine(PHP 8.3.37). composer.json 의 config.platform.php 가 8.3.0 이고 require 가 ^8.3.0 이다.
PHP_IMAGE=php:8.3-cli-alpine@sha256:c3d0127b2eca76fbbab1ea15f4832b4981a22826f5cccfe0cdc350a4fea02118
# composer:2(Composer 2.11.3). Composer 실행 파일만 꺼내 PHP 8.3 이미지에서 실행한다(이 이미지의 PHP 는 8.5 다).
COMPOSER_IMAGE=composer:2@sha256:7300b1d7254fa3d1db0d6b30f006f7898fc768f28db6720607cb66e59566032f
# node:22-alpine(node v22.24.0, npm 10.9.9). truth/_lib/npm.sh 와 같은 이미지다.
NODE_IMAGE=node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498

log() { echo "[truth] $*" >&2; }

SRC=$(scab_fixture_src app-bookstack)
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/app-bookstack.XXXXXX")
trap 'chmod -R u+w "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT INT TERM
mkdir -p "$WORK/php" "$WORK/js" "$WORK/home"
cp -R "$SRC/." "$WORK/php/"
cp -R "$SRC/." "$WORK/js/"
docker run --rm --entrypoint cat "$COMPOSER_IMAGE" /usr/bin/composer > "$WORK/composer.phar"

# 1. Composer. 이미지에 없는 확장(gd, zip)은 설치할 패키지를 바꾸지 않으므로 플랫폼 확인에서만 뺀다.
# 스크립트와 플러그인은 끈다(post-autoload-dump 가 artisan 을 실행하는데, 설치 목록과는 무관하다).
# shellcheck disable=SC2086
docker run --rm --memory 2g --user "$(id -u):$(id -g)" $SCAB_CA_DOCKER_ARGS \
  -v "$WORK:/w" -w /w/php -e HOME=/w/home -e COMPOSER_HOME=/w/home/composer -e COMPOSER_CACHE_DIR=/w/home/composer-cache \
  "$PHP_IMAGE" sh -c '
  set -e
  php -v | head -1 >&2
  php /w/composer.phar --version >&2
  php /w/composer.phar config -g cafile /scab-ca/ca-bundle.pem
  php /w/composer.phar install --no-dev --no-scripts --no-plugins --no-interaction --no-progress \
    --ignore-platform-req=ext-gd --ignore-platform-req=ext-zip >&2
  php -r '\''
    $lock = json_decode(file_get_contents("composer.lock"), true);
    $inst = json_decode(file_get_contents("vendor/composer/installed.json"), true);
    $root = json_decode(file_get_contents("composer.json"), true);
    $direct = array_change_key_case($root["require"]);
    $fromLock = []; $fromInst = [];
    foreach ($lock["packages"] as $p) $fromLock[] = strtolower($p["name"]) . "@" . $p["version"];
    foreach ($inst["packages"] as $p) $fromInst[] = strtolower($p["name"]) . "@" . $p["version"];
    sort($fromLock); sort($fromInst);
    if ($fromLock !== $fromInst) { fwrite(STDERR, "installed.json 과 composer.lock packages 가 다르다\n"); exit(1); }
    if ($inst["dev"] !== false) { fwrite(STDERR, "installed.json 의 dev 가 false 가 아니다\n"); exit(1); }
    fwrite(STDERR, "# composer install --no-dev 설치 " . count($fromInst) . "개가 composer.lock packages 와 같다\n");
    foreach ($lock["packages-dev"] as $p) fwrite(STDERR, "# require-dev(제외) " . $p["name"] . " " . $p["version"] . "\n");
    foreach ($lock["packages"] as $p) {
      $n = strtolower($p["name"]);
      echo "pkg:composer/" . $n . "@" . $p["version"] . "\t" . (isset($direct[$n]) ? "direct" : "transitive") . "\t" . implode(" OR ", $p["license"] ?? []) . "\n";
    }
  '\'' > /w/composer.tsv
'
log "Composer 운영 패키지 $(grep -c . "$WORK/composer.tsv")개"

# 2. public/dist 다시 빌드. 커밋된 묶음을 옮겨 두고 같은 위치에 새로 빌드해 비교한다.
mkdir -p "$WORK/dist-committed"
cp "$WORK/js/public/dist/"*.js "$WORK/dist-committed/"
# shellcheck disable=SC2086
docker run --rm --memory 3g --user "$(id -u):$(id -g)" $SCAB_CA_DOCKER_ARGS \
  -v "$WORK:/w" -w /w/js -e HOME=/w/home -e npm_config_cache=/w/home/npm-cache -e npm_config_update_notifier=false \
  "$NODE_IMAGE" sh -c '
  set -e
  node --version >&2
  npm --version >&2
  npm ci --no-audit --no-fund --ignore-scripts >&2
  # esbuild 의 플랫폼별 실행 파일은 optionalDependencies 로 설치된다. --ignore-scripts 라 install 스크립트 대신 직접 확인한다.
  node -e "require(\"esbuild\").version" >&2
  node dev/build/esbuild.mjs production >&2
  node -e '\''
    const fs = require("fs"), path = require("path");
    const meta = JSON.parse(fs.readFileSync("esbuild-meta.json", "utf8"));
    const root = JSON.parse(fs.readFileSync("package.json", "utf8"));
    const lock = JSON.parse(fs.readFileSync("package-lock.json", "utf8"));
    const pkgs = new Map();
    for (const [out, o] of Object.entries(meta.outputs)) {
      if (!out.endsWith(".js")) continue;
      for (const [inp, v] of Object.entries(o.inputs)) {
        if (v.bytesInOutput <= 0) continue;
        const m = /^(.*node_modules\/(?:@[^/]+\/)?[^/]+)\//.exec(inp);
        if (!m) continue;
        const pj = JSON.parse(fs.readFileSync(path.join(m[1], "package.json"), "utf8"));
        const key = pj.name + "@" + pj.version;
        const e = pkgs.get(key) ?? { pj, outs: new Set() };
        e.outs.add(path.basename(out)); pkgs.set(key, e);
      }
    }
    const deps = root.dependencies || {};
    const lines = [];
    for (const [key, e] of pkgs) {
      const lic = typeof e.pj.license === "string" ? e.pj.license : (e.pj.license && e.pj.license.type) || "";
      lines.push("pkg:npm/" + e.pj.name.replace(/^@/, "%40") + "@" + e.pj.version + "\t" + (deps[e.pj.name] ? "direct" : "transitive") + "\t" + lic);
      process.stderr.write("# 묶음에 들어간 npm 패키지 " + key + " (" + [...e.outs].sort().join(",") + ")\n");
    }
    // 운영 의존성(dev 가 아닌 lock 항목) 가운데 묶음에 코드가 없는 것을 대조로 남긴다.
    const inBundle = new Set([...pkgs.values()].map((e) => e.pj.name));
    for (const [p, v] of Object.entries(lock.packages)) {
      if (!p || v.dev || v.link) continue;
      const name = p.replace(/^.*node_modules\//, "");
      if (!inBundle.has(name)) process.stderr.write("# 운영 의존성이지만 묶음에 코드가 없음 " + name + "@" + v.version + "\n");
    }
    fs.writeFileSync("/w/npm.tsv", lines.sort().join("\n") + "\n");
    // BookStack 이 고쳐 쓰는 Lexical 사본(resources/js/wysiwyg/lexical/<하위>). 묶음에 코드가 들어간 하위 디렉토리를
    // 원본 npm 패키지 이름(core 는 lexical, 나머지는 @lexical/<하위>)으로 낸다. 판은 readme.md 의 "version of vX.Y.Z" 다.
    const lexVer = (/version of v([0-9.]+)/.exec(fs.readFileSync("resources/js/wysiwyg/lexical/readme.md", "utf8")) || [])[1];
    if (!lexVer) { process.stderr.write("Lexical 사본의 판 표기를 찾지 못했다\n"); process.exit(1); }
    const lex = new Map();
    for (const o of Object.values(meta.outputs)) for (const [inp, v] of Object.entries(o.inputs)) {
      const m = /^resources\/js\/wysiwyg\/lexical\/([^/]+)\//.exec(inp);
      if (m && v.bytesInOutput > 0) lex.set(m[1], (lex.get(m[1]) || 0) + 1);
    }
    const lexLines = [...lex.keys()].sort().map((d) => "pkg:npm/" + (d === "core" ? "lexical" : "%40lexical/" + d) + "@" + lexVer + "\tdirect\tMIT");
    for (const [d, n] of lex) process.stderr.write("# Lexical 사본 " + d + " 파일 " + n + "개가 wysiwyg 묶음에 들어감\n");
    fs.writeFileSync("/w/lexical.tsv", lexLines.join("\n") + "\n");
  '\''
'
for f in "$WORK/dist-committed/"*.js; do
  b=$(basename "$f")
  if ! cmp -s "$f" "$WORK/js/public/dist/$b"; then
    log "다시 빌드한 public/dist/$b 가 커밋된 파일과 다르다"
    exit 1
  fi
done
log "다시 빌드한 public/dist 의 .js $(ls "$WORK/dist-committed" | wc -l | tr -d ' ')개가 커밋된 파일과 바이트 단위로 같다"
log "묶음에 들어간 npm 패키지 $(grep -c . "$WORK/npm.tsv")개"

# 3. 복사해 둔 TinyMCE. 머리 주석 "TinyMCE version X.Y.Z (날짜)" 에서 판을 읽는다. 라이선스는 함께 둔 license.txt(MIT 전문)다.
TINY=$(head -c 300 "$SRC/public/libs/tinymce/tinymce.min.js" | sed -n 's/.*TinyMCE version \([0-9][0-9.]*\) .*/\1/p')
[ -n "$TINY" ] || { log "TinyMCE 판 표기를 찾지 못했다"; exit 1; }
grep -q '^MIT License' "$SRC/public/libs/tinymce/license.txt" || { log "TinyMCE license.txt 가 MIT 가 아니다"; exit 1; }
printf 'pkg:npm/tinymce@%s\tdirect\tMIT\n' "$TINY" > "$WORK/tinymce.tsv"
log "복사해 둔 TinyMCE $TINY"

grep -q '^MIT License' "$SRC/resources/js/wysiwyg/lexical/ORIGINAL-LEXICAL-LICENSE" || { log "Lexical 원본 라이선스가 MIT 가 아니다"; exit 1; }
log "Lexical 사본 $(grep -c . "$WORK/lexical.tsv")개 패키지"

cat "$WORK/composer.tsv" "$WORK/npm.tsv" "$WORK/lexical.tsv" "$WORK/tinymce.tsv" | LC_ALL=C sort > "$WORK/all.tsv"
if [ -n "${SCAB_TRUTH_LICENSES:-}" ]; then
  cp "$WORK/all.tsv" "$SCAB_TRUTH_LICENSES"
  log "purl, scope, 라이선스 $(grep -c . "$SCAB_TRUTH_LICENSES")건을 $SCAB_TRUTH_LICENSES 에 썼다"
fi
cut -f1 "$WORK/all.tsv"
