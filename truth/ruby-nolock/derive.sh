#!/bin/sh
# ruby-nolock 정답 재도출: bundle lock 으로 Gemfile.lock 을 해석한 뒤, Gemfile 의 default 그룹 의존성에서
# 출발해 lockfile 의 의존 관계를 따라간 폐쇄 집합을 purl 로 낸다. development, test 그룹에만 속한 gem 은
# BUNDLE_WITHOUT=development:test 로 설치할 때 들어가지 않으므로 뺀다. bundler 자신은 제외한다.
set -eu
FIXTURE=ruby-nolock
IMAGE="ruby@sha256:cda9dadf8f3f78c2e0021dc2932170ddf461ff1269ab96e0f931320a315c7b7c" # ruby:3.3-slim
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
. "$ROOT/truth/lib/ca.sh"
mkdir -p "$HOME/.cache/scab-truth"
WORK=$(mktemp -d "$HOME/.cache/scab-truth/$FIXTURE.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir "$WORK/src"
cp -R "$ROOT/fixtures/$FIXTURE/." "$WORK/src/"
echo "[$FIXTURE] bundle lock ($IMAGE)" >&2
docker run --rm $SCAB_CA_DOCKER_ARGS --memory 1g -v "$WORK/src:/src:ro" "$IMAGE" sh -c '
  set -e
  cp -R /src /tmp/w && cd /tmp/w
  ruby --version >&2; bundle --version >&2
  bundle lock --add-platform x86_64-linux >&2
  ruby -rbundler -e '\''
    lock = Bundler::LockfileParser.new(File.read("Gemfile.lock"))
    specs = lock.specs.group_by(&:name)
    queue = Bundler.definition.dependencies.select { |d| d.groups.include?(:default) }.map(&:name)
    seen = {}
    until queue.empty?
      n = queue.shift
      next if seen[n] || n == "bundler"
      seen[n] = true
      (specs[n] || []).each { |s| s.dependencies.each { |d| queue << d.name } }
    end
    seen.keys.each do |n|
      (specs[n] || []).map { |s| s.version.to_s }.uniq.each { |v| puts "pkg:gem/#{n}@#{v}" }
    end
    (specs.keys - seen.keys).each { |n| warn "# 개발, 테스트 그룹(제외) #{n}" }
  '\''
' > "$WORK/out"
sort -u "$WORK/out"
