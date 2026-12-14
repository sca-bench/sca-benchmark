# 원격 소스 fixture(expected 의 input.git) 의 입력 경로를 얻는다. 러너와 같은 코드(runner/fetch-source.ts)로
# 고정 커밋의 GitHub 압축 파일을 받아 sha256 을 대조하고 새로 푼 사본의 경로를 낸다. 해시가 다르면 실패한다.
#
# 사용: . "$ROOT/truth/lib/ca.sh"; . "$ROOT/truth/lib/source.sh"; SRC=$(scab_fixture_src <fixture>)
# 사내 프록시가 TLS 를 가로채는 환경을 위해 Node 에 ca.sh 의 CA 묶음을 준다(연결 신뢰만 바꾸고 내용은 해시로 확인한다).
scab_fixture_src() {
  (cd "$ROOT" && NODE_EXTRA_CA_CERTS="${NODE_EXTRA_CA_CERTS:-$SCAB_CA_BUNDLE}" npx --no-install tsx runner/cli.ts fixture-path "$1")
}
