# 컨테이너가 레지스트리에 TLS 로 접속할 때 호스트가 신뢰하는 CA 묶음을 넘긴다.
# 사내 프록시가 인증서를 바꿔 끼우는 환경에서는 공개 루트만으로는 접속이 실패한다. 이 묶음은 연결 신뢰만
# 바꾸고 해석 결과(정답)에는 영향이 없다. 가로채기가 없는 환경에서는 공개 루트만 들어간 것과 같다.
#
# 사용: . "$ROOT/truth/lib/ca.sh"; docker run $SCAB_CA_DOCKER_ARGS ...
# 컨테이너 안에서 Java truststore 가 필요하면 scab_ca_java_hint 의 명령을 먼저 실행한다.
scab_ca_bundle() {
  _b="$HOME/.cache/scab-truth/ca-bundle.pem"
  mkdir -p "$(dirname "$_b")"
  if [ ! -s "$_b" ]; then
    { [ -r /etc/ssl/cert.pem ] && cat /etc/ssl/cert.pem
      if command -v security >/dev/null 2>&1; then
        security find-certificate -a -p /Library/Keychains/System.keychain 2>/dev/null
      fi
    } > "$_b"
  fi
  printf '%s' "$_b"
}
SCAB_CA_BUNDLE=$(scab_ca_bundle)
SCAB_CA_IN=/scab-ca/ca-bundle.pem
SCAB_CA_DOCKER_ARGS="-v $SCAB_CA_BUNDLE:$SCAB_CA_IN:ro -e SSL_CERT_FILE=$SCAB_CA_IN -e REQUESTS_CA_BUNDLE=$SCAB_CA_IN -e PIP_CERT=$SCAB_CA_IN -e CURL_CA_BUNDLE=$SCAB_CA_IN -e NODE_EXTRA_CA_CERTS=$SCAB_CA_IN -e GIT_SSL_CAINFO=$SCAB_CA_IN -e CARGO_HTTP_CAINFO=$SCAB_CA_IN -e BUNDLE_SSL_CA_CERT=$SCAB_CA_IN -e COMPOSER_CAFILE=$SCAB_CA_IN -e UV_NATIVE_TLS=1"
# Java(Maven, Gradle) 컨테이너 안에서 실행할 명령: 묶음의 인증서를 JDK truststore 사본에 넣고 JAVA_TOOL_OPTIONS 로 지정한다.
scab_ca_java_hint() {
  cat <<'JAVA'
cp "$JAVA_HOME/lib/security/cacerts" /tmp/scab-cacerts && chmod 600 /tmp/scab-cacerts
awk -v d=/tmp '/BEGIN CERT/{n++} {print > (d "/scab-ca-" n ".pem")}' /scab-ca/ca-bundle.pem
for f in /tmp/scab-ca-*.pem; do keytool -importcert -noprompt -keystore /tmp/scab-cacerts -storepass changeit -alias "$(basename "$f")" -file "$f" >/dev/null 2>&1 || true; done
export JAVA_TOOL_OPTIONS="-Djavax.net.ssl.trustStore=/tmp/scab-cacerts -Djavax.net.ssl.trustStorePassword=changeit ${JAVA_TOOL_OPTIONS:-}"
JAVA
}
