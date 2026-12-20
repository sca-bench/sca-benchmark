# Android fixture 정답 재도출용 빌드 이미지(truth/_lib/android-r8-retained.sh).
# BomLens docker/android/Dockerfile(Apache-2.0)에서 SDK 34 빌드에 필요한 단계만 옮겼다.
# Android SDK 구성 요소는 Android Software Development Kit License Agreement 의 적용을 받으므로 이미지를 배포하지 않는다.
# 빌드(저장소 루트에서): docker build -t scab-truth-android-sdk34 -f truth/_lib/android-sdk34.Dockerfile truth/_lib
# 선택: --build-arg CA_BASE64=<PEM 파일을 base64 한 줄로> 는 TLS 를 가로채는 프록시의 CA 를 더한다(검증은 끄지 않는다).
# 빌드 인자 값은 docker history 에 남는다. CA 인증서에는 개인 키가 없지만 조직을 알 수 있으므로, CA 를 넣어 만든 이미지는
# 배포하거나 공유하지 않는다.
FROM ghcr.io/cdxgen/cdxgen-temurin-java21:13.5.0@sha256:7c8d39f65c7e2c7a43692785ef50edbb5f6a1d4fd77b5aabae30e650c0ce4275

ARG ANDROID_API=34
ARG ANDROID_BUILD_TOOLS=34.0.0
ARG CMDLINE_TOOLS=11076708
ARG CA_BASE64=

USER root
ENV ANDROID_HOME=/opt/android-sdk
ENV ANDROID_SDK_ROOT=/opt/android-sdk

RUN (command -v unzip >/dev/null 2>&1 && command -v curl >/dev/null 2>&1) \
    || (apt-get update && apt-get install -y --no-install-recommends unzip curl ca-certificates && rm -rf /var/lib/apt/lists/*) \
    || (microdnf install -y unzip curl ca-certificates && microdnf clean all)

# CA 를 준 경우에만 시스템 묶음에 더한 사본을 만들고 curl 과 JDK 가 그것을 믿게 한다.
RUN if [ -n "$CA_BASE64" ]; then \
      set -e; \
      echo "$CA_BASE64" | base64 -d > /tmp/extra-ca.pem; \
      : > /etc/scab-ca-bundle.pem; \
      for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem; do \
        if [ -f "$f" ]; then cat "$f" > /etc/scab-ca-bundle.pem; break; fi; \
      done; \
      cat /tmp/extra-ca.pem >> /etc/scab-ca-bundle.pem; \
      cd /tmp; \
      csplit -s -z -f cc- extra-ca.pem '/-----BEGIN CERTIFICATE-----/' '{*}'; \
      for f in cc-*; do keytool -importcert -noprompt -trustcacerts -alias "scab-$f" -file "$f" -cacerts -storepass changeit >/dev/null 2>&1 || true; done; \
      rm -f extra-ca.pem cc-*; \
    fi

RUN if [ -f /etc/scab-ca-bundle.pem ]; then export CURL_CA_BUNDLE=/etc/scab-ca-bundle.pem; fi; \
    mkdir -p "$ANDROID_HOME/cmdline-tools" \
    && curl -sSL "https://dl.google.com/android/repository/commandlinetools-linux-${CMDLINE_TOOLS}_latest.zip" -o /tmp/cmd.zip \
    && unzip -q /tmp/cmd.zip -d "$ANDROID_HOME/cmdline-tools" \
    && mv "$ANDROID_HOME/cmdline-tools/cmdline-tools" "$ANDROID_HOME/cmdline-tools/latest" \
    && rm /tmp/cmd.zip
ENV PATH="${PATH}:/opt/android-sdk/cmdline-tools/latest/bin:/opt/android-sdk/platform-tools"

# 플랫폼이나 build-tools 가 설치되지 않으면 빌드를 실패시킨다(빈 이미지로 정답을 도출하지 않게).
RUN yes | sdkmanager --licenses >/dev/null 2>&1 || true; \
    sdkmanager "platform-tools" "platforms;android-${ANDROID_API}" "build-tools;${ANDROID_BUILD_TOOLS}" >/dev/null 2>&1 || true; \
    if [ ! -d "${ANDROID_HOME}/platforms/android-${ANDROID_API}" ] || [ ! -d "${ANDROID_HOME}/build-tools/${ANDROID_BUILD_TOOLS}" ]; then \
      echo "[build] ERROR: Android platform ${ANDROID_API} 또는 build-tools ${ANDROID_BUILD_TOOLS} 설치 실패"; \
      sdkmanager "platforms;android-${ANDROID_API}" "build-tools;${ANDROID_BUILD_TOOLS}" 2>&1 | tail -n 5; \
      exit 1; \
    fi

WORKDIR /app
