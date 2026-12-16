# image-log4shell fixture 이미지. OS 계층 없이 Maven Central 의 log4j-core 2.14.1 jar 하나만 담는다.
# jar 는 sha256 으로 고정해 받으므로 플랫폼(linux/amd64, linux/arm64)과 무관하게 내용이 같다.
FROM scratch
ADD --checksum=sha256:ade7402a70667a727635d5c4c29495f4ff96f061f12539763f6f123973b465b0 \
    https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar \
    /app/log4j-core-2.14.1.jar
