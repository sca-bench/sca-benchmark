// 의존성은 하위 프로젝트 demo 에만 선언한다(배포물은 이 프로젝트의 jar 와 런타임 클래스패스).
plugins {
    java
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("com.google.guava:guava:33.0.0-jre")
}
