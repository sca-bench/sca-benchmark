# BomLens 이슈 보고: Maven 프로젝트에서 test/provided scope 의존성이 앱 컴포넌트로 과탐됨

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀

> 상태: 해결, 리더보드 반영 완료. BomLens 팀이 커밋 6581e98(fix(scanner): scope Maven projects to the deployable runtime classpath)로 수정했다. Android(release runtime classpath), npm(production set)과 같은 배포 scope 후처리를 Maven 에도 추가한 방식이다. 벤치마크 팀이 릴리스 소스(BomLens v1.6.0-25-g6581e98)로 재현 검증해 java-maven 에서 precision 0.591 → 1.0(검출 22 → 13, 과탐 9개 전부 제거, recall 1.0 유지)을 얻었고, `mvn dependency:list -DincludeScope=runtime` 배포 폐포 13개와 완전히 일치함을 확인해 공개 리더보드에 반영했다.

## 요약

BomLens 가 Maven 프로젝트를 스캔하면, 배포물(runtime 클래스패스)에 들어가지 않는 test scope(junit)와 provided scope(lombok) 의존성을 앱 컴포넌트로 포함한다. 의존성 4개(직접)짜리 최소 Maven 앱에서 22개를 내고, 그중 9개가 배포물 기준 과탐이다(precision 0.591).

이것은 이미 해결된 Android 과탐(빌드·테스트 도구체인을 APK 구성으로 오포함)과 같은 성격이다. BomLens 는 Android 에서 배포 release runtime classpath 를 직접 해석해 cdxgen 의 전체 BOM 을 그 집합으로 후처리 필터링해 해결했고(`docker/lib/build-prep.sh` 의 Gradle/Android 절, ANDROID_RELEASE_SET), npm 에서도 production 의존성 집합으로 같은 후처리를 한다(NODE_PROD_SET). Maven 절에는 이 후처리가 없어, cdxgen 이 낸 test/provided 를 그대로 담는다.

recall 은 1.0 으로 배포 의존성(전이 포함)을 모두 찾는다. 문제는 precision 이다.

## 증상 (component 축, sca-benchmark java-maven fixture)

입력: pom.xml 에 compile 4개(log4j-core, guava, jackson-databind, commons-lang3), test 1개(junit-jupiter), provided 1개(lombok) 선언. 정답은 runtime 클래스패스(compile/runtime scope)의 배포 폐포 13개다.

| fixture | 입력 | BomLens 검출/과탐 | precision | recall |
|---|---|---|---|---|
| java-maven | Maven(pom.xml) | 22 / 9 | 0.591 | 1.0 |

과탐 9개는 전부 배포물에 안 들어가는 scope 다:
- test scope(junit 트리 8개): junit-jupiter, junit-jupiter-api, junit-jupiter-params, junit-jupiter-engine, junit-platform-commons, junit-platform-engine, opentest4j, apiguardian-api
- provided scope 1개: lombok

배포 JAR 은 이들을 링크하지 않는다(test 는 테스트 실행 전용, provided 는 컴파일 시점만이고 런타임 환경이 제공).

## 원인

`docker/lib/build-prep.sh` 의 Maven 절은 "cdxgen 이 maven 을 직접 호출해 전이 그래프를 만든다"고 보고 별도 처리를 하지 않는다. 그런데 cdxgen 은 Maven 의존성을 scope 구분 없이 전부 담아, test/provided 까지 SBOM 에 넣는다. 같은 도구가 Android(모든 Gradle configuration 포함)와 npm(devDependencies 포함)에서 일으키던 과포함과 동일한 문제이며, BomLens 는 그 둘을 이미 배포 scope 후처리로 해결해 두었다.

참고로 cdxgen 의 `--required-only` 옵션은 이 문제의 해법이 아니다 — 벤치마크 측정에서 Go(전이 pflag 누락), Gradle/Android(직접 의존성 appcompat/okhttp/gson 까지 누락)로 재현이 붕괴한다. BomLens 의 npm 절 주석도 같은 결론("--required-only drops the transitive graph")을 이미 적어 두었다. 따라서 옵션이 아니라 Android/npm 과 같은 "배포 집합 독립 해석 후 후처리 필터"가 맞는 방향이다.

## 재현

최소 Maven 앱으로 재현된다.

```xml
<!-- pom.xml -->
<dependencies>
  <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
  <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>33.3.1-jre</version></dependency>
  <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.18.2</version></dependency>
  <dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.17.0</version></dependency>
  <dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId><version>5.11.3</version><scope>test</scope></dependency>
  <dependency><groupId>org.projectlombok</groupId><artifactId>lombok</artifactId><version>1.18.34</version><scope>provided</scope></dependency>
</dependencies>
```

BomLens 로 스캔하면 BOM 에 junit 트리 8개와 lombok 이 남는다. 배포 폐포는 `mvn dependency:list -DincludeScope=runtime` 로 확인한 13개다(test/provided 제외). 이 fixture(java-maven)를 그대로 전달할 수 있다.

## 요청

Android(release runtime classpath)와 npm(production set)에 이미 있는 배포 scope 후처리를 Maven 에도 추가해 달라. 배포 집합은 `mvn dependency:list -DincludeScope=runtime`(또는 dependency:tree 의 compile/runtime scope)으로 사본에서 독립 해석해 cdxgen 의 BOM 을 그 집합으로 필터링하면 된다. Android/npm 필터와 같은 구조이고, 못 구하면 필터를 끄는 폴백(재현 후퇴 방지)도 그대로 두면 된다. 수정 후 java-maven fixture 로 재검증받고 싶다.
