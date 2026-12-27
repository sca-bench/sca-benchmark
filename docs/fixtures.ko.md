# fixture 현황과 구축 계획

[English](fixtures.md) | 한국어

## 목적

벤치마크의 목적은 SCA 도구가 "배포물의 실제 구성"을 얼마나 정확히 내는지 재는 것이다. SBOM 의 쓰임(취약점 대응)이 "배포한 소프트웨어에 실제로 무엇이 들어있는가"를 요구하기 때문이다. 그 구성을 가장 정확히 아는 수단은 소스코드+빌드 스캔이고(완성된 이미지, 바이너리의 역분석은 시그니처 추측이라 부정확 — GuessBOM), 그래서 정답은 "빌드 타깃의 실제 빌드 결과"(실제로 링크, 설치되는 것, 플랫폼 조건부 미링크 등은 제외)로 큐레이션한다. 매니페스트만 읽어 선언 초집합을 내는 도구는 과포함으로 precision 이 낮아진다 — 이것이 목적(배포물 정확도) 기준의 정당한 평가다. 이미지, 바이너리 스캔 fixture 는 소스가 없을 때의 차선(역분석 능력)으로 보조 평가 항목이다.

fixture 는 도구가 갈리는 입력을 의도적으로 설계한다. lockfile 이 있으면 대부분 도구가 수렴해 비교가 덜 유의미하고, lockfile 이 없거나 빌드로만 전이가 풀리는 생태계(Gradle·Go 등)에서 빌드 이해 도구와 매니페스트 파서의 차이가 드러난다.

## 현재 fixture (54종)

| fixture | 생태계·입력 | lockfile | 측정하는 평가 항목 | 의의·발견 |
|---|---|---|---|---|
| node-lock | npm | 있음 | 컴포넌트 precision, 라이선스, 취약점 recall | 결정적 수렴의 대조 기준. lockfile 이 있으면 모든 생성기가 같은 결과로 모인다 |
| npm-nolock | npm | 없음 | 컴포넌트 검출 차이 | node-lock 의 통제 대조. lockfile 없이는 매니페스트 파서(syft, trivy, grype, dependency-check) 전부 0, osv-scanner 미지원, 설치·해석형(bomlens, cdxgen, ORT)만 전이까지 검출. 유의: 도구가 생성한 lockfile 잔여물이 남으면 파서 점수가 부풀려진다. 비공개 검증 대조로 오염을 발견해 재스캔으로 정정(2026-07-02) |
| py-pinned | Python(requirements) | 직접만 핀 | 전이 해석 | 전이 검출 3갈래 변별: 매니페스트만(4/11), 실제 설치·정적 해석(11/11) |
| py-range | Python(requirements) | 범위(>=) | 범위·전이 해석 | py-pinned 대조. 범위 하한 vs 설치 버전 — bomlens 이중 컴포넌트 이슈를 드러내 수정 유도 |
| java-maven | Maven | 없음(pom) | 전이 해석, 취약점 | 매니페스트 파서 대 빌드 분석. Log4Shell 취약점 포함 |
| gradle-nolock | Gradle | 없음 | 전이 검출 차이(최대 변별) | 빌드 의존이 강한 생태계. 빌드형(전이까지)·매니페스트(0)·미지원(osv)으로 갈린다. gradle wrapper 포함(일부 도구의 gradle 분석 요건) |
| gradle-lock | Gradle | 있음(lock) | 컴포넌트 수렴 | gradle-nolock 의 lock 대조. lock 이 있으면 빌드 의존 생태계도 도구가 수렴한다 |
| gradle-samename-subproject | Gradle(하위 프로젝트) | 없음 | 하위 프로젝트 의존성 해석 | 루트와 하위 프로젝트의 이름, group, version 이 같은 빌드. 정답은 :demo 의 runtimeClasspath(guava 와 전이 5개). 하위 프로젝트를 루트로 착각해 의존성을 요청하지 않는 도구는 0 이 된다 |
| gradle-distinct-subproject | Gradle(하위 프로젝트) | 없음 | 하위 프로젝트 의존성 해석(대조) | gradle-samename-subproject 의 대조. 루트 이름만 demo-root 로 다르고 나머지는 같아 정답도 같다. 두 fixture 의 차이는 이름이 같다는 조건 하나에서 나온다 |
| gradle-toolchain25 | Gradle(Java 25 툴체인) | 없음 | 툴체인 선언 빌드의 해석 | 실행 환경에 JDK 25 가 없으면 Gradle 의존성 해석 자체가 실패한다. 정답은 JDK 25 컨테이너의 runtimeClasspath(commons-lang3, guava 와 전이 5개) |
| gradle-wrapper-legacy | Gradle(6.9.4 wrapper, 툴체인 선언 없음) | 없음 | wrapper 버전에 맞는 JDK 선택 | Gradle 6.9.4 는 JDK 17 이상에서 settings.gradle 컴파일부터 실패한다(Unsupported class file major version 61). 정답은 JDK 11 컨테이너의 runtimeClasspath(okhttp, commons-csv 와 전이 8개). JDK 11 이 없으면 ./gradlew 해석이 실패한다 |
| maven-duplicate-dependency | Maven(중복 선언 POM) | 없음(pom) | 전이 해석 | 같은 의존성(junit, test)을 두 번 선언한 POM. Maven 3.10 은 거부하고 3.9 는 경고만 낸다. 정답은 Maven 3.9.16 의 runtime 의존성(guava 와 전이 5개). 해석에 실패하면 POM 의 직접 의존성(junit 포함)만 남는다 |
| maven-scope-mix | Maven war(compile, optional, provided, system, test 혼합) | 없음(pom) | scope, optional 의 배포물 반영 | 정답은 Maven 3.9.16 mvn package 로 만든 war 의 WEB-INF/lib 5개(logback-classic, gson 과 전이 3개). 직접 선언한 optional(xz)은 runtime 해석에는 나오지만 maven-war-plugin 이 패키징하지 않아 제외하고, system scope jar 도 war 에 없어 제외한다 |
| android-flavor | Android(Gradle+AGP, product flavor) | 없음 | 배포 변형 scope 변별 | AGP 8.5.2 + 플레이버 2종(free, paid). 플레이버가 있으면 배포 런타임 구성 이름이 freeReleaseRuntimeClasspath 로 바뀐다. 정답=알파벳순 첫 변형 free release APK 의 R8 후 4종(okhttp·gson 직접 + okio-jvm·kotlin-stdlib 전이). paid 전용 retrofit 은 free 정답에 없어 스코프 함정. 결과: lockfile 없이 정답을 찾는 도구는 BomLens, cdxgen, ORT 뿐이고, 무료 배포본 밖의 의존성 그래프를 얼마나 내는지에 따라 정밀도가 다르다(리더보드 참조). 배포 variant 로 스코핑하는 도구는 밖의 항목을 덜 낸다. android-app 대조로 "플레이버 유무"가 유일 변수 |
| android-app | Android(Gradle+AGP) | 없음 | R8 축소 후 배포물 구성 precision | AGP 8.5.2 + AndroidX(AAR). 정답=R8 축소 켠 release APK 에 실제 클래스를 남기는 31종(직접 3 + 전이 28). release APK 를 빌드해 R8 mapping.txt 와 각 아티팩트 클래스를 교집합해 도출(componentsComplete=true). 해석되나 R8 로 전부 잘린 14종(core-ktx·viewpager·drawerlayout·listenablefuture·kotlin-stdlib-jdk7/8 등)은 제외 → 과탐 함정. 결과: BomLens, cdxgen, ORT 는 정답을 모두 찾고 정밀도에서 갈린다(리더보드 참조). syft, trivy, dependency-check, osv-scanner, OSV-SCALIBR 는 lockfile 이 없어 재현율 0. 배포 런타임 classpath 로만 스코핑하는 도구는 R8 로 잘린 14종만 과탐한다. 라이선스는 31종 모두 Apache-2.0. gradle wrapper 포함(일부 도구의 gradle 분석 요건) |
| npm-vuln-transitive | npm(lock, 전이 취약 버전 고정) | 있음 | 전이 취약점 recall, precision | 직접 의존성 3개(loader-utils, make-dir, mkdirp)는 취약하지 않고, 전이 의존성 json5 1.0.1, minimist 1.2.5 와 0.0.8(중첩 설치), semver 6.3.0 에 적용 CVE 5건이 있다(vulnComplete). 개발 의존성 lodash 4.17.20 의 CVE 를 내면 배포물 밖 과탐 |
| npm-vuln-pinned | npm(lodash 고정) | 있음 | 취약점 precision, 컴포넌트 | 취약 버전 고정 + 적용 CVE 전수(vulnComplete), CVE 별 GHSA 별칭 큐레이션(OSV 교차). 과탐을 측정 — osv, grype, dependency-check(GHSA 별칭 인정) 1.0, trivy 와 bomlens 가 내는 NSWG-ECO-516 은 CVE-2020-8203 의 별칭으로 인정한다 |
| py-vuln-pinned | Python(requirements, requests 2.31.0 과 jinja2 3.1.2 고정) | 전이까지 == 고정(lockfile 역할) | 취약점 precision, 컴포넌트 | PyPI 생태계의 취약점 precision. 적용 CVE 8건 전수(vulnComplete, requests 3건, jinja2 5건), 전이 5개는 최신판이라 0건. 수정 버전 경계(urllib3 2.8.0 에서 고쳐진 세 건, requests 2.31.0 에서 고쳐진 CVE-2023-32681)와 다른 생태계의 같은 이름 패키지(idna)를 과탐 함정으로 둔다 |
| maven-vuln-pinned | Maven(commons-fileupload 1.4, httpclient 4.5.12 고정) | 없음(pom) | 취약점 precision, recall, 전이 해석 | 적용 CVE 5건 전수(vulnComplete). 두 건은 전이 commons-io 2.2 에 걸려 전이를 해석해야 찾는다. test scope junit 4.12 의 CVE-2020-15250 은 배포물에 없어 과탐 함정이다. 런타임 컴포넌트 6개 |
| maven-shaded-dependency | Maven(grpc-netty-shaded 1.70.0, Netty 를 relocation 해 내장한 라이브러리) | 없음(pom) | 의존성 안에 내장된 컴포넌트와 그 취약점 | 런타임 컴포넌트 16개에, grpc-netty-shaded JAR 이 패키지 이름을 바꿔 내장한 원본 17개(grpc-netty 1.70.0, Netty 4.1.110.Final 모듈 12개, netty-transport-native-epoll 네이티브 라이브러리, netty-tcnative 2.0.65.Final 의 클래스와 네이티브 라이브러리, netty-common 이 다시 내장한 jctools-core 3.1.0)를 원래 좌표로 더했다. 어떤 POM 에도 선언돼 있지 않아 의존성 해석만으로는 보이지 않는다. 내장 판은 클래스 2,772개(relocation 접두사를 되돌린 javap 출력)와 네이티브 라이브러리 7개(sha256)를 Maven Central 원본 JAR 과 대조해 확인했고, 앞뒤 판은 맞지 않는다. 적용 CVE 39건 전수(vulnComplete)이고 그중 38건이 내장 Netty 모듈에 걸린다. grpc-netty-shaded 만 내는 도구는 컴포넌트 16/33, CVE 2/39 가 최대다 |
| src-licenses | 소스 파일 | 해당 없음 | 파일 단위 라이선스 | 패키지 메타 라이선스가 아닌 실제 소스 파일 라이선스. scancode 전용 |
| license-mix | 소스 파일 | 해당 없음 | 파일 단위 라이선스(복합) | 복합·복사 라이선스가 섞인 소스. scancode·bomlens(deep-license)가 검출 |
| license-metadata-hard | Python(uv.lock, 12개 고정) | 있음 | 라이선스(메타데이터 판정) | 컴포넌트는 lockfile 로 고정하고 라이선스만 비교한다. License 필드가 비었거나(idna, urllib3, packaging) 비표준(requests "Apache 2.0", pyasn1 "BSD", chardet 버전 없는 "LGPL", python-dateutil "Dual License")이거나, LICENSE 파일과 다르거나(simplejson 메타데이터 MIT, LICENSE 는 MIT 또는 AFL-2.1), 예외 표현(clang Apache-2.0 WITH LLVM-exception)인 패키지와 이중 라이선스(packaging OR, python-dateutil AND)를 둔다. 정답은 wheel 의 LICENSE 본문 우선 |
| container-image | 컨테이너 이미지(apk) | sha256 해시 고정 | image 컴포넌트 | alpine:3.18 을 linux/amd64 플랫폼 전용 sha256 해시로 고정(멀티 아키텍처 목록 해시는 호스트마다 다른 arch 를 받아 재현성이 깨진다). syft, trivy, bomlens, osv-scanner, OSV-SCALIBR 는 15개를 모두 내고(cdxgen 은 정답 밖 항목도 낸다), grype 는 컴포넌트를 채점하지 않으며, 이미지를 받지 않는 ORT 와 dependency-check 는 0 으로 평균에 넣는다. 패치된 이미지라 컴포넌트 평가 항목만 |
| image-log4shell | 컨테이너 이미지(maven jar) | sha256 해시 고정 | image 취약점 precision | FROM scratch + log4j-core 2.14.1 로 OS CVE 0. 적용 CVE 7건(vulnComplete). 컴포넌트를 채점하는 도구는 모두 찾고, trivy, grype, osv-scanner, bomlens 는 CVE 를 모두 찾는다. 취약점 정밀도는 1 보다 낮다(리더보드 참조). |
| binary-busybox | 바이너리 ELF(busybox) | 해당 없음 | 바이너리 OSS 검출 | busybox.net 공식 static 릴리스(체크섬 고정). syft classifier·bomlens(내부 syft)가 검출(1.0). 시그니처/해시 기반 도구는 로컬 OSS 매칭 DB 유무로 갈린다 |
| binary-go | 바이너리 Mach-O(Go, darwin/arm64) | 해당 없음 | 바이너리 OSS 검출(buildinfo) | static Go 바이너리. syft·bomlens 가 buildinfo 로 모듈 정확 검출(cobra·pflag recall 1). 시그니처 매칭 방식은 직접 모듈만 잡고 전이(pflag)는 미검출하는 격차가 있다 |
| maven-uber-jar | 바이너리 JAR(Maven uber JAR, maven-shade-plugin 3.6.0, relocation 없음, 메타데이터 유지) | 해당 없음 | 합쳐진 JAR 안의 컴포넌트, 라이선스, 취약점 | 라이브러리 6개(직접 4, 전이 2)의 클래스를 담은 JAR 하나로, 라이브러리마다 META-INF/maven 의 pom.properties 가 남아 있다. 적용 CVE 3건 전수(vulnComplete): commons-text 1.9 의 CVE-2022-42889, commons-lang3 3.11 의 CVE-2025-48924, snakeyaml 1.33 의 CVE-2022-1471 이고, 취약 클래스가 JAR 에 있음을 확인했다. provided(javax.servlet-api), test(junit) 의존성은 프로젝트 pom.xml 에 선언으로만 남는다. 같은 디렉토리의 Maven 프로젝트에서 재현 가능하게 빌드했다(sha256 해시 기록). 라이브러리 4개는 라이선스를 JAR 에 없는 부모 POM 에만 적었다 |
| maven-uber-jar-bare | 바이너리 JAR(maven-uber-jar 의 JAR 에서 META-INF/maven 과 MANIFEST.MF 를 지운 것) | 해당 없음 | 메타데이터 없이 합쳐진 라이브러리 식별 | maven-uber-jar 와 변수 하나만 다르다. 메타데이터 항목 28개를 뺐고 나머지 1,061개 항목은 CRC-32 까지 같다. 정답은 같고, 클래스 파일 SHA-1 을 Maven Central 원본 JAR 과 대조해 확인했다(클래스 979개 중 978개 일치, 남은 1개는 애플리케이션 자신). Achilles 의 메타데이터를 지운 uber JAR 유형에 해당한다(related-work.ko.md) |
| maven-shade-relocated | 바이너리 JAR(Maven uber JAR, maven-shade-plugin 3.6.0, scab.shaded 아래로 relocation, 메타데이터 유지) | 해당 없음 | 패키지 이름이 바뀐 채 합쳐진 라이브러리와 취약점 | maven-uber-jar 와 앱, 의존성, 정답이 같고, org.apache.commons, org.yaml.snakeyaml, com.google.gson, org.slf4j 를 scab.shaded 아래로 옮겨 라이브러리 클래스 978개의 이름이 모두 바뀌었다(slf4j 로그 구현은 ServicesResourceTransformer 로 유지). META-INF/maven 의 pom.properties 는 shade 기본 동작대로 남는다. 적용 CVE 3건 전수(vulnComplete)이고 취약 클래스가 옮긴 이름으로 있음을 확인했다. relocation 이 상수 풀을 다시 써 클래스 바이트가 원본과 다르므로, 접두사를 되돌린 클래스마다 정규화한 javap 출력을 Maven Central 원본 JAR 과 대조해 확인했다(클래스 979개 중 978개 일치, 남은 1개는 애플리케이션 자신). 재현 가능하게 빌드했다(sha256 해시 기록). Achilles 의 재패키징한 uber JAR 유형에 해당한다(related-work.ko.md) |
| maven-patched-fork | 바이너리 JAR(Maven uber JAR, maven-shade-plugin 3.6.0, relocation 없음, 메타데이터 유지, commons-text 1.9 를 보안 수정을 백포트해 다시 빌드) | 해당 없음 | 수정이 들어간 취약 범위 버전의 과탐, 다시 컴파일한 라이브러리 식별 | maven-uber-jar 와 앱, 의존성, 컴포넌트 정답이 같고 commons-text 1.9 만 다르다. 공식 태그 rel/commons-text-1.9 의 소스(커밋과 압축 파일 sha256 고정)에 1.10.0 의 CVE-2022-42889 수정(커밋 b9b40b90, TEXT-225) 가운데 기본 보간기에서 dns, script, url 조회를 빼는 부분을 백포트해 Temurin 17 로 다시 빌드했고, 좌표와 버전(1.9), pom.properties 는 그대로다. 배포판의 백포트(image-debian-backport)와 같은 방식이다. 적용 CVE 2건 전수(vulnComplete): commons-lang3 3.11 의 CVE-2025-48924, snakeyaml 1.33 의 CVE-2022-1471. CVE-2022-42889 는 버전 범위에 들지만 수정이 들어 있어 과탐이다. 근거는 javap 대조(패치 없는 대조판과 바이트가 다른 클래스는 StringLookupFactory 하나, 그 안에서 addDefaultStringLookups 만 다름)와 실행 확인(createInterpolator 가 script, dns, url 을 치환하지 않음, Central 원본은 치환)이다. 다시 컴파일해 commons-text 클래스 135개 모두 Central 원본과 SHA-1 이 다르다. 재현 가능하게 빌드했다(sha256 해시 기록). Achilles 의 다시 컴파일한 포크 유형에서 버전을 바꾸지 않은 경우에 해당한다(related-work.ko.md) |
| firmware-busybox | 펌웨어(squashfs) | 해당 없음 | 펌웨어 unpacking | busybox 담은 squashfs. bomlens(FIRMWARE 모드 unblob, amd64 에뮬)는 unpack 해 1.0, syft 는 squashfs 파일시스템을 못 풀어 0. 펌웨어 unpacking 능력이 도구 결과가 갈리는 지점 |
| firmware-openwrt | 펌웨어(OpenWrt 25.12.6 x86/64 공식 rootfs, gzip 압축 squashfs) | 해당 없음 | 실제 배포 펌웨어 unpacking, 패키지 구성 | 공식 릴리스 이미지를 sha256sums 와 GPG 서명으로 검증해 그대로 두었다. 정답은 apk 설치 기록의 182개(kmod 71개 포함, rootfs 안에 .ko 가 실제로 있다). purl 은 pkg:openwrt/<이름>@<apk 버전>, firmware 매칭(name@version)이라 시그니처 도구의 상위 이름과 버전은 맞지 않아 recall 만 본다 |
| go-mod | Go(go.mod+go.sum) | linux/amd64 실제 빌드 | 배포물 구성 정확도 | 정답=실제 링크(cobra·pflag). mousetrap 은 windows 전용 전이라 linux 빌드에 미링크 → 제외(go list -deps 검증). 빌드 이해 cdxgen·bomlens 1.0(p1 r1), 매니페스트 파서 syft·osv·trivy 는 mousetrap 과포함 p0.667, dependency-check 는 빌드·테스트 전이까지 과포함(p 낮음), grype 는 컴포넌트를 채점하지 않는다(매처). 목적(배포물) 기준의 변별. golang v 접두와 purl 타입 별칭(go_package, github)은 normalize 가 흡수, 루트 모듈(scab-go-mod)은 rootPurls 로 매칭 제외. cdxgen 과 BomLens 1.14.4 이하는 `// indirect` 인 pflag 에 scope: optional 을 붙여 scopeMislabeled 가 1 이다(방법론의 scope 표시 절) |
| go-midsize | Go(실제 프로그램 glow v3.1.0, go.mod+go.sum) | linux/amd64 실제 빌드 | 중간 규모 재현율, 과포함 | 정답은 실행 파일에 코드가 남은 모듈 64개(직접 29, 전이 35)다. go list -deps 와 빌드 정보로 대조한 링크 모듈 68개에서 링커가 코드를 모두 지워 심볼 표(go tool nm)에 심볼이 없는 4개를 뺐고, 빌드 정보를 그대로 읽어 이 넷을 내면 과포함이다. go.sum 에 모듈 해시가 있는 미링크 모듈 19개(windows 전용 mousetrap, 테스트 의존성 testify, go-cmp, quicktest 등)와 go.mod 해시만 있는 항목을 내면 과탐이다. 라이선스는 모듈별 LICENSE 본문으로 판정(MIT 47, BSD-3-Clause 14, Apache-2.0 2, MIT AND Apache-2.0 1) |
| app-caddy | Go(실제 애플리케이션 Caddy v2.11.9, 커밋과 압축 파일 sha256 으로 고정한 원격 소스, go.mod+go.sum) | linux/amd64 실제 빌드 | 실제 규모(첫 실제 애플리케이션 fixture), 과포함, 복합 라이선스 | 정답은 ./cmd/caddy 실행 파일에 코드가 남은 모듈 155개(직접 53, 전이 102)다. go list -deps 와 빌드 정보는 159개이고, 이 가운데 링커가 코드를 모두 지운 4개(beorn7/perks, google/go-tspi, mattn/go-colorable, mattn/go-isatty, 심볼 없음)를 뺐다. 실행 파일 심볼 표로 따로 도출한 결과와 155개 모듈, 버전, 라이선스가 모두 일치했다. 링크되지 않는 go.mod 항목 8개(testify, x/tools, x/mod, protoc-gen-go-grpc, windows 전용 mousetrap 과 go-winio 등)나 모듈 그래프 595개를 내면 과탐이다. 27개 모듈이 Apache-2.0 AND BSD-3-Clause 다. 취약점은 2026-12-13 OSV 스냅샷의 모듈 단위 권고 12건(recall 만). 결과(2026-12 회차): 컴포넌트 F1 bomlens 0.987, osv-scanner, osv-scalibr, trivy 0.963, cdxgen 0.945, ort 0.939, syft 0.762(recall 1, precision 0.615), dependency-check 0.414. ORT 와 trivy 는 Go 모듈의 라이선스를 내지 않아 라이선스 일치율이 0 이다(ORT 는 선언 라이선스를 읽는 analyzer 만 실행하는데 go.mod 에는 선언 라이선스가 없다. tool-settings.ko.md 참조) |
| app-bookstack | PHP(Composer)+JavaScript 묶음(실제 애플리케이션 BookStack v26.12, 커밋과 압축 파일 sha256 으로 고정한 원격 소스, composer.lock+package-lock.json) | 있음 | 실제 규모, packages-dev 와 개발 의존성 과포함, 커밋된 묶음과 복사해 포함한 JavaScript | 정답은 운영 배포물(릴리스 소스 그대로에 composer install --no-dev)의 165개다. Composer 114개(packages, packages-dev 36개 제외), 커밋된 public/dist 묶음에 코드가 들어간 npm 40개(다시 빌드해 커밋된 묶음과 바이트 단위로 같음을 확인하고 esbuild 메타파일로 판정, 묶음에 코드가 없는 운영 의존성 codemirror, @codemirror/lint, @codemirror/search, crelt, argparse 5개 제외), 패키지 관리자 없이 복사해 포함한 TinyMCE 6.8.4 와 Lexical 0.17.1 사본 10개다. 소스 맵으로 따로 도출한 결과와 154개가 purl, scope, 라이선스까지 일치했고 Lexical 포함 여부는 반박 검토로 정했다. 취약점은 TinyMCE 의 XSS 권고 5건(recall 만). 결과: 컴포넌트 F1 syft, trivy, bomlens 0.951(묶음에 없는 운영 의존성 5개만 과탐, 복사한 11개는 놓침), dependency-check 0.715(v 로 시작하는 직접 의존성 11개의 버전을 v 없이 냄), ort 0.35, cdxgen 0.324, osv-scanner 0.318(packages-dev 와 개발 의존성 포함. ORT 는 범위 제외를 설정해야 이를 빼는데, 공개한 default 프로필은 이 설정을 넣지 않는다), osv-scalibr 0.098. grype 는 컴포넌트를 채점하지 않는다(취약한 패키지만 낸다). 라이선스 일치율은 비교된 154개에서 모두 1. TinyMCE 취약점은 dependency-check 만 5건 모두 찾았다 |
| app-bat | Rust(실제 애플리케이션 bat v0.27.0, 커밋과 압축 파일 sha256 으로 고정한 원격 소스, Cargo.toml+Cargo.lock) | linux/amd64 실제 빌드 | 실제 규모, Cargo.lock 을 읽어 생기는 과포함, 실행 파일에 코드가 없는 크레이트 | 정답은 릴리스 실행 파일에 코드가 남은 크레이트 142개(직접 29, 전이 113)다. Cargo.lock 의 299개 가운데 x86_64-unknown-linux-gnu 용으로 컴파일되어 링크되는 것은 189개다(cargo tree -e normal,no-proc-macro --target 과 실제 빌드의 대상용 산출물이 같다). 나머지 110개는 절차 매크로와 그 의존성 14개, build-dependencies 20개, dev-dependencies 18개, 다른 플랫폼 전용 40개(windows-sys, winapi 등), 기본 기능에서 꺼진 선택 의존성 18개다. 189개 가운데 실행 파일에 코드가 없는 47개는 app-caddy 와 같은 기준으로 뺐다(DWARF 컴파일 단위와 줄 표에 크레이트 디렉토리가 없음. macro_rules 확장 코드를 정의한 크레이트 위치로 기록하도록 -C collapse-macro-debuginfo=no 로 빌드). clap_builder, serde_core 를 다시 내보내는 clap 과 serde, 상수와 타입만 기여하는 libc, linux-raw-sys 등, LTO 가 모두 지운 gix-transport, rayon, heapless 등이다. 독립 도출(cargo-auditable, DWARF, v0 심볼, .rodata 경로)과 컴파일 크레이트 189개, 라이선스, scope, 권고가 일치했고, 코드 없는 크레이트 48개의 판정은 반박 검토가 정해 bitflags 2.13.2 를 되살렸다. 라이선스는 Cargo.toml 의 license 식이다(MIT OR Apache-2.0 101개, ansi_colours 는 LGPL-3.0-or-later). 취약점은 2026-12-13 까지의 OSV crates.io 권고 가운데 GHSA 식별자가 있는 1건(rustix GHSA-jh2m-fhpj-3vr7, recall 만). 결과(2026-12 회차): 컴포넌트 F1 trivy 0.671, ort 0.654, osv-scanner 0.648, syft 0.595, bomlens 0.544, cdxgen 0.530(모두 recall 1, Cargo.lock 그래프나 그 이상을 낸다). osv-scalibr, dependency-check, grype 는 크레이트를 찾지 못했다. 라이선스 일치는 cdxgen, bomlens, ort 가 1.0 이고 syft 와 trivy 는 크레이트 라이선스를 내지 않는다. rustix 권고는 osv-scanner 만 냈다(GHSA 의 별칭인 RUSTSEC-2026-0486 으로 낸다) |
| app-saleor | Python(실제 애플리케이션 Saleor 3.23.54, 커밋과 압축 파일 sha256 으로 고정한 원격 소스, pyproject.toml+uv.lock) | linux/amd64, Python 3.12 운영 설치 | 실제 규모, 개발 그룹 과포함, 라이선스 메타데이터 | 정답은 uv sync --frozen --no-dev 로 설치되는 배포판 151개(직접 77, 전이 74)다. uv.lock 236개 가운데 개발 그룹 83개(pytest, ruff, mypy 등)와 windows 전용 2개(python-magic-bin, colorama)는 배포물에 없다. 릴리스 도구용 package-lock.json 의 npm 228개(모두 dev)도 과탐이다. 원 저장소 Dockerfile 은 개발 그룹을 빼지 않지만 정답은 운영 실행에 필요한 --no-dev 집합이다. 원 저장소 Dockerfile 방식으로 이미지를 빌드해 site-packages 를 센 독립 도출과 151개가 모두 일치했다. 라이선스는 License-Expression 을 먼저, 모호하면 dist-info 의 라이선스 파일로 정했다(BSD 조항 수, LGPL 버전, python-dateutil AND, uvloop OR). 취약점은 2026-12-13 OSV 스냅샷의 6건(recall 만, Windows 전용 3건 제외). 결과: 컴포넌트 F1 trivy 0.993(windows 전용 2개만 과탐), bomlens 0.780(개발 그룹 포함), syft 0.689(개발 그룹과 GitHub Actions), osv-scanner 와 osv-scalibr 0.493, cdxgen 0.472(npm 개발 의존성까지), dependency-check 와 ort 0(uv.lock 의 Python 의존성을 내지 않음). 라이선스 일치 cdxgen 과 bomlens 0.98, syft 와 trivy 는 라이선스를 내지 않아 0. 취약점 recall trivy, bomlens, osv-scanner, grype 1 |
| go-reach-called | Go 소스(x/text v0.3.7) | linux/amd64 실제 빌드 | 도달성(VEX 판정) | 영향 함수(ParseAcceptLanguage)를 호출한다. 정답: CVE-2022-32149 affected, 빌드에 들어가지 않는 패키지(unicode/norm, secure/precis)의 두 CVE 는 not_affected. 근거는 go list -deps 와 바이너리 심볼 표 |
| go-reach-uncalled | Go 소스(x/text v0.3.7) | linux/amd64 실제 빌드 | 도달성(VEX 판정) | 같은 모듈을 쓰되 영향 함수를 호출하지 않는다. 세 CVE 모두 not_affected. called 와 짝으로 "호출 여부"가 유일한 변수 |
| go-reach-called-bin, go-reach-uncalled-bin | Go 바이너리(위 두 소스를 linux/amd64 로 빌드) | 해당 없음 | 도달성(VEX 판정) | 소스가 없을 때 바이너리의 심볼과 링크된 패키지로 판정하는지 |
| go-vuln-subpackage | Go 소스(pgx/v5 v5.5.1 의 pgconn 만 import) | linux/amd64 실제 빌드 | 취약점 precision, 도달성 | 적용 권고 5건 전수(vulnComplete). CVE 별칭이 없는 GHSA-fqpg-rq76-99pq(GO-2024-2567, pgconn)를 GHSA, GO 식별자로 잇는지와, 같은 모듈의 하위 패키지별 권고를 구분하는지 본다. 링크되는 pgconn 의 두 건은 affected, 영향 함수가 없는 pgproto3 두 건과 빌드에 없는 internal/sanitize 한 건은 not_affected |
| aibom-model-files | AI 모델 파일 6종(GGUF, safetensors, ONNX, pickle 2, PyTorch) | 해당 없음 | AIBOM(모델 검출, 형식, 위험 직렬화) | 표준 라이브러리로 만든 작은 파일. 위험 직렬화 2개(builtins.eval)와 안전한 pickle 1개로 형식 단위 판정과 내용 단위 판정을 가른다 |
| npm-nonshipped | npm(lock) + examples/, test/ 하위 패키지 | 있음 | 배포물 구성 precision | 운영 의존성 debug, ms 만 정답. 개발 의존성과 예제, 테스트 매니페스트의 의존성(is-number, left-pad, kind-of)을 담으면 과탐 |
| bun-lock | Bun(bun.lock) | 있음 | 새 lockfile 형식 | 텍스트 lockfile 을 읽는지. 개발 의존성 제외 |
| pnpm-workspace | pnpm 워크스페이스(pnpm-lock.yaml v9) | 있음 | 워크스페이스, 개발 의존성 구분 | 워크스페이스 패키지 둘의 운영 의존성. 루트 개발 의존성 제외 |
| uv-lock | Python(uv.lock) | 있음 | 새 lockfile 형식, 의존성 그룹 | dev 그룹 제외 |
| php-nolock | PHP(composer.json) | 없음 | lockfile 없는 해석 | 정답은 컨테이너에서 composer 로 해석. require-dev 제외 |
| ruby-nolock | Ruby(Gemfile) | 없음 | lockfile 없는 해석 | 정답은 컨테이너에서 bundle lock 으로 해석. development, test 그룹 제외 |
| image-debian-backport | 컨테이너 이미지(dpkg) | sha256 해시 고정 | image 취약점 백포트 변별 | distroless base-debian12 의 2025-12-23 자 이미지(linux/amd64 전용). 정답 CVE 82건: 이후 리비전에서 고쳐진 것(대응은 Debian 백포트 리비전)과 수정판이 없는 것. trivy, grype, bomlens, osv-scanner 는 모두 찾으며(distro 보안 DB. bomlens 는 벤치마크 이슈 보고로 두 결함이 수정된 뒤 도달) 정밀도는 1 보다 약간 낮다(리더보드 참조) |
| rust-cargo | Rust(Cargo.toml only) | 없음(lockfile-less) | lockfile-less 변별 | Cargo.lock 없이. cdxgen(Cargo.toml 파싱), bomlens(cargo build 해석), ORT 만 crate 를 모두 검출하고, syft, trivy, osv-scanner, OSV-SCALIBR, dependency-check 는 Cargo.lock 이 있어야 해서 0. lockfile-less 에서 검출 방식 차이가 극명 |
| cpp-conan | C/C++(Conan 2 conanfile.txt, 정적 링크) | 없음 | 전이 해석, 빌드 도구 제외 | requires 3개(fmt, libpng, bzip2)를 고정하고 conan.lock 은 두지 않았다. 정답은 linux/amd64 로 실제 빌드한 실행 파일에 링크된 4개(직접 3개와 libpng 의 전이 zlib). zlib 은 recipe 의 버전 범위로 해석돼 이름만 비교한다. tool_requires 의 ninja 는 빌드에만 쓰여 정답에서 빠지므로 conanfile.txt 를 그대로 읽어 내면 과탐이다 |

## 실제 애플리케이션 fixture (원격 소스)

지금 fixture 는 대부분 목적에 맞춰 만든 작은 프로젝트이고, 절반 가까이는 정답 컴포넌트가 1~3개라 하나만 놓쳐도 평균이 크게 움직인다. 실제 애플리케이션 트랙은 런타임 컴포넌트가 수백 개인 실제 오픈소스 애플리케이션을 더한다. 앞으로 종합 순위는 이 트랙의 fixture 로 계산하고, 작은 fixture 는 점수의 원인을 설명하는 진단용으로 남길 계획이다.

이 트랙의 fixture 코드는 저장소에 두지 않는다. `expected/<name>.json` 의 `input.git` 에 저장소 주소(`url`), 40자리 커밋(`commit`), 그 커밋의 GitHub 압축 파일 sha256(`archiveSha256`)과 선택 항목 `subdir` 를 적어 고정한다. 이미지 fixture 가 `ref` 를 sha256 해시로 고정하는 것과 같다. 러너는 스캔 전에 `https://codeload.github.com/<owner>/<repo>/tar.gz/<commit>` 을 저장소 밖 캐시(`$SCAB_FIXTURE_CACHE`, 기본 `~/.cache/scab-fixtures`)에 받아 sha256 을 대조하고, 새로 푼 사본의 경로를 저장소 안 fixture 와 똑같이 모든 어댑터에 넘긴다. 해시가 다르면 실행을 멈춘다. `fixtures/<name>/` 에는 출처, 커밋, 라이선스를 적은 README 만 두고, `npx tsx runner/cli.ts fixture-path <name>` 이 검증한 사본의 경로를 출력한다(재도출 스크립트가 이것을 쓴다). 현실성이 목적이므로 lockfile 은 원 저장소 상태 그대로 둔다. 후보 목록은 `docs/roadmap-fixtures.md` 에 있다.

실제 애플리케이션 fixture 는 `input.git.swh` 에 Software Heritage 식별자(SWHID)도 적는다(2027 회차부터). GitHub 저장소가 지워지거나 기록이 바뀌어도 같은 소스를 찾을 수 있게 하기 위해서다. git 커밋의 `swh:1:rev:<커밋>` 은 커밋 해시를 그대로 쓰고, `swh:1:dir:<트리>` 는 그 커밋의 최상위 트리 해시다(`git rev-parse <커밋>^{tree}` 와 같은 값). `archived` 와 `checked` 는 그 날짜에 Software Heritage API(`https://archive.softwareheritage.org/api/1/revision/<커밋>/`)가 그 리비전을 돌려줬는지를 적는다. 채점에는 영향이 없다.

| fixture | 커밋(`swh:1:rev:`) | 트리(`swh:1:dir:`) | 2026-12-14 보관 여부 |
|---|---|---|---|
| app-caddy | 0d98caea58f794f88e709b1bef2880996a471bca | 5af0329527ad6aadebc48e02953d8385fa428b78 | 보관됨 |
| app-bat | a1a7917e6bdceb8ba0563254b339935df914c9db | 6a09bc1d60731bdc50c270ec48f831d11e4c5d0a | 보관됨 |
| app-bookstack | ff375a7a05f8699b97c7d0013b6148bf9a8453ad | 9c138bf0106a50d39e35220c09d8558d92f92786 | 보관 안 됨(저장소의 마지막 방문 2026-12-01) |
| app-saleor | 1353a8ef2334c2e62d10fe0396e9147f1e34a8bb | f3eb03db8e97826fc376d22ad3d494eefc592454 | 보관 안 됨(저장소의 마지막 방문 2026-11-13) |

GitHub 에 소스가 없어졌을 때 보관본을 받으려면 브라우저로 `https://archive.softwareheritage.org/swh:1:rev:<커밋>` 을 열거나, vault API 로 트리의 압축 파일을 요청한다. `POST https://archive.softwareheritage.org/api/1/vault/flat/swh:1:dir:<트리>/` 를 보낸 뒤 같은 주소에 `GET` 을 보내 `status` 가 `done` 이 되면 `fetch_url` 에서 받는다. 이 압축 파일은 커밋의 GitHub 압축 파일과 파일은 같지만 묶는 방식이 달라 sha256 이 `archiveSha256` 과 다르다. 쓰려면 푼 트리를 fixture 캐시에 두고 트리 해시로 대조한다(예: 빈 git 저장소에 커밋한 뒤 `git rev-parse HEAD^{tree}` 를 `swh:1:dir` 값과 비교).

아직 보관되지 않은 커밋은 다음 회차 시작 때 다시 확인한다. Software Heritage 는 많이 쓰이는 GitHub 저장소를 주기적으로 방문한다. 그때도 없으면 계정 없이 "Save Code Now" 로 보관을 요청할 수 있다(<https://archive.softwareheritage.org/save/> 의 양식, 또는 `POST https://archive.softwareheritage.org/api/1/origin/save/git/url/<저장소 주소>/`). 위 식별자는 git 객체에서 계산한 값이라 보관 뒤에도 그대로 쓸 수 있다. 아직 요청을 보내지는 않았다.

## 평가 항목별 fixture 현황

| 평가 항목 | 상태 | 비고 |
|---|---|---|
| 컴포넌트 recall(직접) | 충분 | 여러 fixture |
| 컴포넌트 precision(과탐) | 부분 | componentsComplete fixture(node-lock, npm-nolock, gradle-nolock, npm-vuln-pinned, android-app — R8 축소로 잘린 전이를 과탐 함정으로) |
| 전이 검출 방식 차이 | 충분 | py-pinned, gradle-nolock, npm-nolock |
| 라이선스(패키지 메타) | 부분 | 직접 의존성만, 전이는 제외 |
| 라이선스(파일 단위) | 부분 | src-licenses·license-mix |
| 취약점 recall | 충분 | 모든 취약점 fixture |
| 취약점 precision(과탐) | 확보 | npm-vuln-pinned(매니페스트 입력)·image-log4shell(image 입력), go-vuln-subpackage(Go 소스, CVE 없는 권고와 하위 패키지 권고). 도구 DB 동결이 선결(아래) |
| image 입력 취약점 | 확보 | image-log4shell(Log4Shell) |
| lockfile 유/무 대조 | npm, Gradle | node-lock 과 npm-nolock, gradle-lock 과 gradle-nolock |
| 빌드 의존 생태계 | 확보 | Maven, Gradle, Android |
| 라이선스 정확성 전용 | 부분 | 파일 단위는 src-licenses, license-mix. 패키지 메타데이터 라이선스 난제 fixture 는 2026-12 회차에 보강 |
| 복사해 포함한 의존성 코드 | 없음 | 소스에 직접 복사된 외부 코드 검출 평가 항목 부재 |
| 바이너리·펌웨어 | 확보 | binary-busybox(classifier), binary-go(buildinfo), maven-uber-jar, maven-uber-jar-bare, maven-shade-relocated, maven-patched-fork(메타데이터 유무, relocation, 수정을 백포트한 다시 빌드로 나눈 Java uber JAR), firmware-busybox(squashfs 풀기). syft, bomlens 검출. 합친 JAR fixture 는 trivy, grype, OSV-SCALIBR, osv-scanner, dependency-check, cdxgen 도 실행한다 |

## 완료된 로드맵 (이전 계획 → 반영)

- Gradle lockfile 대조쌍 → **gradle-lock** (gradle-nolock 의 lock 짝).
- 라이선스 전용 fixture → **license-mix** (복합·복사 라이선스).
- Python 범위 의존성 → **py-range** (범위 하한 vs 설치 버전, bomlens 이슈 유도).
- 컨테이너 이미지 → **container-image**(컴포넌트)·**image-log4shell**(취약점 precision).
- 바이너리 → **binary-busybox**(classifier 검출)·**binary-go**(Go buildinfo 검출). bomlens 어댑터에 binary 모드, score 에 바이너리 name-key 매칭(도구별 purl type 차이 흡수)을 추가.

## 앞으로 구축할 fixture (우선순위)

1. **Go, Rust** — 생태계 다양화. Go 는 go.sum 이 결정적이라 우선순위가 낮고, Rust 는 라이브러리 관례상 lockfile 이 없는 경우가 흔하다.
2. **바이너리, 펌웨어** — 소스와 매니페스트가 없는 입력. 바이너리 분석을 지원하는 도구의 binary 평가 항목. ELF, APK.
3. **복사해 포함한 의존성 코드** — 소스에 직접 복사돼 들어온 외부 코드를 검출하는 평가 항목. 매니페스트·lockfile·파일 라이선스 도구가 못 다룬다. scanoss(무료 key 제약 있음) 같은 스니펫 매칭 도구와 한 세트로 도입한다. 공개 OSS 생태계가 얇아 후순위.
4. **취약 이미지 확장** — image-log4shell 은 앱 계층(jar) 취약점이다. OS 패키지 취약(백포트 vs upstream 을 정답으로) 이미지로 확장하면 distro 보안 DB 차이(trivy vs grype)를 채점할 수 있다.

## 플랫폼·입력 타입 다양화 (별도 단계)

현재 fixture 는 대부분 소스 + 매니페스트이고, 일부는 컨테이너 이미지, 바이너리, 펌웨어, AI 모델 파일이다. 실무 대상은 더 넓고, 입력 타입에 따라 도구 지원 편차가 크다. 매니페스트 기반 핵심 평가 항목을 안정시킨 뒤 비용 낮은 것부터 단계적으로 연다.

| 추가 | 새 생태계 | 새 입력 타입 | 비용 |
|---|---|---|---|
| 컨테이너 이미지 | deb·rpm·apk | image | 낮음(syft·trivy·grype 지원 넓음) |
| 바이너리 | — | ELF·APK·IPA | 중간(매니페스트 없는 입력) |
| Android | (Gradle 재사용) + AAR | APK 바이너리·native .so | 중간 — 소스 fixture(android-app) 승격 완료. release APK 빌드로 R8 축소 후 잔존 31종을 정답화(componentsComplete). 다음은 native .so(ABI별)와 APK 바이너리 |
| Linux C/C++ | conan·vcpkg 또는 복사해 포함한 의존성 코드 | ELF | 중간(매니페스트 약함, 복사 코드 평가 항목과 연결) |
| iOS | CocoaPods·SPM·Carthage | IPA | 높음(macOS·Xcode 빌드 환경, 도구 지원 얇음) |

진입 순서: 컨테이너 이미지 → 바이너리(ELF·APK) → Android 소스 → Linux C/C++ → iOS. iOS 는 빌드 환경 제약이 커 마지막이다. 입력 타입이 늘면 도구 지원 편차가 커져 변별력은 높아지나, 빌드 환경과 정답 큐레이션 비용도 함께 커진다.

## 선결 과제

- **취약점 DB 스냅샷 동결**: npm-vuln-pinned 같은 vulnComplete fixture 의 precision 은 도구 취약점 DB 를 같은 시점으로 동결하지 않으면 흔들린다(동결 이후 추가된 CVE 가 정답과 어긋남). `vuln-db refresh` 로 네 도구 DB 를 함께 동결한 뒤에야 precision 이 안정된다. 새 취약점 fixture 를 늘리기 전에 이 토대를 먼저 확보한다.

## 다음 회차까지 보류하는 fixture

새 fixture 는 다음 회차의 도구 버전이 고정될 때까지 공개하지 않는다([GOVERNANCE](../GOVERNANCE.ko.md)). 그때까지는 `expected/next/`, `fixtures/next/`, `truth/next/` 에 둔다. 공개 저장소로 옮길 때 이 폴더들은 빠지고, 점수, 리더보드 화면, fixture 개수, 감사표 어디에도 들지 않는다. `npx tsx runner/cli.ts run --next` 로 재며 결과는 git 에서 제외한 `results/next/` 에 쓴다. 형식 점검과 `truth-check` 는 이 폴더에도 돈다. 회차를 시작할 때 `npx tsx runner/cli.ts next promote [name...]` 로 본 위치에 옮기며, 변경은 커밋하지 않고 색인에만 둔다.

## 설계 원칙

- 평가 항목마다 변수를 하나씩 고정한다. lockfile 유무, 생태계, 취약 버전을 한 번에 하나만 바꿔 도구 차이를 분리한다.
- 정답은 도구 출력이 아니라 실제 빌드, 설치 결과에서 도출한다. 취약점 precision 은 그 버전의 적용 CVE 를 전수로 담을 때만(vulnComplete) 채점한다.
- 도구 출처 의존을 함께 본다. 같은 엔진을 쓰는 도구(bomlens→Trivy, grype→syft 내장)의 일치는 독립 검증이 아니다(방법론 문서 참조).
