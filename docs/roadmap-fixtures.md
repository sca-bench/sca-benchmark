# fixture 추가 로드맵

현재 fixture 목록과 각 fixture 의 의의는 `docs/fixtures.md`, 추가 순서와 선행 조건, 수용 기준은 `docs/fixture-quality-plan.md` 를 본다. 이 문서는 추가할 후보와 각 후보의 설계만 다룬다.

방침은 그대로다. 평가 항목마다 변수를 하나씩 고정하고, 도구가 갈리는 입력을 고르되 현실에서 흔한 경우를 참고한다. 새 유형을 추가할 때는 같은 유형의 비공개 검증 fixture 를 하나 함께 만든다.

## 후보

순서는 `docs/fixture-quality-plan.md` 5단계와 같다.

### 1. 취약점 정답이 완전한 소스 fixture

측정하는 평가 항목은 취약점 precision 이다. 지금 정답이 완전한 fixture 는 4종(npm-vuln-pinned, go-vuln-subpackage, image-log4shell, image-debian-backport)이고, 소스 입력은 npm 과 Go 뿐이다. 나머지 취약점 fixture 는 CVE 1개로 recall 만 보며, java-maven 과 node-lock 은 모든 도구가 1.00 이라 변별하지 못한다.

생태계마다 하나씩, 오탐을 유도하는 사례를 넣는다. 컴포넌트 평가 항목과 섞이지 않도록 lockfile 이나 고정 버전으로 컴포넌트를 고정하고 취약점만 변수로 둔다.

- Maven: 취약 버전 의존성 하나와, 다른 권고의 수정 버전과 정확히 같은 버전을 쓰는 의존성 하나를 함께 둔다. 수정 버전을 취약하다고 보고하는 도구를 가려낸다.
- npm: 권고의 영향 범위 경계 바로 바깥 버전과, 철회된(withdrawn) 권고가 걸린 버전을 둔다. 철회된 권고를 보고하면 오탐으로 채점한다.
- Python: 패키지 이름 정규화(대소문자, 하이픈과 밑줄)와 버전 표기 정규화(1.0 과 1.0.0)가 매칭에 영향을 주는 사례를 둔다.

정답은 OSV, NVD, GHSA 를 전수 조회해 회차 DB 스냅샷 기준으로 큐레이션하고 `vulnComplete=true` 로 둔다. 선행 조건은 없다.

### 2. 라이선스 난제 fixture

측정하는 평가 항목은 라이선스 정확성이다. 지금 라이선스 점수는 대부분 1.00 아니면 0.00 이고, 0.00 은 주로 라이선스를 출력하지 않는 도구다. 컴포넌트는 lockfile 로 고정하고 라이선스만 변수로 둔다.

- 이중 라이선스(예: MIT OR Apache-2.0)를 선언한 패키지
- 버전 사이에 라이선스가 바뀐 패키지의, 바뀌기 전 버전
- 패키지 메타의 선언 라이선스와 동봉된 LICENSE 파일이 다른 패키지
- 라이선스 메타가 없는 패키지(정답은 NOASSERTION)

선행 조건은 라이선스를 출력하지 않는 도구의 "해당 없음" 처리다(`docs/fixture-quality-plan.md` 3단계). 이것이 정해지지 않으면 난제를 넣어도 출력 여부만 다시 재게 된다.

### 3. 중간 규모 실제 프로젝트

측정하는 평가 항목은 실제 규모에서의 컴포넌트 recall, precision 이다. 지금 정답 컴포넌트가 3개 이하인 fixture 가 23종이고, 가장 큰 android-app 도 31개다.

주요 생태계(npm, Python, Maven 또는 Gradle, Go)마다 실제 오픈소스 프로젝트 하나를 특정 커밋으로 고정한다. 프로젝트 선정 기준은 다음과 같다.

- 전이 의존성을 포함해 컴포넌트가 100~500개 정도다.
- 고정된 컨테이너에서 빌드가 재현된다.
- 라이선스상 fixture 로 저장소에 포함할 수 있다.
- 실무에서 흔한 구조(다중 모듈, 운영과 개발 의존성 구분)를 갖는다.

정답은 실제 빌드 산출물에서 재도출 스크립트로 초안을 뽑고, 사람은 도구 출력과 어긋나는 항목만 검토한다. 선행 조건은 큰 fixture 의 정답 절차(2단계)와 집계 기준(3단계)이다.

#### 실제 애플리케이션 트랙(원격 소스)

2026-12 에 이 후보를 "실제 애플리케이션 트랙"으로 시작했다. 위 기준 가운데 "저장소에 포함할 수 있다"는 원격 소스 fixture 로 바꿨다. 코드는 저장소에 두지 않고 `expected/<name>.json` 의 `input.git` 에 저장소 주소, 커밋, GitHub 압축 파일의 sha256 을 적으면, 러너가 받아 해시를 대조한 사본을 도구에 넘긴다(`docs/fixtures.md` 의 해당 절). 현실성이 목적이므로 lockfile 은 원 저장소 상태 그대로 두고, 애플리케이션(라이브러리가 아님), 허용형 라이선스, 최근 6개월 안의 활동, 런타임 컴포넌트 50~500개, 고정 컨테이너에서 15분 안의 빌드를 조건으로 삼는다. 앞으로 종합 순위는 이 트랙으로 계산하고 작은 fixture 는 진단용으로 남길 계획이다.

첫 시범 fixture 는 app-caddy(Caddy v2.11.9, Go)다. 배포물 모듈 155개를 go list -deps, 빌드 정보, 실행 파일 심볼 표로 도출했고, 정답을 보지 않은 에이전트가 심볼 표 방법으로 따로 도출해 대조했다. 두 번째는 app-bat(bat v0.27.0, Rust)다. 대상용으로 컴파일되는 크레이트 189개를 cargo tree 와 실제 빌드 산출물로 대조하고, 실행 파일 DWARF 에 코드가 남지 않은 47개를 같은 기준으로 빼 142개로 정했다. 세 번째는 app-saleor(Saleor 3.23.54, Python uv)다. uv sync --frozen --no-dev 로 설치한 배포판 151개를 uv export 의 환경 표지 평가와 대조했고, 정답을 보지 않은 에이전트가 원 저장소 Dockerfile 방식으로 이미지를 빌드해 site-packages 를 세는 방법으로 따로 도출해 151개가 모두 일치했다.

후보는 아래와 같다. 커밋은 2026-12-14 에 확인한 최신 정식 릴리스 태그(릴리스가 없으면 기본 브랜치 최신 커밋)다. 컴포넌트 수는 lockfile 이나 매니페스트에서 개발 의존성을 빼고 센 추정치이고, 빌드해 확인한 것은 app-caddy, BookStack, app-bat, saleor 다.

| 후보 | 생태계 | 제안 커밋 | lockfile | 빌드 명령 | 예상 컴포넌트 | 시험이 되는 이유 |
|---|---|---|---|---|---|---|
| caddyserver/caddy (Apache-2.0, 시범 완료) | Go | v2.11.9, 0d98caea58f794f88e709b1bef2880996a471bca | 있음(go.sum) | `go build ./cmd/caddy` (linux/amd64, CGO_ENABLED=0) | 155(실측, 모듈 그래프 595) | go.mod 167줄 가운데 테스트, 개발 도구, windows 전용 8개와 링커가 지운 4개가 배포물에 없다. 복합 라이선스(Apache-2.0 AND BSD-3-Clause) 모듈이 27개다 |
| cli/cli (MIT) | Go | v2.107.0, 402901daf95f1035868ff9b3ca73ed4e5a9c9e5c | 있음(go.sum) | `go build ./cmd/gh` | 120~160(go.mod require 169줄) | Caddy 와 같은 생태계의 두 번째 표본. go.mod 를 그대로 내는 도구와 링크 결과의 차이를 다른 의존성 구성에서 확인한다 |
| louislam/uptime-kuma (MIT) | npm | 2.5.13, 949f45d0deb5a2d16631e8b4cf1c3e0ac25a8b05 | 있음(package-lock.json v3) | `npm ci --omit=dev` (+ 화면 빌드 `npm run build`) | 약 620(운영 의존성) | 화면 라이브러리(vue 등)가 devDependencies 인데 dist/ 에 묶여 배포된다. 운영 의존성 기준과 배포물 기준이 갈린다. 500 을 넘으므로 서버 의존성으로 범위를 정하거나 다른 후보와 비교해 정한다 |
| ether/etherpad (Apache-2.0) | npm(pnpm 워크스페이스) | v3.3.26, 4aff163c33d26becf72d2f0fc1f5148c8976b931 | 있음(pnpm-lock.yaml 9.0) | `pnpm install --frozen-lockfile --prod` (앱 디렉토리 src) | 약 520(linux 기준, 플랫폼 전용 57개 제외) | pnpm 워크스페이스, 플랫폼별 네이티브 패키지(esbuild 등), 개발 의존성으로 묶는 관리 화면. 500 을 조금 넘는다 |
| netbox-community/netbox (Apache-2.0) | Python(pip) | v4.7.7, 7bc9aa6a9edf6f4f1ef0fa8fc226babfb3c5bb8e | 없음(requirements.txt 에 직접 의존성 45개만 고정) | `pip install -r requirements.txt` 후 설치 목록 | 90~110 | 전이 버전이 고정되지 않아 도구가 해석하거나 추측해야 한다. 문서 도구(mkdocs 등)가 운영 requirements 에 섞여 있어 정답 범위를 정해야 한다 |
| saleor/saleor (BSD-3-Clause, app-saleor 로 추가) | Python(uv) | 3.23.54, 1353a8ef2334c2e62d10fe0396e9147f1e34a8bb | 있음(uv.lock 237개) | `uv sync --frozen --no-dev` (linux/amd64, Python 3.12) | 151(실측, 개발 그룹 83개와 windows 전용 2개 제외) | 개발 그룹을 가르지 않는 도구는 83개를 과포함하고, 릴리스 도구용 package-lock.json(npm 228개, 모두 dev)도 함정이다. 원 저장소 Dockerfile 은 --no-dev 없이 설치해 공식 이미지에는 개발 그룹이 들어간다(Superset 은 정식판이 오래되고 화면 빌드가 커서 대체했다) |
| OpenRefine/OpenRefine (BSD-3-Clause) | Maven(다중 모듈) | 3.10.1, bde8a36dc188f7846aeafc2910969e7d0fbc8e7c | 없음(pom) | `mvn -DskipTests package` 후 배포 묶음의 lib/ | 200~300 | 다중 모듈 reactor, provided 와 test scope, 확장 모듈, 빼야 할 benchmark 모듈. 정식판이 2026-03 이라 오래된 편이다 |
| spring-projects/spring-petclinic (Apache-2.0) | Gradle | main, 1a87d2987d2cb7bd4247859db286b068cad1c40c (2026-12-03) | 없음 | `./gradlew bootJar` 후 BOOT-INF/lib | 80~100 | build.gradle 과 pom.xml 이 함께 있어 도구가 어느 쪽을 읽는지 드러난다. BOM 이 정한 버전, developmentOnly(devtools)와 checkstyle 구성 제외를 본다. 예제 앱이라 규모가 작으면 conductor-oss/conductor v3.34.12(334a3e572848a5ff2ec8c14bb379030b902544cc)를 대신 검토한다 |
| sharkdp/bat (MIT OR Apache-2.0, fixture 추가: app-bat) | Rust(Cargo) | v0.27.0, a1a7917e6bdceb8ba0563254b339935df914c9db | 있음(Cargo.lock 299개, bat 제외) | `cargo build --release --locked` (x86_64-unknown-linux-gnu, 기본 기능) | 142(실측, 대상용으로 컴파일 189) | Cargo.lock 을 읽는 도구는 절차 매크로, build, dev, 다른 플랫폼 전용 크레이트 110개를 과포함하고, 컴파일되지만 실행 파일에 코드가 없는 47개(clap, serde 같은 껍데기, libc, LTO 가 지운 gix 하위 크레이트)도 낸다. git 기능은 libgit2 가 아니라 순수 Rust 인 gix 를 쓰며, C 코드는 onig_sys 가 함께 컴파일하는 Oniguruma 다 |
| BookStackApp/BookStack (MIT) | PHP(Composer) | v26.12, ff375a7a05f8699b97c7d0013b6148bf9a8453ad | 있음(composer.lock) | `composer install --no-dev` | 165(추가함, app-bookstack: Composer 114, 묶음 npm 40, 복사한 TinyMCE 와 Lexical 11) | packages 와 packages-dev 구분을 지키는지, 커밋된 public/dist 의 JavaScript 묶음을 어떻게 다루는지 본다. 묶음은 다시 빌드해 커밋된 파일과 같음을 확인하고 코드가 들어간 npm 패키지만 정답에 넣었다. 측정 결과는 다음 회차에 공개한다 |
| rubygems/rubygems.org (MIT) | Ruby(Bundler) | master, c0e06a8e2f4a04b8c783b2f65423f2e4fd86c712 (2026-12-11) | 있음(Gemfile.lock) | `bundle install` (development, test, assets, avo 그룹 제외) | 약 223 | Gemfile 그룹이 런타임 범위를 정하고, lock 에 11개 플랫폼별 변형(nokogiri, ffi 등)이 있다. 유료 소스를 쓰는 avo 그룹은 빼야 한다 |
| dotnet/eShop (MIT) | .NET(NuGet) | main, f75cb1d7f56b6a65dbe0eb578a3e8317a542d6bd (2026-11-30) | 없음(중앙 패키지 관리, packages.lock.json 없음) | `dotnet publish src/Ordering.API -c Release -r linux-x64` 후 deps.json | 100~150 | Directory.Packages.props 를 그대로 읽는 도구는 서비스마다 71개(Aspire, 테스트 패키지 포함)를 낸다. 프로젝트 참조와 공유 프레임워크도 갈린다. 참조용 예제 앱이고 릴리스 태그가 없다 |

다음 순서는 lockfile 유무와 생태계가 겹치지 않게 고른다. Go 다음으로 정답 절차가 분명한 것은 bat(Cargo.lock, app-bat 으로 추가), BookStack(composer.lock), saleor(uv.lock)이고, lockfile 이 없는 netbox, spring-petclinic 이 그다음이다. npm 두 후보는 500 을 넘는 규모라 범위를 정한 뒤 넣는다. 정답에 심볼 표 대조를 더하면서 Go 규칙이 "빌드 정보에 있으면 정답"에서 "배포물에 코드가 남으면 정답"으로 바뀌었으므로, go-midsize 와 go-mod 도 같은 대조로 다시 확인한다.

### 4. 복사해 포함한 오픈소스 코드와 C/C++

측정하는 평가 항목은 매니페스트 없이 들어온 컴포넌트의 검출이다. 방법론이 "도구가 갈리는 입력"으로 꼽은 항목인데 해당 fixture 가 없다.

- 복사해 포함한 코드: 오픈소스 라이브러리의 소스 파일을 프로젝트 트리(예: `third_party/`)에 복사해 둔다. 파일 전체를 복사한 경우와 일부 함수만 옮긴 경우를 나눈다. 정답은 원본 프로젝트와 버전이다.
- C/C++: CMake 프로젝트에 vcpkg 또는 Conan 매니페스트로 의존성을 선언한 경우와, 패키지 관리자 없이 라이브러리 소스를 함께 빌드하는 경우를 대조로 둔다. 정답은 빌드에 실제로 링크된 라이브러리다.

만들기 전에 변별할 대상이 있는지 확인한다. 스니펫 매칭 도구는 외부 knowledgebase 에 의존해 재현 가능 등급에 넣기 어렵고(ScanOSS 검토 결과), 지금 공개 도구가 모두 0 이면 fixture 가 순위에 정보를 더하지 못한다. 이 경우 도구 후보와 함께 추가한다.

### 5. OpenWrt 펌웨어

측정하는 평가 항목은 펌웨어 unpacking 과 그 안의 패키지 검출이다. 지금 펌웨어 fixture 는 busybox 하나를 담은 squashfs 뿐이다.

OpenWrt 공식 릴리스 이미지 하나를 체크섬으로 고정한다. OpenWrt 릴리스는 이미지마다 포함 패키지와 버전을 적은 manifest 파일을 함께 내므로, 이를 정답 초안으로 쓰고 이미지를 풀어 실제 포함 여부를 대조한다. 도구 후보인 cve-bin-tool 과 같은 회차에 추가한다.

2026-12 회차에 firmware-openwrt(OpenWrt 25.12.6 x86/64 공식 rootfs, .img.gz 그대로)를 추가했다. 공개 도구 3종(syft, osv-scalibr, bomlens)이 모두 컴포넌트 0개를 내 도구 간 차이가 없었다(gzip 으로 압축한 squashfs 를 풀지 못함). 다음 회차에 gzip 만 푼 squashfs(.img) 변형 fixture 를 하나 더 만들어, "압축만 풀어 주면 안의 패키지 기록(/lib/apk/db/installed)을 찾는가"를 따로 잰다. 현 fixture 는 실제 배포 파일을 그대로 다루는지 재는 용도로 유지한다. 변형의 입력 sha256 해시는 원본 해시와 함께 기록한다.

### 6. 수정된 Java 의존성(Achilles 검토, 2026-12-14)

측정하는 평가 항목은 식별 정보가 바뀐 채 배포물에 들어간 컴포넌트와 그 취약점의 검출이다. Achilles(Dann 외, IEEE TSE 2021, 요약은 `docs/related-work.ko.md`)를 읽고 우리 fixture 에 무엇이 빠졌는지 정리했다.

#### Achilles 가 하는 일

- fixture 만드는 법: 판정한 (아티팩트, CVE) 사례를 골라 Maven 프로젝트(`pom.xml` 과 JAR, `truth.json`)를 생성한다. 수정 방식은 다섯 가지 선택의 조합이다. 식별자(GAV)는 유지, 접미사 추가(예: `-fix-01`), 무작위. 메타데이터(`META-INF` 의 `pom.xml`, 매니페스트)는 유지, 제거. JAR 은 분리, uber JAR 하나로 병합. 클래스는 원본 복사, 다시 컴파일, 패키지 이름 앞에 `com.repackage` 를 붙이는 재패키징. 선택적으로 취약 클래스를 JAR 에서 뺀다. 논문의 네 유형은 이 조합으로 만든다(1 다시 컴파일한 포크, 2 uber JAR, 3 메타데이터를 지운 uber JAR, 4 재패키징한 uber JAR).
- 정답: 스캐너 3종이 2018년에 낸 (아티팩트, CVE) 보고를, 수정 커밋의 취약 바이트코드가 JAR 에 있는지(SootDiff), 이슈 설명, NVD CPE 순서로 판정했다. 수정된 프로젝트의 `truth.json` 은 원래 GAV, 바뀐 GAV, CVE, 판정을 함께 적는다.
- 채점: 프로젝트마다 CVE 단위 정밀도, 재현율, F1 을 수정 없음과 네 유형으로 나란히 낸다. 결과는 수정 없음에서 F1 0.50~1.00 이던 도구들이 uber JAR 이후 대부분 0 이 되고, 재패키징에서는 두 도구만 무엇이라도 보고했다. Schott 외(2025)는 같은 생성기로 아티팩트 56개를 재며 정답 오류 2건을 찾았고, 그래서 수정 없음 대비 계속 보고하는 비율로 비교했다.

#### 우리 fixture 에 빠진 것

fixtures 와 expected 를 shade, uber, relocation, repackage, jar-with-dependencies 로 찾아본 결과 해당하는 fixture 가 없다. 가까운 것은 app-bookstack 의 복사한 TinyMCE 와 고친 Lexical 사본(JavaScript), android-app 의 R8 축소와 이름 바꾸기(소스 스캔만 측정), image-log4shell 의 수정하지 않은 JAR 하나뿐이다. "배포물에 무엇이 있는가" 기준에서 중요도는 다음과 같다.

| 수정 유형 | 우리에게 있나 | 배포물 기준 중요도 |
|---|---|---|
| uber JAR(메타데이터 유지) | 없음 | 높음. Spring Boot 실행 JAR, jar-with-dependencies, shade 결과물이 흔한 배포 형태이고, 안의 라이브러리는 그대로 배포된다 |
| 메타데이터를 지운 uber JAR | 없음 | 중간. 오래된 빌드와 일부 배포물에 있고, 이름 기반 도구가 모두 놓치는 경우다 |
| 재패키징(relocation) | 없음 | 높음. 널리 쓰는 라이브러리가 의존성을 relocation 해 내장하는 일이 흔해, 소스 스캔으로도 안 보이는 컴포넌트가 배포된다 |
| 다시 컴파일한 포크(버전 접미사) | 없음 | 중간. 정답 식별자를 어떻게 적을지 방법론 결정이 먼저 필요하다 |
| 취약 클래스를 뺀 JAR | 없음 | 낮음에서 중간. 컴포넌트는 있지만 취약 코드는 없으므로 도달성(VEX) 평가 항목에 속한다 |
| 소스를 복사한 클래스 | 없음(Java) | 4번 후보(복사해 포함한 코드)에서 다룬다 |

#### 제안 fixture(우선순위 순)

1. maven-uber-jar: 작은 Maven 앱에 런타임 의존성 5~8개(취약 버전 하나 포함, 예: commons-text 1.9)를 두고 maven-shade-plugin 기본 설정(relocation 없음)으로 uber JAR 을 만든다. 입력은 빌드한 JAR 하나(바이너리 입력)이고, 같은 프로젝트 소스는 대조군으로 둔다. 정답은 `mvn dependency:list -DincludeScope=runtime` 으로 도출하고(`truth/_lib/maven.sh` 재사용), JAR 안의 `META-INF/maven/*/pom.properties` 목록과 맞는지 derive.sh 가 확인한다. 독립 재도출은 JAR 의 클래스 파일 SHA-1 을 Maven Central 원본 JAR 의 클래스와 대조하는 방법으로 한다. 취약점 정답은 회차 스냅샷 기준으로 전수 조회해 `vulnComplete=true` 로 둔다. 예상 작업량 1~2일.
2. maven-uber-jar-bare: 1번 JAR 에서 `META-INF/maven` 과 매니페스트를 지운 변형이다. 정답은 1번과 같고, 1번과의 차이는 메타데이터 하나뿐이다. 입력 sha256 해시를 1번 해시와 함께 기록한다. 예상 작업량 반나절.
3. maven-shade-relocated: 1번과 같은 의존성을 relocation 설정으로 재패키징한다(예: `org.apache.commons` 를 `scab.shaded.org.apache.commons` 로). 정답은 같은 컴포넌트와 버전이다. 도출은 shade 플러그인의 포함 목록(빌드 로그와 dependency-reduced-pom.xml)으로 하고, 독립 재도출은 relocation 접두사를 되돌린 클래스 이름 목록을 원본 JAR 과 대조한다(바이트코드는 상수 풀이 바뀌므로 해시 대신 `javap -c` 출력의 접두사를 바꿔 비교). 예상 작업량 2~3일.
4. maven-shaded-dependency: 소스 입력에서 relocation 한 코드를 내장한 실제 공개 라이브러리 하나에 의존하는 프로젝트다(후보: io.grpc:grpc-netty-shaded 처럼 Netty 를 내장한 아티팩트). 정답에 내장된 원본 컴포넌트를 넣을지가 쟁점이고, 배포물 기준이라면 넣는다. 내장 버전을 JAR 안 근거(남아 있는 버전 파일이나 클래스 대조)로 확정할 수 있는지 먼저 확인한다. 예상 작업량 2~3일.
5. maven-patched-fork: 취약 라이브러리를 소스에서 다시 빌드하며 보안 수정을 백포트하되, 좌표와 버전은 접미사 없이 그대로 두고 프로젝트 안 저장소로 참조한다. 배포판이 버전을 올리지 않고 보안 수정을 백포트하는 방식(image-debian-backport)의 Java 판이다. 정답 컴포넌트는 원래 식별자와 버전이고, 버전 범위로는 걸리지만 수정이 들어간 CVE 는 과탐이다. 처음 생각한 버전 접미사(예: `1.9-fix1`) 변형은 고르지 않았다. 접미사 버전을 정답으로 하면 원래 좌표로 알아본 도구가, 원래 버전을 정답으로 하면 JAR 에 적힌 접미사 버전을 그대로 낸 도구가 감점되어, 어느 쪽을 정답으로 해도 올바르게 보고한 도구가 불이익을 받기 때문이다. 예상 작업량 2일.

진행 상황(2026-12-14): 1번 maven-uber-jar 와 2번 maven-uber-jar-bare 를 추가했다. 런타임 라이브러리 6개(직접 commons-text 1.9, snakeyaml 1.33, gson 2.10.1, slf4j-simple 2.0.16, 전이 commons-lang3 3.11, slf4j-api 2.0.16), 적용 CVE 3건 전수(vulnComplete), provided, test scope 의존성 각 하나를 두었다. 두 JAR 은 같은 pom 의 shade 실행 두 개로 재현 가능하게 빌드하고(truth/maven-uber-jar/build.sh), 2번은 META-INF/maven/** 와 MANIFEST.MF 만 뺀 것이라 나머지 항목이 CRC-32 까지 같다. 정답 재도출은 1번이 dependency:list 와 JAR 안 pom.properties 대조, 2번이 클래스 파일 SHA-1 을 Maven Central 원본과 대조하는 방식이다. 도구 결과는 다음 회차에 공개한다. 남은 일: 지금 어댑터에서 바이너리 입력을 받는 공개 도구는 syft, trivy, grype, bomlens, osv-scalibr 다. dependency-check(Achilles 와 Schott 외에서 uber JAR 과 재패키징에 무엇이라도 보고한 도구)는 어댑터가 소스 입력만 받으므로, JAR 파일 입력을 받도록 할지 다음 회차 전에 정한다. 2026-12-15 에 3번 maven-shade-relocated 를 추가했다. 1번과 같은 앱과 의존성을 org.apache.commons, org.yaml.snakeyaml, com.google.gson, org.slf4j 네 패턴으로 scab.shaded 아래에 relocation 했고(slf4j 로그 구현은 ServicesResourceTransformer 로 유지), pom.properties 는 shade 기본 동작대로 남겼다. 정답은 1번과 같고, 도출은 빌드 로그의 shade 포함 목록, dependency:list, JAR 안 pom.properties 세 목록 대조, 독립 확인은 접두사를 되돌린 클래스마다 정규화한 javap 출력을 Maven Central 원본과 대조하는 방식이다(클래스 978개 모두 일치). 공개 도구 시험 실행에서는 pom.properties 가 남아 있어 syft, trivy, bomlens, osv-scalibr 가 컴포넌트 6개를 모두 찾았으므로, relocation 만의 영향을 보려면 메타데이터까지 지운 변형이 필요한지 다음 회차 결과를 보고 정한다. 2026-12-15 에 4번 maven-shaded-dependency 를 추가했다. grpc-netty-shaded 1.70.0 하나에 의존하는 소스 입력이고, 정답은 런타임 컴포넌트 16개에 그 JAR 이 relocation 해 내장한 원본 17개(grpc-netty 1.70.0, Netty 4.1.110.Final 모듈 12개와 epoll 네이티브, netty-tcnative 2.0.65.Final, netty-common 이 다시 내장한 jctools-core 3.1.0)를 원래 좌표로 더한 33개와 적용 CVE 39건 전수(vulnComplete, 38건이 내장 Netty)다. 내장 판은 JAR 안 근거(MANIFEST.MF, io.netty.versions.properties, 네이티브 라이브러리 이름)로 가설을 세우고, 클래스 2,772개를 접두사를 되돌린 javap 출력으로, 네이티브 라이브러리 7개를 sha256 으로 Maven Central 원본과 대조해 확정했다(truth/maven-shaded-dependency/derive.sh, 앞뒤 판은 어긋남을 함께 확인). 몇몇 모듈은 앞뒤 판과 클래스가 같아 내용만으로는 판을 가를 수 없고, 같은 출시 묶음의 다른 모듈과 네이티브 라이브러리로 정했다. 2026-12-15 에 5번 maven-patched-fork 를 추가했다. 1번과 같은 앱을 같은 방식으로 합치되, commons-text 1.9 를 공식 태그 소스에 CVE-2022-42889 수정(1.10.0 의 커밋 b9b40b90, TEXT-225 가운데 기본 보간기에서 dns, script, url 조회를 빼는 부분)을 백포트해 Temurin 17 로 다시 빌드했고, 좌표와 버전(1.9)과 pom.properties 는 그대로 두었다. 정답은 1번과 같은 컴포넌트 6개와 적용 CVE 2건 전수이고, CVE-2022-42889 는 수정이 들어 있어 과탐으로 기록했다. 근거는 패치 없는 대조판과의 클래스 대조(바이트가 다른 클래스는 StringLookupFactory 하나, javap 출력은 addDefaultStringLookups 만 다름)와 createInterpolator 실행 확인이다. 다시 컴파일해 commons-text 클래스 135개 모두 Central 원본과 SHA-1 이 다르다. 공개 도구 시험 실행에서는 pom.properties 가 남아 있어 syft, trivy, bomlens, osv-scalibr 가 컴포넌트 6개를 모두 찾았고(grype 는 취약한 3개만 낸다), 취약점을 내는 trivy, grype, bomlens 는 모두 CVE-2022-42889 를 과탐했다. 클래스 해시만으로 식별할 때의 영향을 보려면 메타데이터까지 지운 변형이 필요한지 다음 회차 결과를 보고 정한다.

취약 클래스를 뺀 변형은 도달성 평가 항목의 Java 확장(보류 항목)과 함께 검토한다. 다른 생태계의 같은 문제(npm 묶음, Python wheel 에 들어 있는 라이브러리, Go vendor 디렉토리)는 4번 후보와 실제 애플리케이션 트랙에서 다룬다.

#### Achilles 데이터를 그대로 쓸 수 있나

권하지 않는다. 사례 몇 개를 출발점으로 참고하는 것은 괜찮다.

- 라이선스: 저장소는 LGPL-3.0 이다. 우리 저장소(Apache-2.0)에 사례 파일을 복사하면 그 파일은 LGPL-3.0 으로 따로 표시하고 관리해야 한다. 사례 연구의 JAR 은 각 라이브러리의 원래 라이선스를 따른다.
- 정답 호환성: 판정 단위가 (아티팩트, CVE) 보고이고, 2018년 스캐너 3종이 낸 것만 판정했으므로 아티팩트마다 CVE 목록이 완전하지 않다(저자가 밝힘). 우리 `vulnComplete` 로 쓸 수 없고 재현율만 볼 수 있다. 참의 기준도 다르다(취약 코드 포함 여부 대 권고의 패키지와 버전 범위). Schott 외가 원 사례 연구 정답에서 오류 2건을 찾았고, 2025년에 판정 9건이 고쳐졌다.
- 범위와 시기: Java 라이브러리 70개, 사례의 95% 가 2018년 판정이고 CVE 도 대부분 2018년 이전이다. 오래된 CVE 는 지금 모든 DB 에 있어 수정하지 않은 사례에서는 도구가 갈리지 않는다. 도구를 가르는 것은 데이터가 아니라 수정 유형이다.
- 형식: 생성된 프로젝트는 무작위 GAV 의 JAR 을 로컬 Maven 저장소에 설치해야 스캔할 수 있어, fixture 디렉토리만 넘기는 우리 러너 방식과 맞지 않는다.

따라서 수정 방식의 분류와 생성 아이디어를 인용해 가져오고, 아티팩트는 사례 연구의 목록(jackson-databind 2.9.7, spring-web 5.0.5, httpclient 4.1.3, guava 23.0 등)을 후보로 참고하되 CVE 정답은 우리 회차 스냅샷으로 다시 도출한다.

#### 채점과 보고에서 가져올 것

- 수정 없음과 수정 유형을 같은 표에 나란히 보고한다. 우리 fixture 를 "수정 없음" 기준 fixture(image-log4shell 이나 1번의 소스 대조군)와 짝으로 두고, 리더보드에서 두 결과를 함께 보여 준다. 변수 하나 고정 원칙과 같다.
- 완전한 CVE 목록이 없는 수정 fixture 에는, 기준 fixture 에서 낸 보고 가운데 수정 fixture 에서도 계속 내는 비율을 보조 지표로 낸다(Schott 외의 방식). 정답이 불완전해도 쓸 수 있다.
- 취약점 정답에 근거를 적는다. Achilles 는 사례마다 판정 날짜, 수정 커밋, 취약 클래스 파일을 남긴다. 우리 수정 fixture 정답에도 취약 클래스가 배포 JAR 에 있는지 확인한 근거를 적는다.
- 정답을 만드는 데 쓴 도구를 평가에도 쓴 한계를 Achilles 가 스스로 밝혔고, 실제로 그 도구가 수정 없음에서 만점을 받았다. 우리는 도구 출력을 정답에 쓰지 않는 원칙을 유지하고, 수정 fixture 에서도 빌드 근거로만 정답을 만든다.

### 다음 회차 반영 결정(2026-12-14)

- app-caddy 측정 결과는 2026-12 회차 결과에 넣지 않고 다음 회차 전체 측정 때 공개한다. 이미 게시한 회차의 fixture 구성을 바꾸지 않기 위해서다.
- Go 정답 기준을 "배포물에 코드가 남는 모듈"로 통일한다. 다음 회차 전에 go-mod, go-midsize 등 기존 Go fixture 를 실행 파일 심볼 표 대조로 다시 확인한다(android 의 R8 기준과 같은 원칙).

## 보류

- Java, JavaScript 도달성: 지금 도달성 fixture 는 Go 뿐이다. 도달성을 판정하는 도구가 이 생태계를 지원하는지 먼저 확인하고, 지원하는 도구가 둘 이상일 때 called, uncalled 짝으로 만든다.
