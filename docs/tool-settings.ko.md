# 도구 설정과 실행 프로필

[English](tool-settings.md) | 한국어

벤치마크는 모든 도구를 `tools.lock` 에 고정한 버전으로 실행한다. 이 문서는 도구별 실행 방식과 두 실행 프로필 사이에서 달라지는 설정을 정리한다. 설정마다 근거 문서를 적었다. 권장 프로필에는 도구의 공식 문서(또는 고정 버전의 `--help` 출력)가 권장하는 설정만 넣는다. 우리 판단에 기댄 설정은 따로 적고 적용하지 않는다.

## 두 프로필

| 프로필 | 고르는 방법 | 내용 | 결과 위치 |
|---|---|---|---|
| `default` | `SCAB_PROFILE` 을 비우거나 `default` | 공개 회차에 쓴 실행 방식. 도구 기본값에 가깝다. | `results/public`, `results/private`, `site/` |
| `recommended` | `SCAB_PROFILE=recommended` | 아래의 문서 근거 설정을 더한다. | `results/public-recommended`, `results/private-recommended`(사이트는 `results/public-recommended/site`) |

프로필은 `run-info.json` 과 `outputs.json` 의 각 행(`profile`)에 남고, 각 행에는 결과에 영향을 준 설정(`settings`)도 함께 남는다. 두 프로필은 결과 디렉토리가 달라 점수가 섞이지 않는다. `run`, `score`, `quality`, `site` 가 모두 `SCAB_PROFILE` 을 따른다. 공개 리더보드를 만드는 `site --deploy` 는 default 프로필에서만 쓸 수 있다. 권장 프로필 결과는 아직 공개하지 않는다.

예:

```bash
SCAB_PROFILE=recommended npx tsx runner/cli.ts run py-pinned --only syft,osv-scalibr
```

## 두 프로필에 모두 적용하는 실행 방식 수정

도구를 잘못 실행하던 부분을 고친 것이다. 설정 조정이 아니므로 모든 프로필에 적용한다.

| 도구 | 변경 | 출처 |
|---|---|---|
| trivy | 바이너리 입력을 `trivy fs` 대신 `trivy rootfs` 로 스캔한다. 펌웨어 이미지는 압축된 파일시스템을 풀어 주는 대상이 문서에 없어 `fs` 를 유지한다. | 언어별 지원표에서 "Binaries built by Go" 는 Image 와 Rootfs 에서만 지원된다: https://trivy.dev/latest/docs/coverage/language/ |
| osv-scanner | 어댑터 주석을 바로잡았다. Go 호출 분석은 기본으로 켜져 있어 `--call-analysis=go` 는 기본값을 적을 뿐이고, 호출되지 않는 취약점을 출력에 남기는 것은 `--all-vulns` 다. 호출 분석에는 PATH 의 `go` 가 필요하므로 소스 스캔마다 호스트의 `go` 버전(없으면 `absent`)을 `settings.hostGo` 에 남긴다. | https://github.com/google/osv-scanner/blob/v2.7.1/docs/scan-source.md ("By default, call analysis in Go is enabled", "`go` compiler needs to be installed and available on `PATH`") |
| fixture | `binary-go` 에 trivy 와 OSV-SCALIBR 를 실행 도구로 더했다. 문서상 이 입력을 읽는 도구들이다(Go 바이너리용 trivy rootfs, OSV-SCALIBR 의 `go/binary` 추출기). grype 는 syft 의 cataloger 로 바이너리를 읽지만, 컴포넌트를 채점하지 않으므로 `binary-go` 와 `binary-busybox` 의 정답 도구 목록에 없다. osv-scanner 는 바이너리를 실험 기능인 `artifact` 플러그인 프리셋으로만 읽는다. 처음에는 그 이유로 넣지 않았지만, JAR 와 Go 바이너리 입력에 같은 기준을 쓰도록 그 뒤 더했다(아래 행 참조). | 위 trivy 지원표, `syft cataloger list`(1.57.2), https://github.com/google/osv-scalibr/blob/v0.5.4/docs/supported_inventory_types.md |
| dependency-check, osv-scanner, cdxgen | Java 아카이브(JAR, WAR, EAR) 파일 하나인 바이너리 입력을 스캔한다. 그래서 여러 라이브러리를 합친 JAR fixture(maven-uber-jar, maven-uber-jar-bare, maven-shade-relocated, maven-patched-fork)도 이 세 도구로 측정한다. dependency-check 는 아카이브 분석기와 JAR 분석기의 기본 동작대로 `--scan <jar>` 로 파일을 스캔하고, JAR 안의 `META-INF/maven/*/pom.properties` 마다 `app.jar (shaded: group:artifact:version)` 항목을 낸다. osv-scanner 의 `scan source` 기본 플러그인(lockfile, sbom, directory)은 JAR 를 읽지 않으므로("No package sources found") 이미지 스캔의 기본 프리셋인 `artifact` 를 `--x-plugins artifact` 로 더한다. `x` 접두 옵션은 실험 기능이라 고정 판이 바뀔 때마다 다시 확인한다. osv-scanner 는 Go 바이너리(Go 링커가 넣는 `\xff Go buildinf:` 표식으로 판정)에도 같은 프리셋을 쓰고, `binary-go` 는 osv-scanner 를 실행 도구로 둔다. cdxgen 은 `jar` 프로젝트 유형(`-t jar`)을 쓴다. 아카이브 전체를 컴포넌트 하나로 보고 안에 든 POM 가운데 하나에서 좌표를 가져오므로, 합친 JAR 에서는 라이브러리 하나만 찾는다. 그 밖의 바이너리(dependency-check 와 cdxgen 은 Java 아카이브가 아닌 모든 바이너리, osv-scanner 는 Java 아카이브도 Go 바이너리도 아닌 BusyBox 같은 바이너리)는 지원하지 않으며 미지원 입력으로 기록한다. | dependency-check 아카이브 분석기: https://dependency-check.github.io/DependencyCheck/analyzers/archive-analyzer.html, https://dependency-check.github.io/DependencyCheck/analyzers/jar-analyzer.html. osv-scanner 프리셋(`artifact`: "Default for image scanning"): https://github.com/google/osv-scanner/blob/v2.7.1/docs/manual-plugin-selection.md, "Supported Artifacts" 의 Java uber jar: https://github.com/google/osv-scanner/blob/v2.7.1/docs/supported_languages_and_lockfiles.md. cdxgen 프로젝트 유형(JAR 행: `jar`, `war`, `ear`): https://github.com/cdxgen/cdxgen/blob/v13.10.0/docs/PROJECT_TYPES.md |
| ORT | Go 모듈을 각 저장소에서 직접 받지 않고 Go 의 모듈 프록시와 체크섬 데이터베이스로 받는다. GoMod 옵션 `forceDirectGoProxy=false` 에 `GOPROXY=https://proxy.golang.org`, `GOSUMDB=sum.golang.org` 를 주고, 모듈 캐시는 실행 사이에 유지한다(`~/.cache/scab-ort-gomod`, `SCAB_ORT_GOMODCACHE` 로 바꿀 수 있다). ORT 101.0.0 은 기본으로 실행마다 빈 `GOPATH` 와 `GOPROXY=direct` 를 쓰는데, 모듈 캐시에서 VCS 출처 정보를 읽기 위해서다. 이 방식은 app-caddy(모듈 그래프 595개)에서 시간 제한에 걸렸고, 이 측정 환경의 go-midsize 에서는 git 연결 끊김과 `go.sum` 과 다른 압축본 때문에 매번 실패해 컴포넌트를 하나도 내지 못했다. 해석되는 모듈과 버전은 `go mod graph`, `go mod why`, `go list` 가 정하고 받은 내용은 모두 `go.sum` 으로 검증하므로, 달라질 수 있는 것은 채점에 쓰지 않는 패키지의 VCS 정보뿐이다. ORT 는 Go 모듈의 선언 라이선스를 내지 않아 라이선스 평가 항목도 같다. go-mod 와 go-vuln-subpackage 의 점수는 이전과 같다. 정답 도출(`truth/_lib/go.sh`)도 같은 프록시를 쓴다. | GoMod.kt 옵션 설명("A flag to indicate whether to disable any proxy ... by setting the `GOPROXY` environment variable to "direct" ... In such cases the proxy should not be disabled"): https://github.com/oss-review-toolkit/ort/blob/101.0.0/plugins/package-managers/go/src/main/kotlin/GoMod.kt. `GOPROXY`, `GOSUMDB` 의 Go 기본값: https://go.dev/ref/mod#environment-variables, https://go.dev/ref/mod#module-proxy, https://go.dev/ref/mod#checksum-database |
| ORT | `ort.analyzer.allowDynamicVersions=true`. 이 설정이 없으면 ORT 는 lockfile 없이 버전 범위로 선언한 의존성이 있는 프로젝트를 분석하지 않는데, 여러 fixture 가 일부러 lockfile 을 빼 두었다. | 참조 설정 파일(`analyzer: allowDynamicVersions`): https://github.com/oss-review-toolkit/ort/blob/101.0.0/model/src/main/resources/reference.yml |
| ORT | 모든 Gradle 프로젝트에 `GradleInspector` 옵션 `javaHome` 으로 JDK 17 을 준다(러너에서는 `$JAVA_HOME_17_X64`). ORT 는 기본으로 자신의 Java(ORT 101.0.0 은 25)로 Gradle 을 띄우는데, Gradle 8.x 는 Java 25 에서 돌지 않는다. ORT 는 Gradle wrapper 버전을 보고 JDK 를 스스로 고르지 않으므로, 더 오래된 JDK 가 필요한 프로젝트(gradle-wrapper-legacy, Gradle 6.9)는 default 프로필에서 어느 쪽이든 실패한다. recommended 프로필은 그런 프로젝트에 `javaVersion` 을 준다(아래). | GradleInspector.kt 옵션 설명("By default, the same Java version as for ORT itself it used"): https://github.com/oss-review-toolkit/ort/blob/101.0.0/plugins/package-managers/gradle-inspector/src/main/kotlin/GradleInspector.kt |
| dependency-check | Cargo Audit, PNPM Audit 분석기를 `--disableCargoAudit`, `--disablePnpmAudit` 로 끈다. 둘 다 기본으로 켜지지만 외부 프로그램(`cargo-audit`, `pnpm`)이 있어야 돈다. 없으면 초기화에 실패한 채 스캔은 정상 종료하고, 실패는 보고서의 `analysisExceptions` 에만 남아 그 칸이 "찾은 것 없음"으로 채점됐다(2026-12 회차의 app-bat, pnpm-workspace). `pnpm audit` 는 실시간 데이터를 조회해 동결한 취약점 DB 와도 맞지 않는다. | CLI 인자(`--disableCargoAudit`, `--disablePnpmAudit`: "requires ... that pnpm is installed"): https://github.com/dependency-check/DependencyCheck/blob/v13.1.0/cli/src/site/markdown/arguments.md, Cargo Audit 분석기: https://github.com/dependency-check/DependencyCheck/blob/v13.1.0/src/site/markdown/analyzers/cargo-audit.md |
| trivy | 측정 작업에서 스캔 전에 Go 모듈을 내려받지 않고, 고정한 Go 판도 설치하지 않는다. 모듈 캐시가 있으면 trivy 가 거기서 Go 라이선스를 읽어 결과가 달라지는데, 아래 표는 `go mod download` 를 적용하지 않는 항목으로 둔다. 2026-12 회차 첫 게시본은 저장소 안 Go fixture 에만 캐시를 채워, 실행 중에 받는 app-caddy 는 같은 회차 안에서 캐시 없이 쟀다. Maven 캐시는 계속 채운다. 없으면 trivy 가 같은 POM 을 측정 중에 Maven Central 에서 받기 때문이다. | Go 라이선스 검출은 모듈이 "in local cache beforehand" 있어야 한다: https://github.com/aquasecurity/trivy/blob/v0.77.0/docs/guide/coverage/language/golang.md |

ORT 가 실행하는 단계: 두 프로필 모두 어댑터는 `ort analyze` 와 CycloneDX 리포터만 실행한다. scanner, advisor, evaluator 단계는 실행하지 않으므로(아래 바꾸지 않은 설정 참조), ORT 의 라이선스는 패키지 메타데이터의 선언 라이선스이고 ORT 는 취약점 평가 항목에서 채점하지 않는다. default 프로필은 저장소 설정을 넘기지 않아 ORT 가 test 와 개발 의존성을 포함한 모든 scope 를 낸다. recommended 프로필은 범위 제외를 더한다.

## 권장 프로필 설정

| 도구 | 설정 | 적용 대상 | 출처 |
|---|---|---|---|
| syft | `--enrich all` | 소스 입력 | `syft scan --help`(1.57.2): "enable package data enrichment from local and online sources (options: all, golang, java, javascript, python, vcpkg)". `syft config`: "By default all enrichment is disabled". https://github.com/anchore/syft/tree/v1.57.2 |
| OSV-SCALIBR | `--plugins=default,transitivedependency/pomxml,transitivedependency/requirements --allow-unsafe-plugins` | 소스 입력 | README: 기본으로 recommended 플러그인만 돌고 `--plugins` 로 더 켤 수 있다(https://github.com/google/osv-scalibr/blob/v0.5.4/README.md). Enrichers 표에 두 전이 의존성 플러그인이 있고 `pomxml` 은 unsafe 로 표시돼 있다(https://github.com/google/osv-scalibr/blob/v0.5.4/docs/supported_inventory_types.md). `default` 는 `--plugins` 없이 돌 때와 같은 세트다. |
| cdxgen | 빌드에 필요한 JDK 를 담은 공식 이미지에서 실행: `ghcr.io/cdxgen/cdxgen-java11:13.9.0@sha256:7b8593365f865b687f75c1c9792b1493cc9e14591506b3ef9f2168adf46ed861`, `ghcr.io/cdxgen/cdxgen-temurin-java25:13.9.0@sha256:10b995b049a601623b7c965350cdbe3af60a3ff302499d09b2e326b6d2a74854`. 이 이미지는 cdxgen 13.9.0 을 담고 있고, 게시하는 default 프로필은 `tools.lock` 의 13.10.0 이다. | 특정 JDK 가 필요한 Gradle 소스(아래 규칙) | docs/ADVANCED.md 의 "Legacy dotnet and Java projects"("For Java projects that require a specific runtime, use the custom images")와 "Scenario B: legacy Java project": https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/ADVANCED.md |
| ORT | 범위(scope) 제외를 담은 저장소 설정을 `--repository-configuration-file` 로 넘긴다(작업 디렉토리에 만들고 fixture 안에는 쓰지 않는다). 패턴은 ORT 예제를 합친 것이다: `test.*`, `.*Test.*`, `test`, `provided`, `devDependencies`, `dev-dependencies`, `build-dependencies`, `require-dev`, `vendor`. | 소스 입력 | 저장소 설정 문서 "Excluding Scopes": https://oss-review-toolkit.org/ort/docs/configuration/ort-yml. 예제 파일: https://github.com/oss-review-toolkit/ort/tree/101.0.0/examples. ORT 는 제외된 패키지를 CycloneDX 리포트에서 뺀다(`scope: excluded` 로 표시된 패키지도 채점에서 빠진다). |
| ORT | `GradleInspector` 옵션 `javaVersion=<N>` | 특정 JDK 가 필요한 Gradle 소스(아래 규칙) | GradleInspector.kt 의 옵션 설명("The version of Java to use when analyzing projects", `javaHome` 보다 우선): https://github.com/oss-review-toolkit/ort/blob/101.0.0/plugins/package-managers/gradle-inspector/src/main/kotlin/GradleInspector.kt |
| BomLens | `BOMLENS_ANDROID_R8=1` | Android 소스 | docs/reference/docker-image.md: R8 로 축소한 릴리스 변형을 빌드하고, R8 이 클래스를 하나도 남기지 않은 릴리스 클래스패스 라이브러리를 뺀다: https://github.com/sktelecom/bomlens/blob/main/docs/reference/docker-image.md. 이 변수를 모르는 버전은 무시한다. |

Gradle 빌드에 필요한 JDK 는 fixture 자신의 파일에서 모든 입력에 같은 규칙으로 읽는다. 사람이 fixture 마다 이미지를 고르지 않는다.

1. 빌드 스크립트에 툴체인 선언(`JavaLanguageVersion.of(N)`)이 있으면 JDK N.
2. 없고 Gradle wrapper 가 7.3 보다 낮으면 JDK 11. JDK 17 에서 Gradle 을 실행하려면 7.3 이상이 필요하고, JDK 11 은 Gradle 5.0 부터 된다(https://docs.gradle.org/current/userguide/compatibility.html).
3. 그 밖에는 도구의 기본 JDK 를 그대로 쓴다.

TLS 가로채기 프록시 뒤에서 cdxgen 이미지를 돌릴 때는 `NODE_EXTRA_CA_CERTS` 가 가리키는 PEM 파일과 `SCAB_JAVA_TRUSTSTORE` 가 가리키는 Java 트러스트 저장소(비밀번호 `SCAB_JAVA_TRUSTSTORE_PASSWORD`, 기본 `changeit`)를 읽기 전용으로 붙인다.

## 바꾸지 않은 설정과 이유

| 도구 | 검토한 설정 | 이유 |
|---|---|---|
| syft | `SYFT_JAVA_RESOLVE_TRANSITIVE_DEPENDENCIES=true` | 온라인 문서는 아카이브 안에서 찾은 패키지용으로 설명하지만, 1.57.2 의 설정 설명은 "resolve transient dependencies such as those defined in a dependency's POM on Maven central" 이고 pom.xml 카탈로거도 이 값을 쓴다(https://github.com/anchore/syft/blob/v1.57.2/syft/pkg/cataloger/java/parse_pom_xml.go). Maven 소스에 쓰면 의존성의 test, optional 의존성까지 끌어와 빌드 결과물에 없는 것이 들어온다. |
| syft | `SYFT_PYTHON_GUESS_UNPINNED_REQUIREMENTS=true` | requirements.txt 의 범위에서 가장 낮은 버전을 낸다. 실제로 설치되는 버전이 아니라 추측한 값이다. 권장 프로필 후보로 둔다. |
| syft | `--select-catalogers "-github-actions"` | CI 에서만 쓰는 GitHub Actions 를 뺀다. 문서는 카탈로거를 고르는 방법을 설명하지만 이것을 빼라고 권하지는 않는다. 디렉토리 스캔에서 기본으로 켜져 있다(https://github.com/anchore/syft/blob/v1.57.2/internal/task/package_tasks.go). |
| cdxgen | `--required-only` | 문서에 있지만 효과가 생태계마다 다르다. Go 에서는 `// indirect` 모듈을 optional 로 표시해 재현율이 크게 떨어진다. 생태계별로 켜는 것은 우리 판단이 된다. |
| cdxgen | `--exclude-type github` | CI 에서만 쓰는 GitHub Actions 를 뺀다(https://github.com/cdxgen/cdxgen/blob/v13.10.0/docs/CLI.md). 문서에 있는 옵션이지만 특정 입력에 권하지는 않는다. 권장 프로필 후보로 둔다. |
| cdxgen | `--no-recurse` | 하위 폴더의 예제와 테스트용 매니페스트를 건너뛰지만, 여러 모듈로 된 프로젝트의 모듈도 건너뛴다. 하위 폴더 검색이 기본값이다(https://github.com/cdxgen/cdxgen/blob/v13.10.0/docs/CLI.md). |
| osv-scanner | `-r`(`--recursive`) | 기본으로 꺼져 있고 기본값을 유지한다. 문서의 사용 예시는 이 옵션을 붙인다(https://github.com/google/osv-scanner/blob/v2.7.1/docs/scan-source.md). 켜면 하위 폴더의 예제와 테스트용 매니페스트도 읽는다. |
| osv-scanner | `--licenses` | 라이선스를 deps.dev API 에서 실시간으로 조회하므로(https://github.com/google/osv-scanner/blob/v2.7.1/docs/license-scanning.md) 회차를 나중에 재현할 수 없다. osv-scanner 에 라이선스 점수가 없는 이유다. |
| osv-scanner | `[[PackageOverrides]]` 의 `group = "dev"`, `ignore = true` | 개발 의존성을 뺀다(https://github.com/google/osv-scanner/blob/v2.7.1/docs/configuration.md). 사용자가 자기 프로젝트에 맞춰 쓰는 정책 파일이고, 그룹을 읽는 lockfile 에서만 듣는다. 2.7.1 에서 `package-lock.json` 은 되고 `uv.lock` 은 되지 않는다(https://github.com/google/osv-scalibr/issues/2658). |
| OSV-SCALIBR | 플러그인 묶음 `rust`, `php` | 기본 플러그인은 `Cargo.lock` 과 `composer.lock` 을 읽지 않아(https://github.com/google/osv-scalibr/blob/v0.5.4/extractor/filesystem/list/list.go) lockfile 에 있는 Rust, PHP 의존성을 놓친다. README 는 플러그인을 더 켤 수 있다고 적지만 특정 입력에 이것을 권하지는 않는다(https://github.com/google/osv-scalibr/blob/v0.5.4/README.md). 권장 프로필 후보로 둔다. |
| dependency-check | OSS Index 분석기 | 계정이 필요하고, 실시간 데이터라 동결한 취약점 DB 스냅샷과 맞지 않는다. |
| dependency-check | 공식 Gradle, Maven 플러그인 | 빌드 스크립트에 플러그인을 주입하고 맞는 JDK 와 네트워크가 필요하다. 입력을 바꾸지 않는 벤치마크에는 과하다. |
| grype | 없음 | 기본값이 문서 권장이다(언어 패키지는 기본으로 CPE 매칭을 하지 않는다). |
| ScanCode Toolkit | `--package`, `--classify`, `--summary` | 이 벤치마크는 파일 단위 라이선스 검출만 잰다. `--license` 이상으로 이를 개선하는 문서 권장 설정은 없다. `--package` 는 패키지 매니페스트와 lockfile 을 읽고, 나머지 둘은 스캔한 프로젝트 전체를 설명한다(https://github.com/aboutcode-org/scancode-toolkit/blob/v33.0.0/docs/source/reference/scancode-cli/cli-basic-options.rst). 이 기능들은 재지 않으므로 점수는 이 기능들에 대해 아무것도 말해 주지 않는다. |
| trivy | 스캔 전 의존성 내려받기(`npm ci`, `go mod download`) | 라이선스 검출용으로 문서에 있지만 도구 설정이 아니라 입력을 바꾸는 일이다. |
| trivy | `--detection-priority comprehensive` | requirements.txt 의 범위에서 가장 낮은 버전을 읽는다(https://github.com/aquasecurity/trivy/blob/v0.77.0/docs/guide/coverage/language/python.md). 취약점 탐지 방식도 함께 바뀌는데, 전체 fixture 에서 과탐이 얼마나 느는지 아직 재지 않았다. 권장 프로필 후보로 둔다. |
| ORT | scanner 단계(내려받은 소스에 ScanCode 실행) | 문서에 있지만 모든 소스 아카이브를 내려받아 매우 느리다. 지금은 넣지 않는다. |

## 실행 진단 기록

일부가 실패했다고 보고하면서도 정상 종료하는 도구가 있다. 러너는 이를 결과 옆의 `diagnostics.json` 에 남기며, 진단은 점수를 바꾸지 않는다. ERROR 항목이나 실패한 종료, partial 표시가 있는 칸은 데이터에 `partial` 로 담는다.

두 사본의 범위가 다르다. `results/private/diagnostics.json` 은 종료 코드, 신호, 시간 초과, 표준 오류의 마지막 몇 줄, 도구가 보고한 문제 전부(ORT analyzer issues, osv-scanner failed resolution, dependency-check 분석 예외, ScanCode Toolkit 파일 오류, 로그의 경고)를 담는다. 공개하는 `results/public/diagnostics.json` 에는 종료 코드, 신호, 시간 초과, `partial`, 원시 출력의 해시, 원시 출력에서 읽은 짧은 항목만 싣는다. 표준 오류, 로그 줄, 실행 중에만 본 문구는 공개하지 않으며, 표준 오류 필드가 있으면 공개가 실패한다. 메시지에서는 공개 패키지 저장소가 아닌 URL, 사내 호스트, 사설 IP, 홈 경로, 자격증명으로 보이는 값을 지운다.

재채점은 원시 출력에서 나온 항목을 다시 만들고, 실행에서만 알 수 있는 값은 원시 출력이 그대로일 때만 보존한다. 그래서 이 기록이 생기기 전에 측정한 행에는 앞의 것만 있다.

## 회차 측정 재현

공식 결과는 [측정 워크플로](../.github/workflows/measure.yml)에서 나온다. 도구를 설치하는 것만으로는 부족하고 도구마다 아래 준비가 필요하며, 하나라도 빠지면 오류 없이 점수가 떨어질 수 있다. 이 표와 워크플로 파일이 다르면 워크플로 파일이 기준이다.

모든 도구에 공통인 것은 `ubuntu-24.04` 러너(linux/amd64), Node.js 22, `npm ci`, Temurin JDK 17 과 25, 회차의 동결 취약점 DB(`SCAB_VULN_DB_DIR`, 동결일은 `SCAB_VULN_DB_DATE`), 실행 명령 `npx tsx runner/cli.ts run --only <도구> --no-merge` 다. 이 명령은 워크플로 전용이다. `--no-merge` 는 모든 결과를 이번 실행분으로 바꾸며, 워크플로는 도구별 작업의 결과를 나중에 합친다. 자기 컴퓨터에서는 `--no-merge` 를 빼고 [공개 결과 재현하기](reproduce.ko.md)를 따른다. 도구 판은 `tools.lock` 을 따른다.

| 도구 | 준비 | 설정 |
|---|---|---|
| syft | `sh scripts/install-tools.sh syft` | Go 소스에서 syft 는 `PATH` 의 `go` 를 실행하고 네트워크로 모듈을 받는다(`golang.use-packages-lib` 가 기본으로 켜져 있다, https://github.com/anchore/syft/blob/v1.57.2/syft/pkg/cataloger/golang/config.go). 러너에 깔린 Go 를 쓰며 판을 고정하지 않는다. `go` 가 없으면 라이선스가 비고 테스트 의존성이 나오지 않는다 |
| grype, osv-scanner | `sh scripts/install-tools.sh <도구>` | |
| osv-scalibr | `sh scripts/install-tools.sh scalibr`(Go 필요) | |
| trivy | `sh scripts/install-tools.sh trivy`, `sh scripts/warm-build-cache.sh maven` | 고정 판 Go 를 설치하거나 Go 모듈을 받지 않는다 |
| cdxgen | `sh scripts/install-tools.sh cdxgen`, bundler 4.1.1, `sh scripts/warm-build-cache.sh maven gradle` | `JAVA_HOME` = JDK 17, 쓰기 가능한 `GEM_HOME` |
| ORT | `sh scripts/install-tools.sh ort scancode`, python-inspector 0.15.4 와 setuptools 84.2.1, Conan 2.35.0, pnpm 10.34.9, Bun, Go 1.27.5, Python 3.11.18, `sh scripts/warm-build-cache.sh maven gradle` | `SCAB_ORT_JAVA_HOME` = JDK 25, `SCAB_ORT_GRADLE_JAVA_HOME` = JDK 17 |
| dependency-check | `sh scripts/install-tools.sh dependency-check`, `sh scripts/warm-build-cache.sh maven` | |
| ScanCode Toolkit | Python 3.11.18 로 `sh scripts/install-tools.sh scancode`(`.tools-venv` 에 설치) | |
| BomLens | `tools.lock` 판의 BomLens 를 `$HOME/projects/bomlens` 에 받고, 그 저장소의 Android SDK 이미지를 `bomlens-android-sdk34:latest` 로 빌드 | `SCAB_BOMLENS_TAG`. `license-mix` 와 `src-licenses` 는 `SCAB_BOMLENS_DEEP_LICENSE=1` 로 다시 실행 |

각 도구를 돌린 환경의 호스트 도구 판(JDK, Maven, Gradle, Python, pnpm, cargo 등)은 `results/public/run-info.json` 의 `hostTools` 에 남는다. 이 항목이 생기기 전의 실행 기록(2026-12 회차 포함)에는 없다. 다음은 기록만 하고 판을 고정하지 않는다. Maven, Gradle, npm, Bun, Ruby, cargo, Composer, Docker, ORT 작업 외의 Go(osv-scalibr 빌드는 그 판의 go.mod 에 적힌 Go 를 쓰며, 읽지 못하면 러너의 Go 를 쓴다), ORT 와 ScanCode Toolkit 작업 외의 Python, 러너 이미지 판(`ubuntu-24.04` 는 OS 계열만 고정한다).

다시 실행할 때의 한계는 다음과 같다.

- 동결 DB 는 측정 실행의 CI artifact 로, GitHub 로그인으로 받을 수 있고 90일 뒤 만료된다. 지난 날짜의 DB 는 다시 만들 수 없고, 아직 구할 수 있는 것만 `vuln-db restore` 로 복원한다. 원 배포처가 보존하고 있어야 하고, OSV 파일은 Debian 을 뺀 선별본이며, 같은 판의 도구를 설치해야 한다([방법론](methodology.ko.md#회차의-db-복원하기) 참조).
- 부분 실행(일부 fixture 나 도구)은 `run-info.json` 의 회차 실행 기록을 그대로 두고, 다시 잰 것을 `partialRuns` 에 적는다.
- DB 를 동결해도 실시간 데이터를 읽는 경로가 둘 있다. dependency-check 의 NPM Audit 분석기와 osv-scanner 의 전이 의존성 해석이다. 해당 fixture 의 결과는 시간이 지나면 달라질 수 있다.
- 공개한 원시 출력을 `npm run score` 로 다시 채점하는 것은 위 준비 없이 언제든 할 수 있다.

## 더 나은 설정 제안

이 도구들의 메인테이너이거나, 벤치마크의 목적(빌드 결과물의 구성 요소)에 더 정확한 결과를 내는 문서 근거 설정을 알고 있다면, 어댑터와 이 문서를 고치고 근거 문서 링크를 붙인 PR 을 보내 주세요.
