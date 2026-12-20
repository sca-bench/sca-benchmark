# Tool Settings and Run Profiles

English | [한국어](tool-settings.ko.md)

The benchmark runs every tool at the version pinned in `tools.lock`. This page lists how each tool is invoked and which settings change between the two run profiles. Each setting names the document it comes from. A setting goes into the recommended profile only when the tool's own documentation (or the `--help` output of the pinned version) recommends it. Settings that rest on our own judgment are listed separately and are not applied.

## Two profiles

| Profile | How to select | What it does | Where results go |
|---|---|---|---|
| `default` | `SCAB_PROFILE` unset or `default` | The invocation used for published rounds. Close to each tool's defaults. | `results/public`, `results/private`, `site/` |
| `recommended` | `SCAB_PROFILE=recommended` | Adds the documented settings below. | `results/public-recommended`, `results/private-recommended` (site in `results/public-recommended/site`) |

The profile is written to `run-info.json` and to every row of `outputs.json` (`profile`), and each row also carries the settings that changed its result (`settings`). The two profiles use separate result directories so their scores are never merged. `run`, `score`, `quality` and `site` all follow `SCAB_PROFILE`. `site --deploy` (the public leaderboard) only accepts the default profile. The recommended profile is not published yet.

Example:

```bash
SCAB_PROFILE=recommended npx tsx runner/cli.ts run py-pinned --only syft,osv-scalibr
```

## Invocation fixes that apply to both profiles

These correct how a tool was invoked. They are not tuning, so they apply in every profile.

| Tool | Change | Source |
|---|---|---|
| trivy | Binary inputs are scanned with `trivy rootfs` instead of `trivy fs`. Firmware images stay on `fs`, because no target unpacks a compressed file system. | Language coverage table, "Binaries built by Go" is supported for Image and Rootfs only: https://trivy.dev/latest/docs/coverage/language/ |
| osv-scanner | The adapter comment now says that Go call analysis is on by default (`--call-analysis=go` only states the default) and that `--all-vulns` is what keeps uncalled vulnerabilities in the output. Each source scan records the host `go` version, or `absent`, in `settings.hostGo`, because call analysis needs `go` on `PATH`. | https://github.com/google/osv-scanner/blob/v2.7.1/docs/scan-source.md ("By default, call analysis in Go is enabled", "`go` compiler needs to be installed and available on `PATH`") |
| fixtures | `binary-go` also runs trivy and OSV-SCALIBR, because their documentation covers this input (trivy rootfs for Go binaries, OSV-SCALIBR's `go/binary` extractor). grype reads binaries through syft's catalogers, but the ground truth of `binary-go` and `binary-busybox` does not list it, because it is not scored on components. osv-scanner reads binaries only through the experimental `artifact` plugin preset. It was first left out for that reason, and was then added, so that JAR and Go binary inputs follow the same rule (see the row below). | trivy table above, `syft cataloger list` (1.57.2), https://github.com/google/osv-scalibr/blob/v0.5.4/docs/supported_inventory_types.md |
| dependency-check, osv-scanner, cdxgen | Binary inputs that are a single Java archive (JAR, WAR, EAR) are now scanned, so the merged JAR fixtures (maven-uber-jar, maven-uber-jar-bare, maven-shade-relocated, maven-patched-fork) are measured by these three tools as well. dependency-check scans the file with `--scan <jar>`, as its archive and JAR analyzers do by default, and reports each embedded `META-INF/maven/*/pom.properties` as an `app.jar (shaded: group:artifact:version)` entry. osv-scanner's default `scan source` plugins (lockfile, sbom, directory) do not read a JAR ("No package sources found"), so the adapter adds the `artifact` preset, the default for image scanning, with `--x-plugins artifact`. The `x` prefix marks it as experimental, so it is checked again whenever the pinned version changes. osv-scanner applies the same preset to Go binaries (detected by the `\xff Go buildinf:` marker the Go linker writes), and `binary-go` lists osv-scanner. cdxgen uses its `jar` project type (`-t jar`). It describes the archive as one component and takes the identity from one of the embedded POMs, so on a merged JAR it finds one library. Other binaries stay unsupported (for dependency-check and cdxgen, everything that is not a Java archive; for osv-scanner, everything that is neither a Java archive nor a Go binary, such as BusyBox), and are reported as unsupported input. | dependency-check archive analyzer: https://dependency-check.github.io/DependencyCheck/analyzers/archive-analyzer.html and https://dependency-check.github.io/DependencyCheck/analyzers/jar-analyzer.html. osv-scanner presets (`artifact`: "Default for image scanning"): https://github.com/google/osv-scanner/blob/v2.7.1/docs/manual-plugin-selection.md, Java uber jars under "Supported Artifacts": https://github.com/google/osv-scanner/blob/v2.7.1/docs/supported_languages_and_lockfiles.md. cdxgen project types (JAR row: `jar`, `war`, `ear`): https://github.com/cdxgen/cdxgen/blob/v13.10.0/docs/PROJECT_TYPES.md |
| ORT | Go modules are fetched through Go's module proxy and checksum database instead of straight from each repository: GoMod option `forceDirectGoProxy=false`, with `GOPROXY=https://proxy.golang.org`, `GOSUMDB=sum.golang.org`, and a module cache kept between runs (`~/.cache/scab-ort-gomod`, override with `SCAB_ORT_GOMODCACHE`). By default ORT 101.0.0 sets `GOPROXY=direct` with an empty `GOPATH` on every run, only to read VCS origin data from the module cache. That timed out on app-caddy (595 modules in the module graph) and failed on every go-midsize run here (dropped git connections and a download that did not match `go.sum`), so ORT reported no components there. The resolved modules and versions come from `go mod graph`, `go mod why` and `go list` and every download is checked against `go.sum`, so only the packages' VCS fields can change, and scoring does not use them. ORT reports no declared licenses for Go modules, so the license axis is unchanged too. go-mod and go-vuln-subpackage give the same scores as before. The ground truth derivation (`truth/_lib/go.sh`) uses the same proxy. | GoMod.kt option description ("A flag to indicate whether to disable any proxy ... by setting the `GOPROXY` environment variable to "direct" ... In such cases the proxy should not be disabled"): https://github.com/oss-review-toolkit/ort/blob/101.0.0/plugins/package-managers/go/src/main/kotlin/GoMod.kt. Go defaults for `GOPROXY` and `GOSUMDB`: https://go.dev/ref/mod#environment-variables, https://go.dev/ref/mod#module-proxy, https://go.dev/ref/mod#checksum-database |
| ORT | `ort.analyzer.allowDynamicVersions=true`. Without it ORT refuses to analyze projects whose dependencies use version ranges and have no lockfile, and many fixtures leave the lockfile out on purpose. | Reference configuration (`analyzer: allowDynamicVersions`): https://github.com/oss-review-toolkit/ort/blob/101.0.0/model/src/main/resources/reference.yml |
| ORT | `GradleInspector` option `javaHome` set to a JDK 17 for every Gradle project (on the runner `$JAVA_HOME_17_X64`). By default ORT starts Gradle with its own Java (25 for ORT 101.0.0), which Gradle 8.x cannot run on. ORT does not pick a JDK from the Gradle wrapper version by itself, so a project that needs an older JDK, such as gradle-wrapper-legacy (Gradle 6.9), fails in the default profile either way. The recommended profile passes `javaVersion` for those (below). | GradleInspector.kt option descriptions ("By default, the same Java version as for ORT itself it used"): https://github.com/oss-review-toolkit/ort/blob/101.0.0/plugins/package-managers/gradle-inspector/src/main/kotlin/GradleInspector.kt |
| dependency-check | The Cargo Audit and PNPM Audit analyzers are turned off with `--disableCargoAudit` and `--disablePnpmAudit`. Both are on by default but need an external program (`cargo-audit`, `pnpm`). Without it they fail to initialize, the scan still exits normally, and the failure was recorded only in the report's `analysisExceptions`, so the cell read as "nothing found" (2026-12 round: app-bat, pnpm-workspace). `pnpm audit` also queries live data, which does not fit the frozen vulnerability DB. | CLI arguments (`--disableCargoAudit`, `--disablePnpmAudit`: "requires ... that pnpm is installed"): https://github.com/dependency-check/DependencyCheck/blob/v13.1.0/cli/src/site/markdown/arguments.md, Cargo Audit analyzer: https://github.com/dependency-check/DependencyCheck/blob/v13.1.0/src/site/markdown/analyzers/cargo-audit.md |
| trivy | The measurement job no longer downloads Go modules before the scan or installs the pinned Go version. With a module cache present trivy reads Go licenses from it, which changes the result, and the table below lists `go mod download` as not applied. The first 2026-12 publication filled the cache for the Go fixtures stored in the repository only, so app-caddy, which is fetched at run time, was measured without it in the same round. The Maven cache is still filled, because trivy would otherwise fetch the same POMs from Maven Central during the scan. | Go license detection needs modules "in local cache beforehand": https://github.com/aquasecurity/trivy/blob/v0.77.0/docs/guide/coverage/language/golang.md |

What ORT runs: in both profiles the adapter runs only `ort analyze` and the CycloneDX reporter. The scanner, advisor and evaluator stages are not run (see the settings we did not change below), so ORT's licenses are the declared licenses from package metadata, and ORT is not scored on vulnerabilities. The default profile passes no repository configuration, so ORT reports every scope, test and development dependencies included. The recommended profile adds scope excludes.

## Recommended profile settings

| Tool | Setting | Applies to | Source |
|---|---|---|---|
| syft | `--enrich all` | Source inputs | `syft scan --help` (1.57.2): "enable package data enrichment from local and online sources (options: all, golang, java, javascript, python, vcpkg)". `syft config`: "By default all enrichment is disabled". https://github.com/anchore/syft/tree/v1.57.2 |
| OSV-SCALIBR | `--plugins=default,transitivedependency/pomxml,transitivedependency/requirements --allow-unsafe-plugins` | Source inputs | README: the binary runs the recommended plugins by default and more can be enabled with `--plugins` (https://github.com/google/osv-scalibr/blob/v0.5.4/README.md). The Enrichers table lists both transitive dependency plugins, `pomxml` marked unsafe (https://github.com/google/osv-scalibr/blob/v0.5.4/docs/supported_inventory_types.md). `default` is the same set as running without `--plugins`. |
| cdxgen | Run in the official image that carries the JDK the build needs: `ghcr.io/cdxgen/cdxgen-java11:13.9.0@sha256:7b8593365f865b687f75c1c9792b1493cc9e14591506b3ef9f2168adf46ed861` or `ghcr.io/cdxgen/cdxgen-temurin-java25:13.9.0@sha256:10b995b049a601623b7c965350cdbe3af60a3ff302499d09b2e326b6d2a74854`. The images carry cdxgen 13.9.0, while `tools.lock` pins 13.10.0 for the published default profile. | Gradle sources that need a specific JDK (rule below) | docs/ADVANCED.md, "Legacy dotnet and Java projects" ("For Java projects that require a specific runtime, use the custom images") and "Scenario B: legacy Java project": https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/ADVANCED.md |
| ORT | A repository configuration with scope excludes, passed with `--repository-configuration-file` (written to the work directory, never into the fixture). The patterns are the union of ORT's own examples: `test.*`, `.*Test.*`, `test`, `provided`, `devDependencies`, `dev-dependencies`, `build-dependencies`, `require-dev`, `vendor`. | Source inputs | Repository configuration, "Excluding Scopes": https://oss-review-toolkit.org/ort/docs/configuration/ort-yml. Example files: https://github.com/oss-review-toolkit/ort/tree/101.0.0/examples. ORT leaves excluded packages out of its CycloneDX report (packages marked `scope: excluded` would also be left out by scoring). |
| ORT | `GradleInspector` option `javaVersion=<N>` | Gradle sources that need a specific JDK (rule below) | GradleInspector.kt option description ("The version of Java to use when analyzing projects", overrides `javaHome`): https://github.com/oss-review-toolkit/ort/blob/101.0.0/plugins/package-managers/gradle-inspector/src/main/kotlin/GradleInspector.kt |
| BomLens | `BOMLENS_ANDROID_R8=1` | Android sources | docs/reference/docker-image.md: builds the minified release variant with R8 and leaves out release classpath libraries none of whose classes R8 keeps: https://github.com/sktelecom/bomlens/blob/main/docs/reference/docker-image.md. Versions that do not know the variable ignore it. |

The JDK a Gradle build needs is read from the fixture's own files with one rule for all inputs, so nobody picks an image per fixture by hand:

1. A toolchain declaration in the build script (`JavaLanguageVersion.of(N)`) means JDK N.
2. Otherwise, a Gradle wrapper older than 7.3 means JDK 11, because running Gradle on JDK 17 needs Gradle 7.3 or later and JDK 11 works from Gradle 5.0 (https://docs.gradle.org/current/userguide/compatibility.html).
3. Otherwise the tool keeps its default JDK.

When the cdxgen image runs behind a TLS-intercepting proxy, the adapter mounts the PEM file named by `NODE_EXTRA_CA_CERTS` and the Java trust store named by `SCAB_JAVA_TRUSTSTORE` (password `SCAB_JAVA_TRUSTSTORE_PASSWORD`, default `changeit`) read-only.

## Not changed, and why

| Tool | Setting considered | Reason |
|---|---|---|
| syft | `SYFT_JAVA_RESOLVE_TRANSITIVE_DEPENDENCIES=true` | The documentation describes it for packages found inside archives. On a Maven source it pulls in test and optional dependencies of dependencies, which are not in the built artifact. |
| cdxgen | `--required-only` | Documented, but its effect depends on the ecosystem: for Go it marks `// indirect` modules optional, so recall drops sharply. Turning it on per ecosystem would be our own judgment. |
| dependency-check | OSS Index analyzer | Requires an account, and its live data does not match the frozen vulnerability DB snapshot. |
| dependency-check | Official Gradle and Maven plugins | Needs plugin injection into the build scripts, a matching JDK and network access. Too invasive for a benchmark that does not change its inputs. |
| grype | none | The defaults are the documented recommendation (language packages are not matched by CPE by default). |
| ScanCode Toolkit | none | No documented setting improves license detection beyond `--license`. |
| trivy | Downloading dependencies before the scan (`npm ci`, `go mod download`) | Documented for license detection, but it changes the input rather than the tool's settings. |
| ORT | Scanner stage (ScanCode on downloaded sources) | Documented, but it downloads every source archive and is very slow. Left out for now. |

## Run diagnostics

Some tools exit normally while reporting that part of the scan failed. The runner records this next to the results in `diagnostics.json`, and diagnostics never change scores. A cell with an ERROR item, a failed exit or a partial marker is shown in the data as `partial`.

The two copies differ. `results/private/diagnostics.json` keeps the exit code, signal or timeout, the last lines of standard error, and every problem the tool reported (ORT analyzer issues, osv-scanner failed resolution, dependency-check analysis exceptions, ScanCode Toolkit file errors, warnings in logs). The published `results/public/diagnostics.json` carries only the exit code, signal, timeout, `partial`, a hash of the raw output, and short items read from the raw output itself. Standard error, log lines and messages seen only during the run are not published, and publishing fails if a standard error field is present. URLs outside public package registries, internal hosts, private IP addresses, home paths and values that look like credentials are removed from messages.

Rescoring rebuilds the items that come from raw outputs and keeps what only the run could see while the raw output is unchanged, so rows measured before this record existed have only the former.

## Reproducing a round's measurement

Official results come from the [measure workflow](../.github/workflows/measure.yml). Installing the tools is not enough: each tool needs the preparation below, and if one step is missing a score can drop without any error. The workflow file is the authority when this table and the file differ.

Common to all tools: an `ubuntu-24.04` runner (linux/amd64), Node.js 22, `npm ci`, Temurin JDK 17 and 25, the round's frozen vulnerability database in `SCAB_VULN_DB_DIR` with its date in `SCAB_VULN_DB_DATE`, and `npx tsx runner/cli.ts run --only <tool> --no-merge`. Tool versions come from `tools.lock`.

| Tool | Preparation | Settings |
|---|---|---|
| syft, grype, osv-scanner | `sh scripts/install-tools.sh <tool>` | |
| osv-scalibr | `sh scripts/install-tools.sh scalibr` (needs Go) | |
| trivy | `sh scripts/install-tools.sh trivy`, `sh scripts/warm-build-cache.sh maven` | Do not install the pinned Go or download Go modules |
| cdxgen | `sh scripts/install-tools.sh cdxgen`, bundler 4.1.1, `sh scripts/warm-build-cache.sh maven gradle` | `JAVA_HOME` = JDK 17, a writable `GEM_HOME` |
| ORT | `sh scripts/install-tools.sh ort scancode`, python-inspector 0.15.4 with setuptools 84.2.1, Conan 2.35.0, pnpm 10.34.9, Bun, Go 1.27.5, Python 3.11.18, `sh scripts/warm-build-cache.sh maven gradle` | `SCAB_ORT_JAVA_HOME` = JDK 25, `SCAB_ORT_GRADLE_JAVA_HOME` = JDK 17 |
| dependency-check | `sh scripts/install-tools.sh dependency-check`, `sh scripts/warm-build-cache.sh maven` | |
| ScanCode Toolkit | `sh scripts/install-tools.sh scancode` with Python 3.11.18 (installs into `.tools-venv`) | |
| BomLens | Check out the `tools.lock` release of BomLens into `$HOME/projects/bomlens`, and build its Android SDK image as `bomlens-android-sdk34:latest` | `SCAB_BOMLENS_TAG`; run `license-mix` and `src-licenses` again with `SCAB_BOMLENS_DEEP_LICENSE=1` |

The host tool versions seen by each tool's run (JDK, Maven, Gradle, Python, pnpm, cargo and so on) are recorded in `results/public/run-info.json` under `hostTools`. Run records made before this field was added, including round 2026-12, do not have it. These are recorded but not pinned: Maven, Gradle, npm, Bun, Ruby, cargo, Composer, Docker, Go outside the ORT job (the osv-scalibr build uses the Go version in that release's go.mod, or the runner's Go if it cannot be read), Python outside the ORT and ScanCode Toolkit jobs, and the runner image version (`ubuntu-24.04` fixes only the OS line).

Limits of rerunning:

- The frozen database is a CI artifact of the measurement run. It can be downloaded with a GitHub login and expires after 90 days. A past day's database cannot be rebuilt (see [methodology](methodology.md#vulnerability-db-snapshot)).
- Two paths read live data even with a frozen database: dependency-check's NPM Audit analyzer and osv-scanner's transitive dependency resolution. Results on the affected fixtures can change over time.
- Rescoring the published raw outputs with `npm run score` needs none of the above and is always possible.

## Proposing better settings

If you maintain one of these tools, or know a documented setting that gives a more accurate result for the benchmark's goal (the components of the built artifact), please open a pull request that changes the adapter and this page, with a link to the documentation it relies on.
