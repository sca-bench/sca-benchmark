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
| fixtures | `binary-go` now also runs trivy, grype and OSV-SCALIBR, and `binary-busybox` also runs grype, because their documentation covers these inputs (trivy rootfs for Go binaries, grype through syft's `go-module-binary-cataloger` and `binary-classifier-cataloger`, OSV-SCALIBR's `go/binary` extractor). osv-scanner reads binaries only through the experimental `artifact` plugin preset. It was first left out for that reason, and is now added too (next round), so that JAR and Go binary inputs follow the same rule (see the row below). | trivy table above, `syft cataloger list` (1.57.2), https://github.com/google/osv-scalibr/blob/v0.5.4/docs/supported_inventory_types.md |
| dependency-check, osv-scanner, cdxgen | Binary inputs that are a single Java archive (JAR, WAR, EAR) are now scanned, so the merged JAR fixtures (maven-uber-jar, maven-uber-jar-bare, maven-shade-relocated, maven-patched-fork) are measured by these three tools as well. dependency-check scans the file with `--scan <jar>`, as its archive and JAR analyzers do by default, and reports each embedded `META-INF/maven/*/pom.properties` as an `app.jar (shaded: group:artifact:version)` entry. osv-scanner's default `scan source` plugins (lockfile, sbom, directory) do not read a JAR ("No package sources found"), so the adapter adds the `artifact` preset, the default for image scanning, with `--x-plugins artifact`. The `x` prefix marks it as experimental, so it is checked again whenever the pinned version changes. osv-scanner applies the same preset to Go binaries (detected by the `\xff Go buildinf:` marker the Go linker writes), and `binary-go` lists osv-scanner from the next round. cdxgen uses its `jar` project type (`-t jar`). It describes the archive as one component and takes the identity from one of the embedded POMs, so on a merged JAR it finds one library. Other binaries stay unsupported (for dependency-check and cdxgen, everything that is not a Java archive; for osv-scanner, everything that is neither a Java archive nor a Go binary, such as BusyBox), and are reported as unsupported input. | dependency-check archive analyzer: https://dependency-check.github.io/DependencyCheck/analyzers/archive-analyzer.html and https://dependency-check.github.io/DependencyCheck/analyzers/jar-analyzer.html. osv-scanner presets (`artifact`: "Default for image scanning"): https://github.com/google/osv-scanner/blob/v2.7.1/docs/manual-plugin-selection.md, Java uber jars under "Supported Artifacts": https://github.com/google/osv-scanner/blob/v2.7.1/docs/supported_languages_and_lockfiles.md. cdxgen project types (JAR row: `jar`, `war`, `ear`): https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/PROJECT_TYPES.md |
| ORT | Go modules are fetched through Go's module proxy and checksum database instead of straight from each repository: GoMod option `forceDirectGoProxy=false`, with `GOPROXY=https://proxy.golang.org`, `GOSUMDB=sum.golang.org`, and a module cache kept between runs (`~/.cache/scab-ort-gomod`, override with `SCAB_ORT_GOMODCACHE`). By default ORT 101.0.0 sets `GOPROXY=direct` with an empty `GOPATH` on every run, only to read VCS origin data from the module cache. That timed out on app-caddy (595 modules in the module graph) and failed on every go-midsize run here (dropped git connections and a download that did not match `go.sum`), so ORT reported no components there. The resolved modules and versions come from `go mod graph`, `go mod why` and `go list` and every download is checked against `go.sum`, so only the packages' VCS fields can change, and scoring does not use them. ORT reports no declared licenses for Go modules, so the license axis is unchanged too. go-mod and go-vuln-subpackage give the same scores as before. The ground truth derivation (`truth/_lib/go.sh`) uses the same proxy. | GoMod.kt option description ("A flag to indicate whether to disable any proxy ... by setting the `GOPROXY` environment variable to "direct" ... In such cases the proxy should not be disabled"): https://github.com/oss-review-toolkit/ort/blob/101.0.0/plugins/package-managers/go/src/main/kotlin/GoMod.kt. Go defaults for `GOPROXY` and `GOSUMDB`: https://go.dev/ref/mod#environment-variables, https://go.dev/ref/mod#module-proxy, https://go.dev/ref/mod#checksum-database |
| dependency-check | The Cargo Audit and PNPM Audit analyzers are turned off with `--disableCargoAudit` and `--disablePnpmAudit`. Both are on by default but need an external program (`cargo-audit`, `pnpm`). Without it they fail to initialize, the scan still exits normally, and the failure was recorded only in the report's `analysisExceptions`, so the cell read as "nothing found" (2026-12 round: app-bat, pnpm-workspace). `pnpm audit` also queries live data, which does not fit the frozen vulnerability DB. | CLI arguments (`--disableCargoAudit`, `--disablePnpmAudit`: "requires ... that pnpm is installed"): https://github.com/dependency-check/DependencyCheck/blob/v13.1.0/cli/src/site/markdown/arguments.md, Cargo Audit analyzer: https://github.com/dependency-check/DependencyCheck/blob/v13.1.0/src/site/markdown/analyzers/cargo-audit.md |
| trivy | The measurement job no longer downloads Go modules before the scan or installs the pinned Go version. With a module cache present trivy reads Go licenses from it, which changes the result, and the table below lists `go mod download` as not applied. The first 2026-12 publication filled the cache for the Go fixtures stored in the repository only, so app-caddy, which is fetched at run time, was measured without it in the same round. The Maven cache is still filled, because trivy would otherwise fetch the same POMs from Maven Central during the scan. | Go license detection needs modules "in local cache beforehand": https://github.com/aquasecurity/trivy/blob/v0.77.0/docs/guide/coverage/language/golang.md |

## Recommended profile settings

| Tool | Setting | Applies to | Source |
|---|---|---|---|
| syft | `--enrich all` | Source inputs | `syft scan --help` (1.57.2): "enable package data enrichment from local and online sources (options: all, golang, java, javascript, python, vcpkg)". `syft config`: "By default all enrichment is disabled". https://github.com/anchore/syft/tree/v1.57.2 |
| OSV-SCALIBR | `--plugins=default,transitivedependency/pomxml,transitivedependency/requirements --allow-unsafe-plugins` | Source inputs | README: the binary runs the recommended plugins by default and more can be enabled with `--plugins` (https://github.com/google/osv-scalibr/blob/v0.5.4/README.md). The Enrichers table lists both transitive dependency plugins, `pomxml` marked unsafe (https://github.com/google/osv-scalibr/blob/v0.5.4/docs/supported_inventory_types.md). `default` is the same set as running without `--plugins`. |
| cdxgen | Run in the official image that carries the JDK the build needs: `ghcr.io/cdxgen/cdxgen-java11:13.9.0@sha256:7b8593365f865b687f75c1c9792b1493cc9e14591506b3ef9f2168adf46ed861` or `ghcr.io/cdxgen/cdxgen-temurin-java25:13.9.0@sha256:10b995b049a601623b7c965350cdbe3af60a3ff302499d09b2e326b6d2a74854` | Gradle sources that need a specific JDK (rule below) | docs/ADVANCED.md, "Legacy dotnet and Java projects" ("For Java projects that require a specific runtime, use the custom images") and "Scenario B: legacy Java project": https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/ADVANCED.md |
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

## Proposing better settings

If you maintain one of these tools, or know a documented setting that gives a more accurate result for the benchmark's goal (the components of the built artifact), please open a pull request that changes the adapter and this page, with a link to the documentation it relies on.
