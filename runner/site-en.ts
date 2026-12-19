// English text for the leaderboard (runner/site.ts). Korean originals stay in site.ts; keep keys and order in step with them.
export type Spec = [string, string][];

export const CATEGORY_NOTE_EN: Record<"source" | "dependency" | "image" | "firmware" | "aibom" | "reachability", Spec> = {
  source: [
    ["Target", "Plain source code with no package manifest"],
    ["Differentiator", "Ability to read licenses written inside files"],
    ["Result", "Only scancode and bomlens detect them. Tools that read packages find 0"],
  ],
  dependency: [
    ["Target", "Per-language dependency declarations and lockfiles"],
    ["Differentiator", "Whether a lockfile is present, and how well each ecosystem is resolved"],
    ["Result", "Tools that resolve the build come close to the actual shipped result. Tools that report every declaration have lower precision"],
  ],
  image: [
    ["Target", "OS packages installed in an image and their vulnerabilities"],
    ["Differentiator", "Whether backports are taken into account through the distro security database"],
    ["Result", "Tools that match only against upstream version ranges also report vulnerabilities that are already fixed"],
  ],
  firmware: [
    ["Target", "Binaries and firmware without source code"],
    ["Differentiator", "File identification, reading Go build information, unpacking firmware"],
    ["Result", "Results split by which of these three capabilities a tool has"],
  ],
  aibom: [
    ["Target", "Six AI model files in different formats (GGUF, safetensors, ONNX, pickle, PyTorch). Two of them use dangerous serialization that runs code when loaded"],
    ["Differentiator", "Whether the tool finds models as components, identifies the format correctly, and marks dangerous serialization separately from ordinary pickle"],
    ["Basis", "The model cluster (name, format) and the security attribute cluster of the G7 AI SBOM minimum elements"],
  ],
  reachability: [
    ["Target", "Programs that use a vulnerable version of a Go module, one calling the vulnerable function and one not calling it. Both as source and as a built binary"],
    ["Differentiator", "Whether the tool keeps vulnerabilities that are actually called and filters out those that are not called or not linked (the VEX not_affected verdict)"],
    ["How to read", "If called vulnerabilities kept is below 100%, real risk is hidden, so check it before noise reduction. Tools without a verdict feature show 100% kept and 0% filtered"],
  ],
};

export const FIXTURE_DESC_EN: Record<string, Spec> = {
  "rust-cargo": [
    ["Input", "Rust binary project. Dependencies declared in Cargo.toml; the version-pinning Cargo.lock is left out on purpose"],
    ["Ground truth", "Matched by crate name. Cargo.toml uses semver ranges, so the actual versions drift"],
    ["Differentiator", "Whether crates are found without Cargo.lock. syft detects 0"],
  ],
  "cpp-conan": [
    ["Input", "C/C++ project. Conan 2 conanfile.txt with 3 libraries and a build tool (ninja), no lockfile, static linking"],
    ["Ground truth", "The 4 libraries actually linked into the executable (the transitive zlib is set by a range and matched by name). The build tool is excluded"],
    ["Differentiator", "Whether the tool reads C/C++ package manager input, finds transitive dependencies, and excludes build tools"],
  ],
  "go-mod": [
    ["Input", "Go project. Versions pinned in go.mod and go.sum"],
    ["Ground truth", "What is actually linked for the build target linux/amd64"],
    ["Differentiator", "Whether the tool reports every declaration or only what is actually linked"],
  ],
  "go-midsize": [
    ["Input", "Source of a real Go program (glow v3.1.0). Versions pinned in go.mod and go.sum"],
    ["Ground truth", "The 68 modules actually linked for the build target linux/amd64"],
    ["Differentiator", "Whether the tool finds everything at scale, and excludes windows-only and test dependencies that appear only in go.sum"],
  ],
  "app-caddy": [
    ["Input", "Source of the real application Caddy v2.11.9 (remote source pinned by commit and archive sha256). go.mod and go.sum as in the original repository"],
    ["Ground truth", "The 155 modules whose code remains in the ./cmd/caddy executable for the build target linux/amd64"],
    ["Differentiator", "Whether the tool finds everything at application scale, excludes test, development tool, windows-only, and linker-removed modules, and reports every license of compound-licensed modules"],
  ],
  "app-saleor": [
    ["Input", "Source of the real application Saleor 3.23.54 (remote source pinned by commit and archive sha256). pyproject.toml and uv.lock as in the original repository"],
    ["Ground truth", "The 151 distributions installed by a production install (--no-dev) from uv.lock for the build target linux/amd64 with Python 3.12"],
    ["Differentiator", "Whether the tool excludes, at application scale, the 83 development-group packages in uv.lock, windows-only entries, and the release-tool npm lockfile, and reports non-standard license metadata as SPDX"],
  ],
  "java-maven": [
    ["Input", "Java Maven project"],
    ["Ground truth", "The compile and runtime scopes that go into the shipped artifact"],
    ["Differentiator", "Whether pom.xml is resolved with Maven and the test and provided scopes are filtered out"],
  ],
  "gradle-lock": [
    ["Input", "Java Gradle project. Versions pinned down to transitive dependencies with gradle.lockfile"],
    ["Differentiator", "Whether pinned dependencies are read accurately"],
  ],
  "gradle-nolock": [
    ["Input", "Java Gradle project. No version-pinning lockfile"],
    ["Differentiator", "Whether the build is resolved to find transitive dependencies"],
  ],
  "android-app": [
    ["Input", "Android app source. Android Gradle Plugin build, no lockfile"],
    ["Ground truth", "The actual contents of the release APK with R8 shrinking enabled"],
    ["Differentiator", "Whether dependencies that do not go into the build are filtered out"],
  ],
  "android-flavor": [
    ["Input", "Android app source. Gradle product flavors that build a free edition (free) and a paid edition (paid) from one codebase"],
    ["Ground truth", "Dependencies per shipped edition"],
    ["Differentiator", "Whether libraries used only by the paid edition are kept out of the free edition"],
  ],
  "node-lock": [
    ["Input", "Node.js (npm) project. Versions pinned in package-lock.json"],
    ["Differentiator", "Whether pinned dependencies are read accurately"],
  ],
  "npm-nolock": [
    ["Input", "Node.js (npm) project. Only package.json, no lockfile"],
    ["Differentiator", "Whether installation is resolved to find transitive dependencies"],
  ],
  "npm-vuln-pinned": [
    ["Input", "Node.js (npm) project. A vulnerable version of lodash is pinned"],
    ["Differentiator", "Whether the tool finds the vulnerability and suggests a fixed version"],
  ],
  "maven-vuln-pinned": [
    ["Input", "Maven project. commons-fileupload 1.4 and httpclient 4.5.12 pinned, with junit 4.12 in test scope"],
    ["Ground truth", "6 runtime components and all 5 applicable CVEs (including 2 in the transitive commons-io). The junit CVE is not in the shipped artifact, so reporting it is a false positive"],
    ["Differentiator", "Whether the tool finds vulnerabilities in transitive dependencies and excludes test-scope vulnerabilities"],
  ],
  "maven-shaded-dependency": [
    ["Input", "Maven project whose only direct dependency is grpc-netty-shaded 1.70.0, which embeds Netty under a renamed (relocated) package"],
    ["Ground truth", "16 runtime components, the 17 originals embedded in the JAR (grpc-netty, Netty 4.1.110.Final modules, netty-tcnative, and jctools-core, which Netty itself embeds) and all 39 applicable CVEs. No POM declares the embedded originals"],
    ["Differentiator", "Whether components embedded inside a dependency JAR and their vulnerabilities are found under their original coordinates. Dependency resolution alone reaches at most half the components and 2 CVEs"],
  ],
  "npm-vuln-transitive": [
    ["Input", "Node.js (npm) project. Vulnerable versions pinned in transitive dependencies under 3 non-vulnerable direct dependencies (including nested installs of the same name), with lodash as a dev dependency"],
    ["Ground truth", "9 production components and all applicable CVEs. CVEs in dev dependencies and withdrawn advisories are false positives"],
    ["Differentiator", "Whether the tool finds vulnerabilities in transitive and nested installs, and excludes dev dependencies and withdrawn advisories"],
  ],
  "py-vuln-pinned": [
    ["Input", "Python project. requests 2.31.0, jinja2 3.1.2 and their transitive dependencies pinned with == in requirements.txt"],
    ["Ground truth", "7 installed components and all 8 applicable CVEs"],
    ["Differentiator", "Vulnerability false positives and false negatives, and suggested fixed versions"],
  ],
  "license-metadata-hard": [
    ["Input", "Python project. 12 packages pinned with uv.lock. Packages whose license metadata is empty, non-standard, or different from the LICENSE text"],
    ["Ground truth", "Licenses based on the LICENSE text in the shipped artifact (including dual licenses and exception expressions). Only the license axis is scored"],
    ["Differentiator", "Whether the tool copies the metadata string as is, or reads the license file to decide"],
  ],
  "py-pinned": [
    ["Input", "Python project. requirements.txt pins versions for only 4 direct dependencies; the 7 transitive ones are not pinned"],
    ["Ground truth", "11 packages as resolved by pip. Direct dependencies are matched by version, transitive ones by name"],
    ["Differentiator", "Separates tools that read only direct declarations from tools that resolve transitive dependencies"],
  ],
  "py-range": [
    ["Input", "Python project. Dependencies declared with version ranges (>=) in requirements.txt"],
    ["Differentiator", "Whether the actually installed version is determined from the range"],
  ],
  "binary-busybox": [
    ["Input", "Statically linked ELF executable (busybox)"],
    ["Differentiator", "Whether open source inside an executable is identified without source code"],
  ],
  "binary-go": [
    ["Input", "Statically linked Go executable (CGO_ENABLED=0)"],
    ["Ground truth", "cobra and pflag, which are actually included in the build. mousetrap is windows-only and excluded"],
    ["Differentiator", "Whether modules and versions are read from the build information embedded in the binary"],
  ],
  "maven-uber-jar": [
    ["Input", "One uber JAR built from a Maven application with maven-shade-plugin (no relocation). The pom.properties of each library under META-INF/maven is kept"],
    ["Ground truth", "The 6 libraries whose classes are in the JAR (2 of them transitive) and all 3 applicable CVEs. Provided and test scope dependencies remain only as declarations in the project pom.xml and are false positives"],
    ["Differentiator", "Whether libraries and their vulnerabilities are found inside a merged JAR, and whether dependencies that are only declared are excluded"],
  ],
  "maven-uber-jar-bare": [
    ["Input", "The same JAR as maven-uber-jar with only META-INF/maven and MANIFEST.MF removed. No library name or version appears anywhere in the JAR"],
    ["Ground truth", "Same as maven-uber-jar (confirmed by matching class file SHA-1 against the original Maven Central JARs)"],
    ["Differentiator", "Whether libraries are identified from class content without metadata. The difference from maven-uber-jar shows how much a tool depends on metadata"],
  ],
  "maven-shade-relocated": [
    ["Input", "One JAR of the same application as maven-uber-jar, merged with maven-shade-plugin while relocating the library packages under scab.shaded. The pom.properties under META-INF/maven is kept"],
    ["Ground truth", "Same as maven-uber-jar (6 libraries and 3 applicable CVEs), confirmed by matching the javap output of the classes, with the relocation undone, against the original Maven Central JARs"],
    ["Differentiator", "Whether libraries and their vulnerabilities are found after their packages are renamed. The difference from maven-uber-jar shows the effect of relocation"],
  ],
  "maven-patched-fork": [
    ["Input", "One uber JAR of the same application as maven-uber-jar. commons-text 1.9 was rebuilt from source with the CVE-2022-42889 fix backported, keeping the coordinates, the version (1.9) and pom.properties of the Maven Central release"],
    ["Ground truth", "The same 6 libraries as maven-uber-jar. 2 applicable CVEs; CVE-2022-42889 is a false positive because the fix is in the shipped code (confirmed with javap and at run time that the default interpolator has no script, dns or url lookup)"],
    ["Differentiator", "Whether a library whose version is in the vulnerable range but carries the fix is not reported, and whether a recompiled library with different class bytes is still identified"],
  ],
  "npm-nonshipped": [
    ["Input", "npm project. The root lockfile has the production dependency debug and the dev dependency is-number. Subpackages with their own lockfiles under examples/ and test/"],
    ["Ground truth", "Only debug and ms, which go into the shipped artifact"],
    ["Differentiator", "Whether example and test manifests and dev dependencies are excluded"],
  ],
  "bun-lock": [
    ["Input", "Bun text lockfile (bun.lock)"],
    ["Ground truth", "debug, ms. The dev dependency is-number is excluded"],
    ["Differentiator", "Whether the new lockfile format is read"],
  ],
  "pnpm-workspace": [
    ["Input", "pnpm workspace (pnpm-lock.yaml v9). Two packages reference each other"],
    ["Ground truth", "debug, ms, kind-of. Root dev dependencies and the workspace packages themselves are excluded"],
    ["Differentiator", "Whether the whole workspace is read and dev dependencies are excluded"],
  ],
  "uv-lock": [
    ["Input", "uv project (pyproject.toml, uv.lock)"],
    ["Ground truth", "python-dateutil, six. iniconfig in the dev dependency group is excluded"],
    ["Differentiator", "Whether the uv lockfile is read and dependency groups are told apart"],
  ],
  "php-nolock": [
    ["Input", "PHP project with only composer.json"],
    ["Ground truth", "monolog/monolog 3.5.0, psr/log 3.0.2. require-dev is excluded"],
    ["Differentiator", "Whether Composer dependencies are resolved without a lockfile"],
  ],
  "ruby-nolock": [
    ["Input", "Ruby project with only a Gemfile"],
    ["Ground truth", "rack, mustermann, ruby2_keywords. The development and test groups are excluded"],
    ["Differentiator", "Whether Bundler dependencies are resolved without a lockfile"],
  ],
  "aibom-model-files": [
    ["Input", "Six AI model files: GGUF, safetensors, ONNX, 2 pickle files, PyTorch (pickle inside a zip)"],
    ["Ground truth", "One pickle file and the PyTorch file use dangerous serialization that calls builtins.eval when loaded. The other pickle file has no global references and is safe"],
    ["Differentiator", "Whether the tool finds the models and identifies the format, and tells dangerous serialization apart from ordinary pickle"],
  ],
  "go-reach-called": [
    ["Input", "Go source. Calls the affected function (ParseAcceptLanguage) of golang.org/x/text v0.3.7"],
    ["Ground truth", "CVE-2022-32149 is affected. The two CVEs in packages that do not go into the build are not_affected"],
    ["Differentiator", "Whether the tool keeps called vulnerabilities and filters out vulnerabilities in packages that are not linked"],
  ],
  "go-reach-uncalled": [
    ["Input", "Go source. Uses the same module but does not call the affected function"],
    ["Ground truth", "All three CVEs are not_affected"],
    ["Differentiator", "Whether the tool reports based on the module version alone or also checks whether the function is called"],
  ],
  "go-reach-called-bin": [
    ["Input", "Binary built from go-reach-called for linux/amd64"],
    ["Differentiator", "Whether the verdict is based on the binary's symbols and linked packages"],
  ],
  "go-reach-uncalled-bin": [
    ["Input", "Binary built from go-reach-uncalled for linux/amd64. The affected function is not in the symbol table"],
    ["Differentiator", "Whether the verdict is based on the binary's symbols and linked packages"],
  ],
  "firmware-busybox": [
    ["Input", "Firmware image. A squashfs file system containing busybox"],
    ["Differentiator", "Whether the firmware is unpacked to find the open source inside"],
  ],
  "firmware-openwrt": [
    ["Input", "x86/64 rootfs image of the official OpenWrt 25.12.6 release (squashfs compressed with gzip). 182 installed packages"],
    ["Differentiator", "Whether real shipped firmware is unpacked to find the contents recorded by the package manager"],
  ],
  "container-image": [
    ["Input", "Alpine container image"],
    ["Differentiator", "Whether OS packages installed in the image are found"],
  ],
  "image-debian-backport": [
    ["Input", "Container image. Includes packages where Debian applied security patches from upstream versions to the current version (backports)"],
    ["Differentiator", "Whether backported versions are identified and already-fixed vulnerabilities are filtered out"],
  ],
  "image-log4shell": [
    ["Input", "Container image. A vulnerable log4j-core 2.14.1 (Log4Shell) in the application library layer"],
    ["Differentiator", "Whether vulnerabilities in application libraries inside the image are found, without mixing in vulnerabilities from other artifacts"],
  ],
  "src-licenses": [
    ["Input", "Project with only source files. No package manifest"],
    ["Differentiator", "Whether licenses written inside files are read"],
  ],
  "license-mix": [
    ["Input", "A different license per file (MIT, Apache-2.0, GPL-3.0-only, BSD-3-Clause, ISC) and a compound expression (MIT OR Apache-2.0)"],
    ["Differentiator", "Whether licenses in file headers are identified and normalized to standard names (SPDX)"],
  ],
};

export const TOOL_TRAITS_EN: Record<string, string> = {
  syft: "SBOM generator: reads declaration files, lockfiles and images. It does not build, so it is weak on inputs without a lockfile. Detects binaries through file identification and Go build information",
  cdxgen: "SBOM generator: reads declaration files and lockfiles, and for Maven, Gradle, pip, Go, Rust and others calls the host package manager to resolve them (without that tool it cannot resolve)",
  trivy: "SBOM generator and vulnerability matcher: reads files. For images, takes backports into account through the distro security database",
  bomlens: "SBOM generator and vulnerability matcher: resolves installation and build (source uses the internal cdxgen result post-processed with cdxgen's scope markings, images use the internal syft, vulnerabilities use the Trivy database). Supports a firmware unpacking mode",
  "osv-scanner": "Vulnerability matcher (OSV.dev): lockfile based, with some static range resolution. Decomposes container images on its own",
  grype: "Vulnerability matcher: reports as components only the packages that have vulnerabilities (extracted with the built-in syft), so it is not scored on the component axis",
  "dependency-check": "Vulnerability matcher (NVD/CPE): identification based on file evidence. Reports npm with GHSA identifiers",
  scancode: "File-level license and copyright scanner: does not handle package dependencies",
  ort: "Toolkit of several stages (analyzer, scanner, advisor, evaluator): measured with the analyzer and CycloneDX reporter only, with no repository configuration. Resolves through each ecosystem's build tool and reports every scope, test and development dependencies included. Licenses are the declared licenses from package metadata (none for Go modules). Not scored on vulnerabilities because the advisor is not run",
};

export const GUIDE_EN: { group: string; situation: string; note: string }[] = [
  { group: "Source code", situation: "Java (Maven, Gradle)", note: "Whether the build is resolved and scopes are told apart, components embedded in a dependency JAR. Results diverge widely without a lockfile" },
  { group: "Source code", situation: "Android (Gradle)", note: "Whether only dependencies actually included in the shipped edition are picked out" },
  { group: "Source code", situation: "Node.js (npm)", note: "With a lockfile the tools converge; without one they diverge on install resolution" },
  { group: "Source code", situation: "Node.js (pnpm workspace, Bun)", note: "Whether new lockfile formats are read and dev dependencies are excluded" },
  { group: "Source code", situation: "Repositories mixed with example and test directories", note: "Whether manifests that are not shipped and dev dependencies are excluded" },
  { group: "Source code", situation: "Python (requirements.txt)", note: "Resolution of transitive dependencies and version ranges, vulnerability verdicts" },
  { group: "Source code", situation: "Python (uv.lock)", note: "Whether the uv lockfile is read, dev dependency groups are excluded, and licenses with poor metadata are determined" },
  { group: "Source code", situation: "PHP, Ruby (no lockfile)", note: "Whether dependencies are resolved without a lockfile and dev dependencies are excluded" },
  { group: "Source code", situation: "Go (go.mod)", note: "Difference between actual linking and the full declaration, recall at the scale of a real program and application" },
  { group: "Source code", situation: "C/C++ (Conan)", note: "Whether the conanfile is read, transitive dependencies are found, and build tools are excluded" },
  { group: "Source code", situation: "Rust (Cargo.toml)", note: "Whether crates are found without Cargo.lock" },
  { group: "Source code", situation: "Source without package files", note: "Detection of licenses in file headers" },
  { group: "Build artifacts", situation: "Container images", note: "OS package detection, backport handling, application layer vulnerabilities" },
  { group: "Build artifacts", situation: "Binaries", note: "File identification, reading build information, identifying libraries in a merged JAR (with and without metadata, relocated)" },
  { group: "Build artifacts", situation: "Firmware", note: "Whether the firmware file system is unpacked to find its contents" },
  { group: "AI", situation: "AI model files (mixed formats, including dangerous serialization)", note: "Model components, formats, marking of dangerous serialization" },
  { group: "Vulnerability verdicts", situation: "Uses a vulnerable module, with or without calling the affected function (Go)", note: "Whether VEX not_affected is determined through call analysis and link analysis" },
];

export const TEXT_EN: Record<string, { title: string; summary: string; points: Spec }> = {
  // RULES
  metrics: {
    title: "Metrics",
    summary: "Tool results are measured against ground truth derived from the actual build. There are five accuracy metrics, plus reachability and AI model file metrics added this round.",
    points: [
      ["Precision", "Share of what the tool reported that is correct. Drops with many false positives"],
      ["Recall", "Share of the ground truth the tool found. Drops with many false negatives"],
      ["F1", "Harmonic mean of precision and recall. The basis for comparing tools"],
      ["License match rate", "Share of components found by the tool whose ground-truth license it matched at the family level. Components it did not find are penalized on the component axis, so they are not counted here"],
      ["Remediation", "Share of ground-truth vulnerabilities for which the tool also gave a fixed version"],
      ["Called vulnerabilities kept", "Reachability. Share of vulnerabilities that are actually called (affected) that the tool kept as affected. Below 1 means real risk is hidden"],
      ["Uncalled vulnerabilities filtered", "Reachability. Share of vulnerabilities that are not called or not linked (not_affected) that the tool filtered out. Counted only when the tool found that package"],
      ["Model detection, format identification", "AI model files. Share of models found as components, and share where the format was also identified correctly"],
      ["Dangerous serialization detection", "AI model files. Share of files that run code when loaded that the tool marked as dangerous"],
      ["Worked example", "If a tool finds only 3 of 31 ground-truth items and all 3 are correct, precision is 3/3 but recall is 3/31 and F1 is 18%. Precision alone cannot compare tools"],
      ["Sample size", "Tables show counts instead of ratios. If the number of ground-truth items is not visible, 3 of 3 and 42 of 42 both read as 100%"],
    ],
  },
  "sbom-quality": {
    title: "SBOM quality",
    summary: "Measures how fully tool output fills the data fields of the CISA 2026 SBOM minimum elements (document version 2.1, 2026-07-29). This is a deterministic check that does not compare against ground truth, so it is kept separate from the accuracy metrics.",
    points: [
      ["Scope", "Raw output of tools that emit CycloneDX. Other formats (the native JSON of grype, osv-scanner, dependency-check) are not measured"],
      ["Metadata fields", "Author, author signature, data format, generation context (lifecycles), timestamp, tool name, tool version, SBOM version. Present or absent per document"],
      ["Component fields", "Producer (supplier or manufacturer), hash (algorithm and value), identifier, identifier syntax (purl-spec), license, name, version, dependency relationships. Share of components that fill each"],
      ["Overall", "Average of 16 fields. From the 17 CISA fields, data format name and version, and hash value and algorithm, are each merged into one field, and identifier syntax is added"],
      ["Limitation", "Checks only whether a field is filled, not whether the value is correct. Value accuracy is measured by the component and license metrics. File entries (type file) are excluded from components. Output with no components has nothing to measure and is left out of the quality summary (failing to report components is caught by the accuracy metrics)"],
    ],
  },
  "ground-truth": {
    title: "Ground truth basis",
    summary: "The ground truth is the actual build result of the shipped artifact.",
    points: [
      ["Basis", "The purpose of an SBOM is to know what is actually in the shipped software so you can respond to vulnerabilities"],
      ["Curation", "Written by people who check the actual linking and installation results for the build target. Anything not linked because of platform conditions is excluded"],
      ["Low precision", "Reporting things that are declared but do not go into the actual build lowers precision. This is not a tool defect but a report of what the source says, and by the purpose it is a fair evaluation"],
      ["Vulnerability precision", "Scored only when the ground truth contains every applicable CVE for that fixture (vulnComplete). Otherwise only recall is considered"],
    ],
  },
  "grade-tiers": {
    title: "Tool categories and reproducibility",
    summary: "Tools are split into three groups by what the tool is and where the result came from. Reproducibility follows from this.",
    points: [
      ["Open source", "We run these ourselves. Anyone can reproduce them with the same version, and only these appear on the public leaderboard"],
      ["Closed-source tools", "Tools whose source is not public (commercial products, and services offered free but with closed source). Holders of an account or license run them in their own environment. Hard to reproduce externally, and results are not published"],
      ["Vendor submission", "Raw output submitted by the vendor is rescored with the benchmark code. Even if the tool itself is open source, we do not run it, so it cannot be independently reproduced"],
    ],
  },
  notation: {
    title: "Notation",
    summary: "Counts are the main display, and percentages are used only where a count cannot be shown.",
    points: [
      ["Why counts", "11 of 20 fixtures have only 1 to 3 ground-truth items. As percentages the sample size disappears, so '1 of 1' reads as 100% and gives the impression that a tool is perfect in general"],
      ["Per-fixture tables", "Shown as correct count / total count. Only F1 is a percentage: it is a derived metric combining precision and recall and cannot be expressed as a count"],
      ["Category tables", "These combine several fixtures, so they use percentages, shown together with the number of ground-truth items the percentage covers"],
      ["0%", "Measured, but no result"],
      ["—", "Not measured, or nothing to measure (for example precision with 0 detections)"],
      ["⚠", "No score because of a run error. Excluded from averages"],
      ["Overall", "Average of the axis averages. Each axis is weighted equally even if the number of fixtures differs per axis. The number of fixtures is a property of benchmark coverage, not of tool quality"],
    ],
  },
  // REASONS
  "manifest-parser": {
    title: "Manifest parsers: what they cannot resolve and what they over-include",
    summary: "Tools that read declaration files and lockfiles diverge from the actual build result in two directions.",
    points: [
      ["Applies to", "Tools that read files, such as syft, trivy, grype"],
      ["Cannot resolve", "With abstract ranges (flask>=2.0 in py-range) or Gradle where transitive dependencies are resolved only by building (gradle-nolock), versions are not determined and no components are reported. Recall 0"],
      ["Over-inclusion", "They also report things that are declared but not linked into the actual build (the windows-only mousetrap in go-mod), which lowers precision"],
      ["Contrast", "bomlens and cdxgen, which resolve installation and build, have the advantage on both sides. osv-scanner does static range resolution"],
    ],
  },
  "go-mod-build-result": {
    title: "go-mod: the ground truth is the actual build result",
    summary: "Only what is actually linked for the build target linux/amd64 is taken as ground truth.",
    points: [
      ["Ground truth", "cobra, pflag. mousetrap is a windows-only transitive dependency that cobra imports only on windows, so it is excluded"],
      ["Verification", "Checked with GOOS=linux go list -deps, and compared against a windows build where it is included"],
      ["Result", "mousetrap is in the go.sum declarations, so manifest parsers over-include it (syft and osv-scanner precision 0.667, trivy 0.5). cdxgen and bomlens, which resolve the build, have precision and recall both 1"],
      ["Implication", "Since the purpose of an SBOM is the shipped contents, the latter is correct. This is where purpose-based scoring shows its ability to differentiate"],
    ],
  },
  "lockfile-convergence": {
    title: "With a lockfile, tools converge",
    summary: "When versions are pinned down to transitive dependencies, most tools give the same result.",
    points: [
      ["Observation", "In node-lock and gradle-lock, even manifest parsers find transitive dependencies"],
      ["Implication", "Differences between tools show only on inputs without a lockfile"],
    ],
  },
  "gradle-bom": {
    title: "Gradle BOM constraint false positive (jackson-bom)",
    summary: "A false positive that promotes dependency management metadata to a real component.",
    points: [
      ["Observation", "Build-resolving tools report jackson-bom as a component and precision drops to 0.75"],
      ["Cause", "The Gradle dependency graph contains a BOM (Bill of Materials) constraint"],
      ["Ground truth", "The BOM is treated as dependency management metadata and excluded"],
      ["Scope", "Common to build-resolving tools on the gradle fixtures"],
    ],
  },
  "grype-components": {
    title: "grype's components are a by-product of vulnerability matching",
    summary: "grype is a vulnerability matcher, not an SBOM generator.",
    points: [
      ["Cause", "Its output has no full artifacts list, only matches (vulnerabilities), so the adapter takes only vulnerability-matched packages as components"],
      ["Result", "On container-image, syft and trivy report 15/15 but grype reports 6/15"],
      ["Scoring", "Because this is not a full inventory, grype is scored on the vulnerability axis only, not the component axis"],
    ],
  },
  "distro-vs-upstream": {
    title: "Container vulnerabilities: distro security database versus upstream version matching",
    summary: "Distro packages often get backport patches that fix vulnerabilities without raising the version.",
    points: [
      ["Divergence", "Tools that follow the distro security database account for backports and are accurate. Tools that match upstream version ranges also report already-fixed CVEs, which are false positives"],
      ["Alpine", "On container-image, trivy reports 0 and grype 14. This is where the difference was first observed"],
      ["Debian", "On image-debian-backport both use tracker-based data, so trivy and grype both score 42/42 (precision and recall 1.0). Remediation also correctly gives the backport revision (3.0.20-1~deb12u2)"],
    ],
  },
  "osv-debian-offline": {
    title: "osv-scanner on Debian: from cache limitation to full marks",
    summary: "In round 1 it could not be measured at all; with the round 2 freeze it got full marks.",
    points: [
      ["Round 1", "In the 2026-06-30 snapshot, the offline cache had no Debian ecosystem, so it could not be measured. Not a tool defect but a limitation of the frozen cache"],
      ["Round 2", "In the 2026-07-03 freeze, refresh was improved to load the ecosystems of the image fixtures as well"],
      ["Normalization", "Distro record identifiers (DEBIAN-CVE-*, DSA links to upstream projects) are mapped back to CVEs"],
      ["Result", "Vulnerability precision and recall 1.0, remediation 1.0, on par with tools based on the distro security database. Components score 0.667 because it reports source package names"],
      ["2026-10 round", "Precision and recall 1.0 against 65 ground-truth items as well. OSV began grouping different GHSAs as aliases, so the adapter was fixed to take in every CVE among a record's aliases"],
    ],
  },
  "bomlens-os-vuln-zero": {
    title: "bomlens OS package vulnerabilities: from 0 to full detection",
    summary: "Issue reports from the benchmark led to two defects being identified and fixed in turn.",
    points: [
      ["First observation", "On image-debian-backport, bomlens reported 0 vulnerabilities. trivy run on its own reported 42"],
      ["First cause", "Trivy read the source package name used to look up distro security advisories only from its own SBOM-specific property (aquasecurity:trivy:SrcName), so rescanning a syft-style SBOM silently gave 0. Fixed by injecting the property from the purl in the normalization step (sbom-tools PR #311). The alpine path had the same cause"],
      ["Second cause", "The pipeline produces a CycloneDX 1.7 BOM, but the internal Trivy decoded only up to 1.6, and the failure was swallowed as a warning. Fixed with 1.7 decoding (PR #325) and better failure visibility (PR #326)"],
      ["Result", "On rescan, 42/42 (precision and recall 1.0), remediation 1.0"],
      ["2026-10 round", "The ground truth grew to 65 (23 CVEs from 2026 confirmed with the Debian tracker were added); recall 65/65, precision 0.985. The 1 false positive is a Debian LTS advisory number (DLA-4792-1), not a CVE, and trivy with the same engine shows the same"],
      ["Implication", "An example where the principle of measuring the actual tool, even when the internal engine is the same, led to tool improvements. Details in docs/bomlens-os-vuln-issue.md"],
    ],
  },
  "reach-verdicts": {
    title: "Reachability: three tools give verdicts, in different ways",
    summary: "The tools that filter out uncalled vulnerabilities are osv-scanner, bomlens and grype.",
    points: [
      ["osv-scanner", "Function-level verdicts from Go call analysis on source (--call-analysis=go). Correct on both source fixtures. Does not accept binary input"],
      ["grype", "Filters on binaries using symbols and linked packages. Correct on both binary fixtures, does not filter on source"],
      ["bomlens", "Runs govulncheck with --reachability, deciding by call graph for source and by symbols for binaries. Correct on all four fixtures (1.13.4; earlier versions had no verdict feature)"],
      ["No verdict", "trivy reports everything it finds as affected. It did not find the Go module in this binary, so it also missed the called vulnerability"],
      ["Scoring rule", "To count an unreported vulnerability as filtered, the tool must have found that package (anything it did not see is a miss)"],
    ],
  },
  "aibom-pickle": {
    title: "AI model files: the pickle family is where tools diverge",
    summary: "Both tools read GGUF, safetensors and ONNX; the difference is in pickle and PyTorch files.",
    points: [
      ["cdxgen", "With the AI type (-t ai) it reads the format and metadata of GGUF, safetensors and ONNX accurately. It does not report pickle and PyTorch files as components, so model detection is 0.50"],
      ["bomlens", "Identifies all 6 files with --model-file per file, and from picklescan results marks the 2 dangerous serialization files as unsafe and the ordinary pickle as clean"],
      ["Ground truth basis", "Being in pickle format alone is not treated as dangerous. A file is dangerous only if its content runs code when loaded"],
    ],
  },
  "syft-no-vuln": {
    title: "syft does not report vulnerabilities",
    summary: "It is for SBOM generation only, so its vulnerability axis is always 0.",
    points: [
      ["Declaration", "produces = component, license"],
      ["Vulnerabilities", "The job of matchers such as trivy, grype, osv-scanner, dependency-check"],
    ],
  },
  "cdxgen-npm-generic-dup": {
    title: "cdxgen 13.4.0 reports npm install results a second time as entries without versions",
    summary: "In an npm project without a lockfile, the same package appears twice.",
    points: [
      ["Symptom", "Besides normal entries such as pkg:npm/debug@4.3.1, it also reports 3 entries without versions such as pkg:generic/debug#node_modules/debug. Precision 0.5, F1 0.667 (13.2.0 scored 1.00)"],
      ["Verdict", "These are duplicate representations of the same package, but they are components the tool reported, so they count as false positives"],
    ],
  },
  "non-cve-id": {
    title: "Non-CVE identifiers are accepted as aliases",
    summary: "A vulnerability reported under a different identifier scheme is not penalized twice as both a false negative and a false positive.",
    points: [
      ["Background", "Some tools report with identifiers such as GHSA or NSWG-ECO-516"],
      ["Rule", "Each CVE in the ground truth has aliases recorded in the ground truth, and an alias match counts as a true positive"],
      ["Example", "On npm-vuln-pinned, dependency-check (NPM Audit path, reports only GHSA) has recall 1 and precision 1. It gives no fixed version, so remediation is 0"],
      ["Limitation", "Identifiers whose alias cannot be confirmed remain false positives. NSWG-ECO-516 was accepted as an alias of CVE-2020-8203 after checking the evidence (trivy and bomlens precision 1)"],
    ],
  },
  "jvm-scope": {
    title: "BomLens misclassified JVM direct dependencies as transitive (fixed)",
    summary: "Reported to sbom-tools and fixed. Below is the record of what was observed in earlier versions.",
    points: [
      ["Observation", "On Maven and Gradle, all direct dependencies were marked transitive. npm was correct, and running cdxgen directly was also correct"],
      ["Cause", "The scope signal was lost in the JVM build path of build-prep"],
      ["Impact", "No effect on the score (version matching), but it affects the scope accuracy of the SBOM"],
      ["History", "On remeasurement, direct dependencies in gradle-nolock and java-maven went from 0 to 1 (jackson-databind, log4j-core). Details in docs/bomlens-jvm-scope-issue.md"],
    ],
  },
  "tool-provenance": {
    title: "Agreement from the same engine is not independent verification",
    summary: "Some tools use another tool's engine internally.",
    points: [
      ["bomlens", "Vulnerabilities come from Trivy native output"],
      ["grype", "Components come from the built-in syft"],
      ["Implication", "Tools that share an engine giving the same result is not cross-verification. See docs/methodology.md"],
    ],
  },
  "file-license-scancode": {
    title: "File-level licenses are detected only by tools that scan files directly",
    summary: "Plain source without a manifest requires reading licenses from file headers.",
    points: [
      ["Applies to", "The source code category (src-licenses, license-mix)"],
      ["Detected", "scancode (pure file scan), bomlens (--deep-license, internal ScanCode). Both 1.0"],
      ["Not detected", "syft, trivy, grype, osv-scanner, cdxgen, dependency-check are package based, so with 0 components they also find 0 licenses"],
      ["History", "bomlens failed because its opt-in image (SBOM_DEEP_LICENSE=true) broke at build time (missing libicu-dev) and at run time (libarchive, libmagic symbols). After an issue report it was fixed and detected correctly on remeasurement (docs/bomlens-deep-license-issue.md)"],
      ["Implication", "Even though the internal engine is ScanCode, measuring the actual tool exposed an integration bug"],
    ],
  },
  "bomlens-range-dup": {
    title: "bomlens double-counted range dependencies (fixed)",
    summary: "It reported both the manifest lower bound and the installed version without merging them.",
    points: [
      ["Earlier observation", "For flask>=2.0 it reported both the lower bound (flask@2.0) and the installed version (flask@3.1.3) as components, and assigned vulnerabilities to the old lower-bound version, producing false positives. According to the BOM evidence, both versions came from requirements.txt"],
      ["Fix", "Once the installed version is determined, the manifest lower bound with versionSpecifiers is removed and the dependency graph is cleaned up. Limited to pkg:pypi; diamond dependencies in npm and maven are kept"],
      ["Result", "py-range components went from 16 to 12 (4 lower bounds removed), vulnerabilities from 21 to 0"],
      ["Details", "docs/bomlens-range-duplicate-issue.md"],
    ],
  },
  "image-scan": {
    title: "Container image scans: coverage and purl notation diverge",
    summary: "On the same image, tools differ in detection coverage and identifier notation.",
    points: [
      ["Complete", "syft and trivy find apk 15/15. bomlens also finds 15/15 through its internal syft (confirmed by measurement that the integration has no problem)"],
      ["False positives", "cdxgen has recall 1. It also reports file entries in the image (type: file), but from this round they are not counted as components. The remaining 4 false positives are the original source packages of installed packages (openssl and others) reported as separate components, so precision is 0.79"],
      ["Decomposition difference", "osv-scanner decomposes apk differently from syft (libc-dev versus libc-utils) and uses a non-standard purl (pkg:alpine:v3.18/), so 6/15. The adapter normalizes it to the standard pkg:apk/alpine/"],
      ["Complete (additional)", "osv-scalibr also 15/15"],
      ["By-product", "grype is a vulnerability matcher, so it reports only packages with vulnerabilities, 6/15"],
      ["Not supported", "dependency-check and scancode do not support image input, so they are left out of this category"],
    ],
  },
};
