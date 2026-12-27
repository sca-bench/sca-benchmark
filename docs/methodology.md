# Scoring Methodology Supplement: Sources of Vulnerabilities and Remediation, and Dependencies Between Tools

English | [한국어](methodology.ko.md)

This document records the sources and the dependencies between tools that you need to know when interpreting the vulnerability and remediation scores on the leaderboard. For the overall methodology (measurement axes, reproducibility grades, ground truth curation), see the repository guide (README.md). For how this method compares with published studies and other benchmarks, see [related-work.md](related-work.md).

## Component ground truth: the actual build result (the contents of the deliverable)

The ground truth is the actual build result for the build target: the components that are actually linked and installed. This follows from the purpose of an SBOM (knowing what is actually in the deliverable, in order to respond to vulnerabilities). Scanning source code together with the build is the most accurate way to know this, and reverse analysis of images and binaries is secondary. Therefore:

- Tools that resolve the build (for example bomlens, cdxgen with a build, dependency-check) can report only what is actually linked, which this ground truth rewards.
- Tools that read only the manifest and report a superset of declarations (syft, trivy, osv) also include things that are not in the actual build (for example, the Windows-only mousetrap in go-mod). This over-inclusion lowers their precision. This is a fair evaluation against the purpose, not a sign that the tool is wrong (it accurately reflects the source).
- Components that are not linked because of platform conditions are excluded from the component inventory (they drop out naturally because the ground truth is the build result). "Linked but not called" (reachability) is handled in the vulnerability axis, not the component axis.

The rationale is in fixtures.md (purpose) and README.md (core methodology). Image and binary fixtures measure the second-best option when no source is available (reverse analysis capability).

The scan target itself is not scored (it is neither a hit nor a false positive). For source fixtures, the main module is identified by `rootPurls` in the ground truth and excluded. For image fixtures, the image itself is identified as a `pkg:oci` component whose sha256 hash matches the hash pinned in the input (`input.ref`), and excluded. Whether a tool puts the scan target in the SBOM's `metadata.component` or in the component list is only a difference in notation, because the target is not one of the things it contains (introduced in the 2026-12 round).

## License match rate and scope labels

The license match rate counts only the components that the tool found. A ground truth component that the tool did not find is already penalized in the component axis, so counting it again as wrong in the license axis would penalize the same false negative twice (the principle of measuring one variable per axis). A cell with no found components has nothing to judge and is left out of the average. File-level license fixtures are the exception. They have no component axis, and finding licenses is itself what is measured, so licenses that were not found are counted as wrong. So that a tool that finds few and gets a high match rate is not hidden, the fixture table shows the number compared together with the number in the ground truth.

Wrong results for compared components fall into two kinds: the tool reported a license that differs from the ground truth (wrong), or the tool reported no license at all (missing). Both count as wrong in the score. For a person who receives the SBOM and decides on license obligations, an empty field needs to be checked again just like a wrong field. However, the cause and the response differ (missing usually means the tool does not collect licenses, while wrong is a problem with identification rules), so the license cell in the fixture detail table shows the missing count separately (scoring metric `licenseMissing`, from the 2026-12 round).

How a license is judged correct. Licenses are compared by family, not by exact SPDX identifier: a tool that reports a classifier such as "BSD License" or "Apache Software License" without the clause count or version is accepted for a ground truth of the same family. GPL, LGPL and AGPL keep their major version (GPL-2.0 and GPL-3.0 differ; "v3" is read as 3.0), a value without a version ("AGPL", "GNU Affero") matches any version of the same family, and AGPL is a family of its own, so AGPL-3.0-only does not match GPL-3.0-only (from 2026-12-20). An SPDX expression is read by its structure (`WITH` binds tighter than `AND`, which binds tighter than `OR`, and parentheses are followed), and a `WITH` exception does not change the family. Both the ground truth and the tool's values are expanded into disjunctive normal form (OR branches, each a set of licenses joined by `AND`; the values a tool gives for one component are taken together), and the license is correct when every branch of the tool's expression contains some branch of the ground truth, unless one of the tool's values joins different `OR` choices of the ground truth with an explicit `AND`. Several separate values are not taken as an explicit `AND`, because many tools list the choices of a dual license as separate entries. So a tool `OR` choice for a single or `AND` ground truth, a tool choice that is not in the ground truth, and a tool `AND` expression for a ground truth `OR` are not accepted. A value that cannot be read as an SPDX expression (unbalanced parentheses, a slash, a comma, lowercase `and` or `or`, or words mixed with operators) is judged by the earlier rule, as a set of terms with the operators ignored, so the judgment is never stricter than before. Before this change the operators were ignored, so `MIT OR Apache-2.0` from a tool matched a ground truth of `MIT AND Apache-2.0`. Rescoring the 2026-12 results with the new rules changed no score.

Limits to review in the next round. These rules still accept some answers that are not exactly right, and changing them changes scores, so they are left for the next round:
- Extra licenses are not penalized. A tool that reports the ground truth license plus another license is counted as correct.
- Families group the rest: `-only` and `-or-later`, the BSD clause count, and the Apache and MPL versions are not distinguished.
- Transitive components are matched by name with the version ignored (component axis).
- Vulnerabilities are matched by CVE identifier only; the package the tool attached the CVE to is not compared (vulnerability axis).

CycloneDX `scope: excluded` means the tool states that the component does not go into the deliverable (test-only or build-only). Since the ground truth is the contents of the deliverable, these entries are excluded from scoring for all tools. `scope: optional` is used with different meanings by different tools (cdxgen also sets it on Android runtime dependencies), so it is counted as is. BomLens post-processes its results using the scope labels (required, optional, excluded) of its internal cdxgen, so part of the difference between BomLens and cdxgen, which uses the same engine, comes from this post-processing.

However, in the CycloneDX specification `optional` means a component that is not needed at runtime. If this label is put on a component that actually goes into the deliverable, consumers that filter out `optional` (license notices, vulnerability gates) miss a real dependency. So the detection is accepted, but among the ground truth components found (TP), the number the tool labeled `optional` is counted separately as `scopeMislabeled` in the component axis (it is attached to the score only when there are such cases; otherwise read it as 0). `optional` on components outside the ground truth is not counted. A real component labeled `excluded` is dropped from scoring and already shows up as a false negative, so it is not included in this metric. In the 2026-12 round only cdxgen has such cases (mostly Go `// indirect` modules in app-caddy, go-midsize, go-vuln-subpackage and go-mod; also android-app and app-bookstack). In the 2026-10 round BomLens also had such cases in android-app and android-flavor.

## Defined negatives and the Youden index

Precision counts every reported component that is not in the ground truth, so it mixes two different mistakes: reporting something that is not in the input at all (for example a misread name) and reporting something that is declared in or resolved from the input but does not ship. The second kind can be listed in advance. Following OWASP Benchmark, which scores each test category with the Youden index over test cases with known true and false results, some fixtures carry a list of such components in `negatives` (from the 2027 round), and the component score of those fixtures has four extra metrics:

- `negatives`: the number of defined negatives, `negativesReported`: how many of them the tool reported.
- `fpr` (false positive rate) = `negativesReported` / `negatives`.
- `youden` = recall (true positive rate) - `fpr`. It is 1 when the tool finds everything that ships and reports no negative, 0 when it does no better than reporting everything or nothing, and negative when it reports a larger share of the negatives than of the shipped components.

Precision, recall and F1 are not changed, the component ranking still uses F1, and the Youden table appears only on the analysis page. Negatives are matched by name with the version ignored, as transitive components are. A tool that labels a negative with CycloneDX `scope: excluded` has not reported it, because such entries are dropped before scoring.

The negative list is derived from `fpReasons` by this rule, and a test checks that every negative has a matching `fpReasons` entry:

1. Only entries for the component axis (no `axis`, or `axis: component`) whose `id` is a purl.
2. The name (version ignored) must not be the name of a ground truth component or of `rootPurls`. Matching is by name, so a negative that shares its name with a shipped component could not be told apart (app-bat: the second versions of hashbrown, dashmap and bitflags are left out for this reason).
3. The entry must describe a component that is declared in or resolved from the input but is not in the shipped artifact: test, provided, system and optional scope, development dependencies and groups, examples and test fixtures, build tools (Gradle wrapper, Conan tool_requires, Rust build-dependencies and proc-macros), BOM imports, other-platform modules, modules that are compiled but whose code the build removes (R8, the Go linker, LTO), and flavor-only dependencies. Entries that explain a naming difference or a counting convention are not negatives: source package names and per-file entries in image fixtures (so no image fixture has negatives), the Kotlin multiplatform root module name in gradle-wrapper-legacy, and the Go standard library in go-vuln-subpackage.

The negatives are a curated sample of what must not be reported, not every possible wrong entry, so `fpr` describes how a tool handles these known traps and does not replace precision.

## Ground truth verification procedure

The ground truth is built from build and installation results, not from tool output. From the 2026-12 round, the ground truth of every public fixture has the following records (checked by `tests/fixture-quality.test.ts`).

- `purpose`: which tool differences this fixture is meant to reveal.
- `lockfile`: whether a lockfile is present (present), deliberately removed (absent), or not applicable (n/a). If a lockfile or installation output is mixed into a fixture marked absent, the test fails.
- `derivation`: how the ground truth was derived, the pinned environment (the sha256 hash of the container image and the tool versions), the script to run again (`truth/<fixture>/derive.sh`), and the date.
- `review`: who reviewed it and by what method.

The re-derivation script copies the fixture to a temporary copy, actually builds or installs it inside the pinned image, and outputs the list of components that went into the deliverable. The `truth-check` command compares that result with the ground truth (transitive components with an empty version in the ground truth are compared by name only). It can be run again each round to confirm the ground truth has not gone stale.

In the 2026-12 round, review was done by an agent separate from the ground truth author instead of a person (`review.method` is `independent-agent`). For the 38 fixtures that already existed when the 2026-12 round started, an agent that did not see the ground truth files wrote the re-derivation scripts from the fixtures alone, and all 38 matched the ground truth. For new fixtures, the authoring agent creates the ground truth, and another agent that does not see it derives the components and vulnerabilities from scratch and compares. If the two differ, a review agent dedicated to rebuttal weighs the evidence and decides, and the reasons for the decision are recorded in the ground truth notes. When a person checks again, `review` is updated.

In environments with a proxy that intercepts TLS, such as a corporate network, `truth/lib/ca.sh` passes the CA bundle trusted by the host into the container. This changes only connection trust and has no effect on the resolution results.

## Why record sources separately?

Vulnerability matching and remediation (the fixed version) are sometimes done by a tool's own engine and sometimes by calling another tool as a backend. If two tools with the same source get the same score, that is closer to "the same engine counted twice" than to "independently reaching the same conclusion". You need to know this difference when reading the leaderboard.

## Sources by tool

| Tool | Components, licenses | Vulnerabilities | Remediation (fixed version) |
|---|---|---|---|
| syft | Own (parsing) | (none) | (none) |
| cdxgen | Own (maven and other builds) | (none) | (none) |
| trivy | Own | Own (Trivy DB) | Own (read from the CycloneDX `recommendation` text, see below) |
| bomlens | Own (cdxgen + build-prep) | **Trivy** | **Trivy (FixedVersion)** |
| osv-scanner | Own (OSV-SCALIBR) | OSV.dev | OSV.dev |
| osv-scalibr | Own (extraction engine) | (none) | (none) |
| grype | **Embedded syft** (vulnerable packages only) | Own vulnerability DB | Own |
| dependency-check | Own (limited) | NVD/CPE | NVD/CPE |
| ORT | Own (analyzer, resolves through each build tool; declared licenses only) | (advisor not run) | (advisor not run) |
| scancode | Own (file-level license detection) | (none) | (none) |


osv-scanner and osv-scalibr share the same component extraction engine (osv-scanner v2 uses OSV-SCALIBR as its backend). Using osv-scalibr directly gives a wider extraction scope, covering binaries (Go buildinfo and so on), installed software and container images. But if the two have similar component scores on the overlapping source manifest fixtures, that is closer to the same engine counted twice than to independent verification. osv-scalibr does not do vulnerability matching, so only the component axis is scored.

## bomlens and trivy have the same vulnerability source

bomlens produces a security report with `scan-sbom.sh --security`, which is the result of running Trivy on the generated SBOM. The adapter's `parseSecurity` extracts vulnerabilities (`VulnerabilityID`) and fixed versions (`FixedVersion`) from that Trivy native json (`Results[].Vulnerabilities[]`).

Therefore bomlens vulnerabilities and remediation come from the same engine and the same DB as Trivy. Convergence of bomlens and trivy on the vulnerability axis is not independent agreement. The two tools are not treated as separate for vulnerabilities (they are separate for components and licenses).

## How is trivy's remediation read?

The trivy adapter receives trivy output with `--format cyclonedx` and normalizes it with `parseCycloneDX`. trivy writes the fixed version into each vulnerability's `recommendation` text (for example "Upgrade minimist to version 1.2.6, 0.2.4"), and `parseCycloneDX` takes the first version from that text as the remediation. Earlier the parser read only `affects`, so trivy's remediation rate came out as 0 even though it found the vulnerabilities. bomlens receives `FixedVersion` from Trivy native json instead, so the two read the same engine's fixed versions through different formats.

## grype's components are extracted by its embedded syft

grype is a vulnerability matcher, but it needs to know the packages in order to match, so it catalogs the directory with its embedded syft engine. `matches[].artifact` in the raw output is that package. Therefore grype's component source is the same as syft. It is not independent.

However, grype output (matches) contains only packages that have vulnerabilities. So grype's components are limited to vulnerable packages, not a full inventory, and its component recall comes out low (for example, 1 vulnerable component out of 3). This is because grype is a matcher, not a component generation tool. Component completeness is evaluated with generators such as syft, and grype's component score should be read as "limited to vulnerable packages".

For this reason, from the 2026-12 remeasurement (2026-12-16) grype is not scored on the component axis; it is scored on the vulnerability axis (and reachability) only. Its cell on the component axis is left empty as not measured. Results published before that (up to 2026-12-14) contain grype component scores.

## Which dependency-check entries count as components?

dependency-check reports one entry per scanned file. Its Dependency Bundling Analyzer folds files it considers part of one library family into another entry's `relatedDependencies` (for example grpc-api, grpc-context, grpc-util and grpc-netty-shaded under grpc-core, or jackson-annotations under jackson-core). Each folded file still carries its own identifier in `packageIds`, so the adapter reports it as a separate component, and any vulnerabilities listed on a folded file are attached to that file's purl. Vulnerabilities of the main entry are not copied to the folded files. Before this change the folded files were dropped and counted as misses although the tool had identified them.

## Curation and limits of vulnComplete fixtures (vulnerability precision)

vuln-pinned pins vulnerable versions and includes every CVE that applies to those versions, to measure vulnerability precision (false positives). Three points emerged during operation.

- **Fill gaps by cross-checking tools**: The initial curation had 3 CVEs, but the lodash unset/omit/template family that the tools (trivy, osv, grype) consistently reported was confirmed with OSV, and the ground truth was expanded to 6 (CVE-2025-13465, CVE-2026-2950, CVE-2026-4800). In the 2026-11 round an advisory was revised and CVE-2026-2950 was removed, so the ground truth now has 5. It is hard for a person to include "every CVE for that version" without omission from the start. Tool output is not used as the ground truth, but it is cross-used as a lead for finding missing candidates.
- **The DB snapshot must be pinned for precision to be stable**: A tool's vulnerability DB is current, so if it reports CVEs added after the ground truth was curated, precision drops falsely. To prevent this, the DBs of the four tools must be frozen together at the same point in time. Freezing with `vuln-db refresh`, described in the "Vulnerability DB snapshot" section below, makes vulnComplete precision stable.
- **Non-CVE identifiers are accepted as aliases**: Depending on the tool, vulnerabilities are reported with identifiers other than CVE (GHSA, or the tool's own identifiers such as NSWG-ECO-516). Giving a double penalty, a false negative and a false positive, because a tool found the same vulnerability under a different identifier scheme goes against the purpose (vulnerability response). So each CVE in the ground truth has aliases recorded with it, and an alias match is accepted as a TP (for example, GHSA aliases for the CVEs of npm-vuln-pinned were curated by cross-checking with OSV, so a tool that reports only GHSA also earns recall fairly). Identifiers whose alias cannot be confirmed are still FP. When a tool itself provides CVE aliases (grype's relatedVulnerabilities, osv-scanner's aliases), the adapter uses them first.

## Vulnerability DB snapshot

Each vulnerability tool carries its own vulnerability DB, and by default that DB is the latest at run time. Results for the same fixture can differ between yesterday and today, and if new CVEs are added to the DB after the ground truth is curated, the precision of vulnComplete fixtures (for example, npm-vuln-pinned) drops falsely.

To prevent this, the tools must use DBs from the same point in time. However, vulnerability DBs generally do not provide point-in-time archives, so "rebuilding for an arbitrary past date" is impossible. The design is therefore "freeze the DBs of the four tools together on the same day". Accordingly, `dbSnapshot` is read as "the date the four tool DBs were frozen together", not "the time of ground truth curation".

### Freezing method

It is controlled by two environment variables.

- `SCAB_VULN_DB_DIR`: the root of the frozen DB caches. Per-tool subdirectories are used (`$DIR/grype`, `$DIR/trivy`, `$DIR/osv`, `$DIR/dc`, and `$DIR/go-vulndb` for BomLens). If unset, all tools work as before with the latest online DB (backward compatible).
- `SCAB_VULN_DB_DATE`: the freeze date (YYYY-MM-DD). Used for displaying results and comparing against `dbSnapshot`.

When `SCAB_VULN_DB_DIR` is set, each adapter turns off automatic updates and uses the frozen cache. grype uses `GRYPE_DB_AUTO_UPDATE=false` and `GRYPE_DB_CACHE_DIR`, trivy uses `--skip-db-update`/`--skip-java-db-update` and `TRIVY_CACHE_DIR`, osv-scanner uses `--offline-vulnerabilities` and `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` (network access for transitive dependency resolution is still allowed), and dependency-check, in addition to the existing `--noupdate`, uses `$DIR/dc` as its data path.

### Usage

First download and freeze the DBs of the four tools at once. This is a large download, so run it only when freezing.

```bash
export SCAB_VULN_DB_DIR=/path/to/vuln-db
export SCAB_VULN_DB_DATE=2026-06-29
npx tsx runner/cli.ts vuln-db refresh           # or vuln-db refresh /path/to/vuln-db
```

`refresh` loads the four tool caches into per-tool directories and writes the freeze date and each tool's load result (DB build time metadata where available: grype `db status`, trivy `metadata.json` and so on) to `$SCAB_VULN_DB_DIR/snapshot.json`. It also records the sha256 of every database file (`tools.<tool>.files`) and, for the trivy and Java databases, the OCI manifest digest they were downloaded by (`tools.trivy.oci`; `null` when the digest could not be resolved and the default repository was used). If loading one tool fails, the rest continue loading, and failures are recorded individually.

After that, scanning with the same `SCAB_VULN_DB_DIR` set makes the four tools use that snapshot.

```bash
npx tsx runner/cli.ts run npm-vuln-pinned
```

### Restoring a round's databases

```bash
npx tsx runner/cli.ts vuln-db restore 2026-12 [dir] [--from <folder>]
```

The command reads `reports/vuln-db-archive.json`, downloads what can be downloaded, checks the hashes and places each database where the tool expects it (default `.vuln-db-<freeze date>`). Files already in `--from` are used instead of downloading. It never overwrites a different existing database. If one database fails, the others are still restored and the command ends with a failure. After an interruption, run it again. grype and trivy must be installed for their databases. Behind a proxy that intercepts TLS, set `NODE_EXTRA_CA_CERTS` (other variables: [reproducing](reproduce.md#networks-that-intercept-tls)). Restore into an empty folder that only you use: symbolic links planted in a shared folder and concurrent runs are not handled.

| Database | Used by | Same data available to an outsider? (round 2026-12) | Source |
|---|---|---|---|
| OSV ecosystem files except Debian | osv-scanner | A selection of the frozen files: the records listed below are removed | SCA Bench archive bundles |
| OSV Debian file | osv-scanner | No. Not distributed. Only someone who holds the original file can restore it (hash checked) | Not distributed |
| Go vulnerability database | BomLens (from the 2027 round) | Yes, as frozen | SCA Bench archive bundles |
| grype DB | grype | Yes, while Anchore keeps the file. The archive matches its sha256; `grype db import` rebuilds indexes, so the file differs in bytes while its table contents are the same | Anchore's dated download address |
| trivy DB and Java DB | trivy, BomLens | Yes, while the registry keeps the build. The database files are byte-identical; `metadata.json` differs only in the download time | `ghcr.io/aquasecurity`, by OCI digest |
| dependency-check data | dependency-check | No. Only rescoring of the saved raw output | Not distributed |

Measuring again with these databases needs all of the following: the upstream providers still keep the files (neither Anchore nor GitHub Container Registry promises how long), the same tool versions are installed, and the differences of the selected OSV files are accepted. The trivy digests of round 2026-12 were not recorded at freeze time; they were found afterwards in the registry's version list and confirmed by file hash.

Without the Debian file osv-scanner cannot be measured again on the Debian image fixture `image-debian-backport`. The adapter reports this as a failed run when `SCAB_VULN_DB_DIR` is set, instead of an empty result. trivy and BomLens read their own database and are not affected.

The archive bundles hold only data whose redistribution terms were checked: GHSA, PyPI, Go, RustSec, OpenSSF Malicious Packages and Alpine records. Debian data is not included because the terms of its original data have not been confirmed. A record is kept only when every affected entry names a reviewed source. Alpine (CC-BY-SA 4.0) is a separate file. Each bundle has a `NOTICE` with sources, licenses and attribution (the bundle with OpenSSF data also carries the Apache-2.0 text). Outside the Debian file, 972 records from other sources are left out and listed in `EXCLUDED.txt`: Drupal (925), Gradle (32), OSS-Fuzz (13), GSD (1) and the Erlang Ecosystem Foundation (1). None of their ids appears in the published raw outputs or the ground truth of round 2026-12. The bundles are built with `npx tsx scripts/make-vuln-db-bundle.ts <snapshot> <out> <round>`, which checks the inputs against the hashes taken at freeze time when the snapshot has them (`snapshot.json` or `FILES.sha256`), and the same input gives the same bytes. Their download addresses are the `url` values in the list. While one is empty, that bundle cannot be downloaded and a copy of it has to be in the `--from` folder. The steps for an outside reader are in [Reproducing the published results](reproduce.md).

### Round operation (snapshot update procedure)

Vulnerability DBs keep growing, so the snapshot is updated periodically (once per quarter by default, more often when needed). Updates follow the order below. If the order is not followed, the precision of vulnComplete fixtures drops falsely.

1. Freeze into a new directory (keep the previous round's cache for reproducing rescoring): run `vuln-db refresh` with `SCAB_VULN_DB_DIR=/path/vuln-db-<date>`.
2. Re-verify the vulnerability ground truth: run `npx tsx runner/cli.ts truth-check --vulns --db /path/vuln-db-<date>`. It looks up every ground truth component (purl and version) in the frozen OSV DB of the snapshot, without using the output of any measured tool, and lists what is found only by the lookup (CVEs, and advisories without a CVE), what is only in the ground truth, and entries whose fixed version differs. Judge each difference (the affected range of the OSV entry, the distro tracker, whether the code is in the build), add CVEs that actually apply to the ground truth, record the ones that do not in `fpReasons`, and raise `dbSnapshot` in expected to the new date. Then also check the CVEs the vulnerability tools report on the new snapshot outside the ground truth, as a second source of leads (see "Checking the vulnerability ground truth against the frozen OSV DB" below).
3. Re-measure the vulnerability axis (rerun the relevant fixtures with the vulnerability tools).
4. Record the round: add the date and notes (ground truth changes, added ecosystems and so on) to the round table below. snapshot.json holds the detailed metadata.

| Round | Freeze date | Notes |
|---|---|---|
| 1 | 2026-06-30 | First freeze. OSV loaded only npm, PyPI, Maven (the fixture ecosystems at the time) |
| 2 | 2026-07-03 | OSV includes the image fixture ecosystems (Debian, Alpine) (refresh improvement). dependency-check failed to update through the NVD API (access limits without a key) and used the last successful update (2026-06-28). In this process it turned out that the dc freeze of the 2026-06 round had been incomplete from the start, and it was corrected (the value of round verification). Re-verification of the 3 fixtures that were vulnComplete in the 2026-07 round found no ground truth changes. Mapping of distro identifiers (DEBIAN-CVE-*, DSA upstream) introduced. Follow-up tasks: obtain an NVD API key, add sample verification right after freezing to refresh |
| 3 | 2026-10-14 | Replaced the measured tools with the versions pinned in tools.lock (see the tool version pinning section). grype DB build 2026-10-13, trivy DB 2026-10-13. dependency-check had no NVD API key and reused the data of the 2026-07 round (last successful update 2026-06-28) with `SCAB_VULN_DB_REUSE_DC`, so only this tool's DB is about 3.5 months older. Re-verification of the 3 fixtures that were vulnComplete in the 2026-10 round: added 23 CVEs confirmed with the Debian security tracker to image-debian-backport (from 42 to 65), no ground truth changes for npm-vuln-pinned and image-log4shell |
| 4 | 2026-11-14 | Changed the tool version rule to the latest stable release as of the freeze date. grype DB build 2026-11-13, trivy DB 2026-11-14. dependency-check received same-day data with an NVD API key (no reuse). The corporate proxy cut off osv-scanner's DB download, so the OSV ecosystem files were downloaded and placed manually. dependency-check's NPM Audit API responses were also cut off, so that cell for npm-vuln-pinned was left as an error. vulnComplete re-verification: removed CVE-2026-2950 from npm-vuln-pinned (an advisory correction narrowed the affected lodash range to 4.17.23 and above), added 4 to image-debian-backport (from 65 to 69). The 4 CVEs specific to OpenSSL 3.5 and above were recorded as not applicable in the false positive reasons. No change for image-log4shell. The new fixture go-vuln-subpackage had its ground truth built with this snapshot |
| 5 | 2026-12-13 | grype DB build 2026-12-12, trivy DB 2026-12-12. dependency-check received the full same-day data through the NVD API (corporate TLS interception was handled with a Java truststore containing the corporate CA). An adapter was written for cve-bin-tool, but its DB could not be built because the NVD 1.1 JSON feeds were retired and access to the NVD statistics endpoint was denied, so its measurement was postponed to the next round. vulnComplete re-verification: no change for npm-vuln-pinned, image-log4shell, go-vuln-subpackage; added 9 glibc and 4 OpenSSL CVEs to image-debian-backport (from 69 to 82). OpenSSL CVE-2026-121481 was left as not applicable because the affected range in its CVE record is only 4.x, but the Debian tracker lists bookworm as unresolved, so it will be checked again in the next round. The new vulnComplete fixtures maven-vuln-pinned, py-vuln-pinned, npm-vuln-transitive had their ground truth built with this snapshot |
| 6 | 2026-12-16 | 2026-12 remeasurement. First snapshot frozen on the standard GitHub runner, with all five vulnerability databases from the same day. It replaces the results of snapshot 5, which had been posted on the leaderboard on 2026-12-14 but not yet announced to anyone outside. vulnComplete fixtures rechecked (package fixtures against OSV per component, image fixtures by changes in what the tools report): CVE-2026-137201 (semver), published on 2026-12-15, was added to npm-vuln-transitive; the others did not change. The 2026-12-14 results had been published with BomLens 1.15.13, and the operator then fixed false positives and missed components seen in them (v1.15.14). This remeasurement used BomLens 1.15.16, which includes those fixes, together with the latest releases of all other tools. All tools were measured again, so no single tool was remeasured, but the README rule that improvements made after seeing the results are reflected in the next round was not kept in this round. On 2026-12-20 all 12 vulnComplete fixtures were checked again with `truth-check --vulns` against this snapshot, independently of the tools: within the ground truth components looked up in the frozen OSV DB no CVE was missing, and the 3 CVEs found only by the lookup were the ones already recorded as not applicable. The fixed versions of 8 CVEs in image-debian-backport that had been recorded as unfixed were filled in with their bookworm revisions; no score changed |

### Checking the vulnerability ground truth against the frozen OSV DB

`truth-check --vulns` reads the OSV ecosystem files that `vuln-db refresh` froze (`<snapshot>/osv/osv-scalibr/<ecosystem>/all.zip`). The root is given with `--db` or `SCAB_VULN_DB_DIR`, and `--json <file>` writes the whole result. The exit code is 1 when there is any difference or any component could not be looked up. Fixtures with no vulnerability ground truth are skipped, and the output lists them.

- Matching follows the OSV schema: same ecosystem and package name, and the version is in the `versions` list or inside an ECOSYSTEM or SEMVER range. GIT ranges and withdrawn advisories are not used. Within each range the events are sorted by version, and the fixed version reported is the one that closes the interval containing the version. Versions are compared per ecosystem (SemVer for npm, Go and crates.io, the ComparableVersion algorithm of maven-artifact 3.5.4 for Maven, checked against its output in the tests, PEP 440 for PyPI, dpkg for Debian; Packagist versions use the Maven rule after dropping the leading v, which is an approximation).
- CVEs are collected from the advisory id, aliases and upstream, and each CVE is compared on its own: a CVE matches only when the ground truth holds that CVE (as `cve` or in `aliases`), so an advisory with two CVEs whose ground truth entry holds only one of them reports the other as missing. An advisory without a CVE is compared under its GHSA alias or its id, and matches when the ground truth holds its id or one of its aliases (GHSA, RUSTSEC and so on). Fixed versions are compared for both kinds.
- Debian packages are listed in OSV under the source package name (glibc, not libc6). `truth/vuln-recheck.json` holds the release and the binary to source mapping, read from the `Source` field of the image's dpkg status. Only the `Debian:<release>` entries are used, compared with dpkg version ordering. Their fixed versions are distro revisions (for example 2.36-9+deb12u15), so a fix backported without raising the upstream version counts as fixed. Upstream version ranges and other distros' data are not used for Debian packages. An entry the tracker has not triaged yet (urgency "not yet assigned" and no fixed revision) is marked "Debian 미분류" (untriaged), because the tracker lists such CVEs as affecting every release until triage. These are judged by hand with the upstream affected range (the CVE record, the vendor advisory).
- Components with an empty version in the ground truth, and purl types whose ecosystem is not in the snapshot, are listed as not looked up.
- What it does not check: it starts from the ground truth components, so a component missing from the ground truth is not caught here (that is what `truth-check` without `--vulns` is for), and records that exist only outside OSV (for example NVD alone, or the Debian tracker alone before it reaches OSV) are not seen. A result of "no missing CVE" therefore holds only within the ground truth components looked up in the frozen OSV DB.

To get the frozen DB of a published round, use `vuln-db restore` (see "Restoring a round's databases" above).

Scoring rule changes within the 2026-12 round (2026-12-20, no remeasurement; these rule changes changed no score): the overall column was removed from the category tables, because tools have values in different numbers of columns and an average of the columns is not comparable between tools; the license rules now distinguish `AND` from `OR` and separate AGPL from GPL (see "License match rate and scope labels").

### How are fixtures checked each round?

Ground truth checking is not a one-time audit; it is part of the round procedure.

- Before the round starts: re-derive the ground truth of every fixture with `npx tsx runner/cli.ts truth-check`, and for any fixture whose result differs from the ground truth, find the cause and fix it before measuring. Fixtures without a lockfile can produce different results depending on when they are resolved, so this step catches such changes.
- When the round starts: fix the tool versions in `tools.lock` first, then publish the new fixtures with the test plan, so that no measured release can have been changed in response to them.
- When updating the DB snapshot: re-verify the vulnerability ground truth as in step 2 of the procedure above and raise `dbSnapshot`. The tests treat a `dbSnapshot` different from the current round's snapshot as a failure.
- When adding a new fixture: go through review separate from the author, following the ground truth verification procedure (see the ground truth verification procedure section), and record `review`.
- Right after measurement, before publication: `npx tsx runner/cli.ts gate --baseline-ref <previous round commit>` finds cells that may have come out empty without notice because of the measurement environment. It flags cells whose component count fell to 0 or below half of the previous round, cells that are new since the previous round and produced 0 components on a fixture with ground truth, certificate, TLS and network errors, and errors with no rerun record. Cells that were also 0 in the previous round are treated as the tool's consistent behavior and are not flagged. The cause of each cell is checked and the decision is recorded in `results/public/gate-decisions.json`; decisions are made again when the tool version changes. If any cell is undecided or the results changed after the check, `site --deploy` stops.
- After the tools are installed for the round (from the 2027 round): run the determinism check, `npx tsx runner/cli.ts determinism [fixture,fixture] [--only tool,tool] [--repeat N]` (default 2 runs). It runs each selected tool on the same fixture N times and records in `results/private/determinism.json` (all tools) and `results/public/determinism.json` (reproducible grade only) whether the normalized component, license and vulnerability sets of every run equal those of the first run, with counts and up to 20 sample entries for each difference. Values that change on every run by design (timestamps, serial numbers) disappear in normalization and are not counted. The check writes its raw outputs to `results/private/determinism-raw/` and never touches `scores.json`. A tool whose runs differ is noted in the round record; its leaderboard score is the score of the single scored run, so a difference means that the score itself can change between reruns.
- After the round ends: regenerate the audit table (`docs/fixture-audit.md`) with `npx tsx scripts/audit-fixtures.ts`. This table shows, for each fixture, whether the acceptance criteria are met and the score distribution across tools. Fixtures where all tools have the same score are marked "for baseline confirmation", and whether to keep them is decided for the next round.

### Limits

- Rebuilding for an arbitrary past date is not possible. Freezing means "share that cache from now on", not "go back to that day's DB".
- osv-scanner's offline DB download is limited to the ecosystems that appear in the scan targets. `refresh` targets all of `fixtures/` and the image fixture references, so it covers the benchmark ecosystems, but it does not download DBs for ecosystems not in the targets.
- The frozen caches themselves are in per-tool formats and are not committed to the repository (`SCAB_VULN_DB_DIR` is an external path). The official measurement workflow keeps them as a CI artifact that can be downloaded with a GitHub login and expires after 90 days (`gh run download <run-id> -R sca-bench/sca-benchmark -n vuln-db`; for round 2026-12 the artifact of run 49754780186, which the published run 49776238302 reused). After that, only what "Restoring a round's databases" lists can be obtained again. `refresh` downloads the databases as they are on the day it runs, so running it later does not give the round's database. The published raw outputs can be rescored at any time (`npm run score`).

## Tool version pinning

For each measurement round, tool versions are pinned in `tools.lock` and installed with `scripts/install-tools.sh` into a path separate from global installations. The run record (`toolsLock` in `run-info.json`) keeps that list, and each result (`toolVersion` in `outputs.json`) records the version that actually ran. If the two differ, the pinned path was not applied. ScanCode Toolkit is installed with `sh scripts/install-tools.sh scancode`. Host tool versions are recorded in `hostTools` of the run record; see [reproducing a round's measurement](tool-settings.md#reproducing-a-rounds-measurement).

The version selection rule is "the latest stable release as of the DB freeze date" (from the 2026-11 round). Up to the 2026-10 round, to avoid versions released right after a supply chain incident, "the latest stable release at least 14 days old" was used (following the case of the malicious trivy release in March 2026), but this was dropped because it left the leaderboard 2 to 4 weeks behind the latest tool releases. Instead, the security advisories for each release are checked at install time, and checksums are verified when the distributor publishes them. The 2026-10 round was an exception to the 14-day rule and used the latest stable releases as of 2026-10-15.

BomLens pins the main image and the opt-in images (firmware, deep-license) together through the image tag (`SCAB_BOMLENS_TAG`), and records the tag and the image digest in the results. If no tag is given, the `scan-sbom.sh` default (`:latest`) runs, and the recorded version and the actual image can diverge. BomLens matches vulnerabilities with the Trivy inside the image. When `SCAB_VULN_DB_DIR` is set, the adapter gives it a copy of the frozen Trivy DB (`$DIR/trivy`, the same snapshot the trivy adapter reads) with `TRIVY_SKIP_DB_UPDATE` and `TRIVY_SKIP_JAVA_DB_UPDATE`, so BomLens and trivy match against the same DB. BomLens also matches Go modules against the Go vulnerability database; it reads `$DIR/go-vulndb/vulndb.zip` when the snapshot has one (frozen by `vuln-db refresh` from round 2027 onward), and otherwise the snapshot built into the image. In round 2026-12 (snapshot 6, frozen 2026-12-16) BomLens read the same Trivy DB as trivy and the Go database bundled in the 1.15.16 image.

## Determinism

Whether the same tool gives the same result on the same input is measured separately from the scores. In 2026-12 we ran 8 fixtures and 10 public tools 3 times each, and all 55 combinations that could be compared were identical. The runs were back to back, so this does not mean the result stays the same over time. The table and conditions are in [determinism measurement](determinism-2026-12.md).

## SBOM quality (CISA 2026 minimum elements coverage)

Separately from the accuracy metrics, this measures how well the CycloneDX produced by a tool fills the data fields of CISA "2026 Minimum Elements for a Software Bill of Materials" (document version 2.1, 2026-07-29). It is a deterministic check that does not compare against the ground truth, so it is not included in the overall score and is kept in a separate table. It is computed from the preserved raw output, so the tools are not run again (`scab quality`).

| CISA field | CycloneDX 1.6 location | Criterion |
|---|---|---|
| Author | `metadata.authors` | An entry with a name or email |
| Author Signature | `signature` | Present |
| Data Format Name, Version | `bomFormat`, `specVersion` | Both present (one item) |
| Generation Context | `metadata.lifecycles` | One or more |
| Timestamp | `metadata.timestamp` | Present |
| Tool Name, Tool Version | `metadata.tools` (both the 1.5 format and the 1.4 array format) | Name, name and version |
| SBOM Version | `version` (integer), `serialNumber` | Both present |
| Producer | `components[].supplier` or `.manufacturer` | Ratio among components |
| Hash Value, Algorithm | `components[].hashes[].content`, `.alg` | Ratio among components (one item) |
| Identifiers | `purl`, `cpe`, `swid`, `omniborId`, `swhid` | Ratio among components |
| (Identifier syntax) | `purl` | Ratio that follows the basic purl-spec syntax. If there is no purl, another identifier is used instead |
| License | `components[].licenses` | Ratio among components |
| Name, Version | `components[].name`, `.version` | Ratio among components |
| Dependency Relationship | `dependencies[]` | Ratio of components that appear as ref or dependsOn |

The CISA document has no per-format mapping table, so the mapping above is our own. The root component (`metadata.component`) and file entries (`type: file`) are excluded from components. The overall value is the average of 16 items. Only whether a field is filled is checked, not whether the value is correct (value accuracy is measured by the component and license metrics). Coverage and the indication of unknown information in the CISA document are practices rather than data fields, so they are not in this table.

## Reachability (VEX determination)

Even if a component at a vulnerable version is present, there is no actual risk if the affected function is not called or the package is not linked into the build. VEX marks this as `not_affected` (justification `vulnerable_code_not_in_execute_path` and so on). This axis measures whether a tool makes that determination correctly.

- Ground truth: each vulnerability has `reachability` set to `affected` or `not_affected`. The evidence is the build result, not tool output (linked packages from `go list -deps`, the binary symbol table from `go tool nm`). The list of affected functions comes from `ecosystem_specific.imports` in the OSV record.
- Reading tool determinations: if reported and `reachable` is not false, it is affected; if reported but marked as not called, or not reported, it is not_affected. For tools without a determination feature, everything reported is treated as affected. However, not_affected is accepted only when the tool found the package (reported it as a component or reported a vulnerability for it). This prevents a tool that did not see the package from earning filtering credit by "not reporting". Because grype's default output contains only vulnerable packages, for fixtures on this axis its full package list from CycloneDX output is also collected.
- Metrics: called vulnerabilities retained (the ratio of affected ground truth entries left as affected; below 100% means real risk was hidden) and uncalled vulnerabilities filtered (the ratio of not_affected ground truth entries filtered out). Read the first one first.
- Tools covered: the tools listed in each fixture's `tools`. The four go-reach fixtures list grype, trivy and BomLens, and osv-scanner on the two source fixtures (when the fixtures were added, osv-scanner did not read binaries; it has scanned Go binaries since 2026-12-16). dependency-check is not on those lists, so it is scored on this axis only for go-vuln-subpackage, which has no `tools` list and therefore covers every tool that reports vulnerabilities. Why dependency-check was left off the go-reach lists was not recorded when they were added. The lists, including osv-scanner on the binary fixtures, will be reviewed in the next round. A fixture is on this axis when its ground truth carries `reachability` determinations, whether or not it lists `axes` (go-vuln-subpackage lists none), and the runner passes the scored axes to the adapters on that basis. osv-scanner is run with `--call-analysis=go --all-vulns` only for fixtures on this axis, and `experimental_analysis.called` is read as the determination. grype removes vulnerabilities in packages and symbols not linked into the binary from its output. For fixtures on this axis, grype is also run with CycloneDX output and the full package list is stored with the matches, so that a missing determination can be told apart from a package that was not found. From 1.13.3, BomLens is run with `--reachability` for fixtures on this axis, and `bomlens:reachability.state` in the security report findings is read as the determination (not_affected is filtered, exploitable is affected). The option is not passed to earlier versions that do not recognize it.
- Limits: the first phase covers Go only (an ecosystem every tool with a reachability determination handles). cdxgen's reachability evidence (occurrences, callstack) is component-level evidence, not a vulnerability determination, so it is not measured on this axis. Because the ground truth does not contain every vulnerability in the fixture (the Go standard library and so on), the vulnerability axis is not scored for fixtures on this axis.

## AI model files (AIBOM)

This corresponds to the model cluster (name, format) and the security attribute cluster of G7 "Software Bill of Materials for AI – Minimum Elements" (2026-05). It measures whether a tool finds local model files as components, identifies their format, and flags unsafe serialization that executes code on load.

- Fixture: `aibom-model-files`. Six files (GGUF, safetensors, ONNX, two pickle files, PyTorch zip) created by `scripts/make-aibom-fixture.py` using only the standard library. The ground truth follows from how they were created. The two unsafe serialization files call `builtins.eval` (on a string that only prints output), and the safe pickle has no global references.
- Reading tool output: the name, format attributes (`cdx:ai:artifactFormat`, `bomlens:modelfile:format`) and risk flags (`cdx:ai:unsafeDeserialization=true`, `bomlens:localscan:status=unsafe`) of CycloneDX `machine-learning-model` components. Format names are normalized, for example by grouping `pytorch-zip` into `pytorch`.
- Metrics: model detection (ratio found), format identification (ratio with the correct format), unsafe serialization detection (ratio of unsafe ground truth entries flagged), and risk flag precision (ratio of flagged entries that are actually unsafe). A tool that treats the format itself as unsafe (flagging every pickle) loses precision on the safe pickle, because this axis uses "does loading execute code" as the ground truth.
- Execution: cdxgen with the AI type (`-t ai`), BomLens with `--model-file` per file. OWASP AIBOM Generator accepts only Hugging Face model IDs, so it cannot be applied to a local file fixture.
- Limits: Hugging Face model cards and dataset lineage vary with the network and point in time, so they are not covered in this round. Other cases that carry code inside the format, such as Keras Lambda layers, are the next extension targets.

## How are columns aggregated, and why is there no overall score?

Each axis column of a category table is the average over the fixtures that measure that axis. The leaderboard has no overall score that averages the columns (from 2026-12-20). Until then the category overall was the equal-weight average of the axis averages a tool had values for. In Dependencies, tools have values in one to four of the columns (components, licenses, vulnerabilities, remediation): a generator has no vulnerability column and a matcher has no license column, so each tool's average covered a different set of axes and could not be compared between tools. Reachability and AI model files would average columns that measure different things, and in one-column categories the overall equals that column. Tables are now sorted by their first column (components in Dependencies) and each column is ranked on its own. The overall in the SBOM quality table is kept: it is the average of 16 field items and not a ground-truth score. Cells that are not measured (the fixture does not contain ground truth for that axis) are left out of the denominator, and cells that are measured but have no result are included in the denominator as 0 (what a tool cannot do is not hidden from the average).

Run errors follow the same principle. When a tool fails with an error other than unsupported input (a network failure, for example), the runner runs it once more, and if it fails again the cell is included in the average as 0. The leaderboard shows the number of such cells as "run error N". Only older error cells that were never rerun are left out of the average, and the pre-publication check (gate) blocks them. Unsupported input is different: it is not rerun, counts as 0 and is listed on the leaderboard under Unsupported input, not under Run errors. A tool left out of a fixture's `tools` list is excluded from the average for that fixture.

### Micro average and 95% interval

The value in each axis column of the overview table is a macro average: the mean of per-fixture scores, so every fixture weighs the same. Many dependency fixtures have only one to three ground truth components, so a single component can move a fixture's score a lot. Two figures are shown next to the macro average, in a separate table under the overview table, so that readers can judge how settled a difference is.

- Micro average: the matches, false negatives and false positives of the same fixtures that enter the macro average (same inclusion rule: unsupported, errored and not measured cells are left out, cells counted as 0 count all ground truth as missed) are summed per tool, and the metric is computed once from the sums. For components, recall uses all included fixtures and precision uses only fixtures whose component ground truth is complete (the others are scored on recall only, as in the macro average); the micro value is the F1 of the two, or recall alone when no included fixture scores precision. For vulnerabilities, the micro value is the pooled recall, matching the column. For licenses, it is pooled matches over pooled compared components. Fixtures with more ground truth weigh more in the micro average than in the macro average.
- 95% interval: a bootstrap percentile interval of the macro average. The included fixtures are resampled with replacement 2,000 times, the macro average is recomputed each time, and the 2.5th and 97.5th percentiles are reported. A fixed seed keeps the page identical between builds.

When the intervals of two tools overlap, this set of fixtures does not settle which of them ranks higher. The difference may come from which fixtures happen to be in the sample. The interval reflects only the sampling of fixtures, not errors in the ground truth or run-to-run variation of the tools.

### Paired comparison of adjacent tools

Checking whether two separately computed intervals overlap is a conservative way to compare two tools. Tools tend to score high or low on the same fixtures, and separate intervals keep that shared variation. A paired bootstrap comparison is therefore shown under the interval table.

- For each metric column, tools are ordered by macro average and each tool is compared with the next one.
- Only fixtures where both tools have a number in the overview table are used (the same inclusion rule as the macro average). These common fixtures are resampled with replacement 2,000 times, the difference of the two macro averages is recomputed each time, and the 2.5th and 97.5th percentiles are reported as the 95% interval of the difference. The seed is fixed, as for the interval table.
- If the difference interval contains 0, the pair is "not distinguished". If only one fixture is common, the interval collapses to a point and is not evidence, so the pair is also treated as not distinguished.
- Adjacent tools that are not distinguished share a group number. Groups link adjacent pairs only, so the first and last tools of a long group may still differ.

The difference shown is computed on common fixtures only, so it can differ from the gap between the two averages in the table. The comparison only adds a display; it does not change the scores (scores.json) or the order of the tables.

### Tools with the same value

Tools are ordered by the value of the column, and tools with the same value are listed by name. That order is not a ranking. The summary cards give tools with the same value the same rank number and show every tool tied at fourth place or better, so that a name that sorts early does not decide which tools appear on a card. Result files (`scores.json`, `outputs.json`) are written in the order fixture, tool, axis, and the order of their rows does not affect the pages.

## Interpretation guidelines

- Read vulnerability and remediation scores together with their sources. Agreement between tools with the same source (bomlens, trivy) is not independent verification.
- A remediation rate of 0 does not mean the tool does not know the fixed version. It may not have been collected because of output format or parser limits.
- Read percentages together with their denominators. The per-fixture metric tables show numerator/denominator: 2 out of 3 (67%) and 20 out of 30 (67%) carry different weight. The precision of a tool with 0 detections carries no information, so it is shown as N/A (a dash).
