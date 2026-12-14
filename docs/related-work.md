# Related Work: Studies and Benchmarks of SCA and SBOM Tools

English | [한국어](related-work.ko.md)

This document summarizes published studies, public benchmarks and benchmark rules from neighboring fields that relate to this benchmark, and records where their methods and results agree or disagree with ours. It is meant to help readers place our results among other evidence and to show which design choices are shared with prior work and which are not. For our own method, see the repository guide ([README.md](../README.md)), [methodology.md](methodology.md) and [fixtures.md](fixtures.md).

The sources were read in December 2026. Numbers quoted below come from the sources themselves and refer to the tool versions those sources used, which are often one to three years older than the versions in our rounds. Where a source could not be read in full, this is stated.

## Summary of SCA and SBOM tool studies

| Source | What is measured | Ground truth | Ecosystems, sample | Tools (versions in the source) | Artifacts |
|---|---|---|---|---|---|
| Yu et al., DSN 2024 | Consistency between generators; correctness on Python requirements files | Mostly none (differential analysis); small set from `pip install` dry runs | 9 languages, 7,876 repositories | Trivy 0.43.0, Syft 0.84.1, sbom-tool 1.1.6, GitHub dependency graph | Test files and small ground truth published |
| Balliu et al., IEEE S&P 2023 | Precision and recall of Java SBOM generators, determinism, scope labels | `mvn dependency:tree` output, including test scope | Maven, 26 projects | cdxgen 8.4.3, CycloneDX Maven plugin 2.7.8 and 4 others | Commits recorded, Docker runs, code published |
| Wu et al., TOSEM 2026 | Java generators on build-tool, dynamic-loading and copied-source inclusion | Build tool resolution with manual additions (body not read) | Maven, about 150 projects | cdxgen 9.9.1, Trivy 0.45.1, Dependency-Check 9.0.8, Syft 0.91.0 and others | Ground truth, SBOMs, scoring code published |
| Rabbi et al., SAC 2024 | npm component, version and dependency-edge accuracy | `npm list` output | npm, 50 projects with lockfiles | ORT, cyclonedx-node-module 1.13.0, Syft 0.85.0, cdxgen 9.2.2 | Versions recorded, no data link |
| Cofano et al., TrustCom 2024 | Causes of incomplete or wrong Python SBOMs | Synthetic projects, manual judgement | Python, 12 projects | Trivy 0.49.1, Syft 1.0.1, cdxgen 10.2.2, ORT 17.0.0 | Data announced, link not found |
| Benedetti et al., ACNS 2025 | Effect of the SBOM generator on vulnerability results | `pip freeze` of a full install, audited with pip-audit | PyPI, 1,000 packages | cdxgen, ORT, Syft, Trivy, GitHub export; Grype as scanner (versions not given) | No link in the preprint |
| Wang et al., TOSEM 2026 | Field compliance, consistency within and between tools, accuracy | Python: manifests plus imports, checked by two authors | C/C++, Java, Python; 3,287 repositories, two stages a year apart | cdxgen, ORT, Syft, ScanCode, sbom-tool, GitHub export (two versions each) | Code, Docker image and Zenodo data |
| Zhou et al., CODASPY 2026 | Generator agreement with lockfiles; false positives of vulnerability scanners; effect of call analysis | Lockfile; manual source review for vulnerabilities | Python, Rust, Ruby, PHP; 2,414 repositories, 16 reviewed by hand | Syft 1.33.0, Trivy 0.66.0, Grype (version not given) | Code published |
| Prado et al., preprint 2026 | Coverage against a fresh lockfile; classification of divergences | Regenerated lockfile, all dependency kinds included | JavaScript 2,050 and Rust 1,276 projects | Syft 1.38.2, Trivy 0.68.2, cdxgen 12.0.0 | Repository states fixed by SWHID; no code link found |
| Reichmann et al., preprint 2026 | Detection of components by inclusion mechanism | Built and run test projects, deviations checked by hand | 6 languages, 45 tests | cdxgen 12.1.5, Syft 1.42.4, Trivy 0.69.3, ORT 83.1.0, sbom-tool 4.1.5 | Announced for publication |
| Mirakhorli et al., 2024 | Survey of 84 tools; small interoperability exercise | One synthetic Maven project | Maven, 1 project | cdxgen, Syft, Trivy, ORT, spdx-sbom-generator (no versions) | Announced, no link |
| Imtiaz et al., ESEM 2021 | Differences in vulnerability reports between SCA tools | None (stated by the authors) | Maven and npm, one application with 44 repositories | 9 tools including OWASP Dependency-Check 5.3.2 and Eclipse Steady 3.1.10 | No link |
| Mandl et al., preprint 2026 | Vulnerability detection across ecosystems | Dataset derived from OSV, with a rebuild tool (abstract only read) | Several ecosystems | Not stated in the abstract | Rebuild tool released |
| SBOM-Generator-Benchmark (GitHub) | Content accuracy, conformance and a vulnerability lookup at source, artifact and image stage | Hand-written from the built artifact, with a proof script per case | 7 cases, 5 ecosystems | 14 generators, including Syft 1.51.0, Trivy 0.74.0, cdxgen 11.3.2 | Repository, versions recorded |

## SBOM generation accuracy studies

### On the Correctness of Metadata-based SBOM Generation (DSN 2024)

Sheng Yu, Wei Song, Xunchao Hu and Heng Yin. DSN 2024, pages 29 to 36, DOI [10.1109/DSN58291.2024.00018](https://doi.org/10.1109/DSN58291.2024.00018). Paper: <https://cs.ucr.edu/~heng/pubs/sbom-dsn24.pdf>. Artifact: <https://github.com/DeepBitsTechnology/sbom-benchmark>.

The study compares four generators on 7,876 GitHub repositories in nine languages by differential analysis (Jaccard similarity of name and version sets, duplicate rates), because the authors consider a large ground truth impractical. A small ground truth for Python requirements files uses the list that a `pip install` dry run would install. Against it, Trivy and Syft both reach precision 0.25 and recall 0.10, sbom-tool 0.74 and 0.73. The paper reports that Trivy and Syft drop unpinned requirements, that 74% of Python dependencies are transitive, and that about 10% of detected dependencies are duplicates. It also shows a "parser confusion" attack in which legal manifest syntax hides a dependency from generators. The authors are affiliated with a company that sells an SBOM service, and the paper does not contain a conflict of interest statement.

Comparison with ours: the paper treats what an installer would actually install as correct, which matches our ground truth. Our Python fixtures show the same pattern: on py-pinned, which has pinned direct dependencies and no lockfile, Syft and Trivy find 36% of the installed components, while tools that resolve the install find all of them. The paper leaves open whether development dependencies belong in an SBOM. We decided that question for our purpose (see below).

### Challenges of Producing Software Bill of Materials for Java (IEEE S&P 2023)

Musard Balliu, Benoit Baudry, Sofia Bobadilla and others (KTH). IEEE Security & Privacy 21(6), 2023. Preprint: <https://arxiv.org/abs/2303.11102>. Code: <https://github.com/chains-project/SBOM-2023>.

Six CycloneDX generators for Java are run on 26 Maven projects pinned by commit, inside Docker. The ground truth is the full output of `mvn dependency:tree`, including test-scope dependencies, which the authors keep because they matter for build-time supply chain attacks. Build-Info-Go has the best F1 (precision 94%, recall 87%); the CycloneDX Maven plugin has precision 92% and recall 66%. Causes of mismatch include excluded test dependencies, unresolved Maven properties, multiple versions in the tree, local jar files and the root project listed as a dependency. Some tools change element order or hash values between identical runs, and tools label the same dependency with different scope values, so the authors conclude that consumers cannot rely on scope labels. Three authors maintain one of the measured projects and say so. The authors note that a ground truth taken from one lifecycle stage may disadvantage tools aimed at another stage.

Comparison with ours: we pin tools and inputs in the same way. Our ground truth differs on scope: we exclude test dependencies because they are not in the shipped artifact. The paper's finding on scope labels agrees with what we see in the `scopeMislabeled` metric (cdxgen labels shipped Go modules as `optional`).

### More than Meets the Eye: On Evaluating SBOM Tools in Java (TOSEM 2026)

Menghan Wu, Yukai Zhao, Xing Hu, Xian Zhan, Shanping Li and Xin Xia. ACM TOSEM 35(7), DOI [10.1145/3766073](https://doi.org/10.1145/3766073). Replication package: <https://github.com/RebeWu/TOSEM25>.

We could not read the body of this paper (the publisher page refused access and no open copy was found); this summary rests on the abstract and the replication package. The study builds a benchmark of 152 Maven projects and separates three ways components enter a project: through the build tool (including local jar files), through dynamic loading, and as copied source code. The ground truth files in the package include test-scope dependencies. Pooling the published result tables ourselves, component recall is highest for sbom-tool and cdxgen (about 0.96 and 0.87) and lowest for Trivy, Dependency-Check and Syft (0.36 to 0.44); on the dynamic-loading and copied-source projects all tools perform poorly. These pooled values are our calculation and may differ from the averages in the paper.

Comparison with ours: our Maven and Gradle results show the same split between tools that run the build (cdxgen, BomLens, ORT reach recall 1 on most Maven fixtures) and tools that only read files (Syft has recall 0.31 on java-maven and 0 on the Gradle fixtures without a lockfile). Trivy differs: it reaches recall 1 on our Maven fixtures but 0 on Gradle fixtures without a lockfile. The paper's dynamic-loading and copied-source categories are not yet covered by our fixtures.

### SBOM Generation Tools Under Microscope: A Focus on the npm Ecosystem (SAC 2024)

Md Fazle Rabbi, Arifa I. Champa, Costain Nachuma and Minhaz F. Zibran. ACM SAC 2024, pages 1233 to 1241, DOI [10.1145/3605098.3635927](https://doi.org/10.1145/3605098.3635927). The link given on the author's former university page now redirects; the paper is listed on the author's site <https://sites.google.com/view/minhaz-zibran>.

Four generators are run on the 50 most starred npm projects that have a `package-lock.json`, with `npm list` output as ground truth. For component names, cyclonedx-node-module reaches precision 99.97% and recall 96.32%, cdxgen 83.91% and 97.49%, Syft 80.78% and 85.68%, ORT 74.75% and 76.29%. Dependency edges are much weaker (cdxgen 40.94% precision), and ORT produced empty output for 11 projects. Generating each SBOM twice is used as a reproducibility check.

Comparison with ours: with a lockfile, our npm results also converge (all generators score 1 on node-lock). The paper scores dependency edges, which we do not score.

### SBOM Generation Tools in the Python Ecosystem: an In-Detail Analysis (TrustCom 2024)

Serena Cofano, Giacomo Benedetti and Matteo Dell'Amico. IEEE TrustCom 2024, DOI [10.1109/TrustCom63139.2024.00077](https://doi.org/10.1109/TrustCom63139.2024.00077). Preprint: <https://arxiv.org/abs/2409.01214>.

The authors argue that reliable ground truth cannot be built for large real projects and instead build 12 synthetic Python projects that combine five front ends and five back ends with six chosen dependencies. They classify causes of error into ecosystem causes (for example, no standard Python lockfile) and tool causes (for example, Syft and Trivy dropping unpinned dependencies, Syft turning a range into an exact version, most tools ignoring `pyproject.toml`). They also note that tools which resolve versions at scan time can disagree with a later installation.

Comparison with ours: our py-range fixture shows the second point: every tool scores precision 0 there, because a version range resolved at scan time does not match the pinned ground truth. The paper's remark about resolution time applies to our lockfile-free fixtures; we re-derive their ground truth at the start of each round for this reason.

### Poking Around in the Dark: Why a Shared Understanding of Components Matters (preprint 2026)

Felix Reichmann, Wolfgang Krane, Alena Naiakshina, Martin Johns and Simon Koch. <https://arxiv.org/abs/2606.02442>.

The study lists the mechanisms by which components enter an application (package manager, build and linking, runtime loading, foreign function interfaces, copied files) and runs five generators with default settings on 45 tests in six languages. The ground truth comes from building and running the test projects. Package manager dependencies are found well; components included by the build or at runtime are mostly missed, and no tool passes the copied-file test. The authors conclude that the field first needs agreement on which components an SBOM should contain.

Comparison with ours: the study shares our view that the build is the reference. Its categories of inclusion mechanism are a useful way to label fixtures; we cover package managers, builds and binaries but have no copied-source or runtime-loading fixtures yet ([roadmap-fixtures.md](roadmap-fixtures.md)).

### A Landscape Study of Open Source and Proprietary Tools for SBOM (2024)

Mehdi Mirakhorli, Derek Garcia and others (University of Hawaii at Manoa). <https://arxiv.org/abs/2402.11151>.

The paper surveys 84 tools by use case and SBOM type and runs a small exercise on one synthetic Maven project under three scenarios. Tool versions are not given and the results figure is missing from the preprint. It names the lack of ground truth and of standard quality metrics as main gaps. With Maven available, cdxgen, Trivy and ORT reported transitive dependencies, while Syft read only the `pom.xml` and reported direct dependencies, which agrees with our java-maven result for Syft.

## SBOM quality and specification studies

### A Large Scale Empirical Analysis on the Adherence Gap between Standards and Tools in SBOM (TOSEM 2026)

Chengjie Wang, Jingzheng Wu, Hao Lyu and others (Institute of Software, Chinese Academy of Sciences). DOI [10.1145/3788692](https://doi.org/10.1145/3788692). Preprint: <https://arxiv.org/abs/2601.05622>. Artifacts: <https://github.com/dw763j/SAP>, Zenodo [10.5281/zenodo.14998624](https://doi.org/10.5281/zenodo.14998624).

Six tools generate 55,444 SBOMs for 3,287 repositories in two stages a year apart (October 2024 and October 2025), with a new tool version in each stage. The study measures field presence against the specifications and the NTIA minimum elements, agreement between tools, agreement of the same tool across its two versions, and accuracy on 100 Python repositories (660 packages) whose ground truth combines declared dependencies and imports and was checked by two authors. Agreement between tools on packages is low (about 8% to 13% on average), the same tool's two versions agree on only about half of the packages, and license accuracy is below 23% for every tool. Every tool fills the mandatory specification fields. Tools were run with options their documentation recommends.

Comparison with ours: the change between tool versions supports pinning versions per round, and also means our results describe the versions listed in `tools.lock` and should not be read as lasting properties of a tool. The study's ground truth includes declared dependencies that are not built, which our ground truth excludes. Our license axis gives much higher match rates (cdxgen 1.00, BomLens 0.97, ORT 0.89 on average), mainly because we score licenses only on components a tool found and our fixtures have curated license metadata; the two figures are not directly comparable.

### Mind the Gap: How SBOM Specification Ambiguities Lead to Divergent SBOMs (preprint 2026)

Alan Prado, Olivier Zendra, Olivier Barais and Philippe Boinot. <https://arxiv.org/abs/2609.19920>.

Syft 1.38.2, Trivy 0.68.2 and cdxgen 12.0.0 are compared on 2,050 JavaScript and 1,276 Rust projects whose states are fixed by Software Heritage identifiers (SWHID). The baseline is a freshly generated lockfile with all dependency kinds included, and each divergence is classified as a difference in notation, a design choice or a tool error. cdxgen covers nearly all lockfile entries in both ecosystems; Syft covers about 43% in JavaScript and 100% in Rust; Trivy 30% to 33% and 83% to 84%. With only a manifest, Syft and Trivy produce empty SBOMs without a warning. Syft excludes npm development dependencies but includes them for Yarn and pnpm. The authors explicitly reject counting development, test or build dependencies as false positives, arguing that a development SBOM and a deployment SBOM are different documents.

Comparison with ours: the empty output without a lockfile matches our npm-nolock result (Syft and Trivy recall 0, cdxgen recall 1). On scope, the paper takes the opposite position to ours. Our position is that the benchmark measures the deployment SBOM, and a tool that labels a non-shipped dependency with CycloneDX `scope: excluded` is not penalized ([methodology.md](methodology.md)). The paper's practice of logging every normalization step without editing the SBOM files is close to our practice of publishing raw outputs.

## Vulnerability reporting studies

### A Comparative Study of Vulnerability Reporting by Software Composition Analysis Tools (ESEM 2021)

Nasif Imtiaz, Seaver Thorn and Laurie Williams. ESEM 2021, DOI [10.1145/3475716.3475769](https://doi.org/10.1145/3475716.3475769). Preprint: <https://arxiv.org/abs/2108.12078>.

Nine SCA tools scan one application (OpenMRS, 44 repositories with Maven and npm projects). Commercial tools are anonymized because of license terms. There is no ground truth, and the authors describe what one would need (dependencies actually used, correct vulnerability data, exploitability). The number of reported vulnerable dependencies ranges from 17 to 332 for Maven and from 32 to 239 for npm, with OWASP Dependency-Check reporting the most. Causes include differences in vulnerability databases and affected version ranges, CPE-based matching that spreads one CVE over related packages, rejected or disputed CVEs, and identifiers other than CVE. All tools were run in the same month so that their databases were comparable. Eclipse Steady's reachability analysis found that most alerts concerned code that was not executed.

Comparison with ours: the paper supports two of our choices, freezing all vulnerability databases at the same date and accepting identifier aliases. It also warns that a "complete" CVE list depends on the database used, which is why our complete lists are tied to a snapshot date and re-verified each round. Our Dependency-Check results differ from the paper's: on our fixtures with complete CVE lists it reported no false positives wherever it ran, while its recall is uneven (for example 0 on py-vuln-pinned and on the Gradle and npm fixtures without a lockfile, where it also misses the build-resolved components). Five years of tool and database changes separate the two results.

### The Impact of SBOM Generators on Vulnerability Assessment in Python (ACNS 2025)

Giacomo Benedetti, Serena Cofano, Alessandro Brighente and Mauro Conti. ACNS 2025, DOI [10.1007/978-3-031-95764-2_19](https://doi.org/10.1007/978-3-031-95764-2_19). Preprint: <https://arxiv.org/abs/2409.06390>.

The SBOMs of five generators for 1,000 PyPI packages (sampled in proportion to build back ends) are fed to Grype, and the reported vulnerabilities are compared with a ground truth from `pip freeze` of a full installation audited by pip-audit, run at the same time. Average precision and recall are low for all existing generators (cdxgen 17% and 21%, Syft 12% and 16%, Trivy 12% and 14%), and the main cause is that on average 75% of the dependencies in an SBOM are not actually installed. The authors propose a pip extension that reaches about 81% on both. Tool versions are not given in the preprint, and the authors evaluate their own proposal alongside the others.

Comparison with ours: the principle that a dependency which is not installed is a false positive is the same as ours. The paper installs optional extras, so its ground truth is wider than a deployment. It measures the generator through one fixed scanner, while we score each vulnerability tool on its own and record which tools share a database ([methodology.md](methodology.md)).

### A Reality Check on SBOM-based Vulnerability Management (CODASPY 2026)

Li Zhou, Marc Dacier and Charalambos Konstantinou. DOI [10.1145/3800506.3803490](https://doi.org/10.1145/3800506.3803490). Preprint: <https://arxiv.org/abs/2511.20313>. Code: <https://github.com/damaoooo/validation>.

On 2,414 Python, Rust, Ruby and PHP repositories with lockfiles, Syft and Trivy produce identical component lists (Jaccard 1.0) that contain every lockfile entry. Grype and Trivy then report about 5,600 vulnerabilities each. Manual review of 16 repositories confirmed 9 of 113 reported vulnerabilities, a false positive rate of 92%, where "true" requires the vulnerable function to be reachable; function-level call analysis removed 62% of the false alarms. The paper argues that lockfiles should always be the input and that studies without them measure ambiguous input rather than tools. The vulnerability databases were not pinned.

Comparison with ours: the convergence with lockfiles matches our node-lock and gradle-lock results and is the reason our component fixtures focus on inputs without lockfiles. We disagree on the purpose of those fixtures: many real projects (Maven, Gradle without lock mode, Go before a build, Python requirements files) do not have a complete lockfile, and the tool's handling of that case is what users get. The paper's 92% figure counts unreachable vulnerabilities as false; our vulnerability axis counts every CVE that applies to a shipped version and handles reachability as a separate axis, so our precision values (between 0.50 and 1.00 on fixtures with complete CVE lists) answer a different question.

### A Ground-Truth-Based Evaluation of Vulnerability Detection Across Multiple Ecosystems (preprint 2026)

Peter Mandl, Paul Mandl, Martin Häusl and Maximilian Auch. <https://arxiv.org/abs/2604.21111>.

Only the abstract was read. The authors compare vulnerability detection systems against a dataset derived from OSV that maps vulnerabilities to package versions, release a tool that rebuilds the dataset from current OSV data, and report systematic differences caused by advisory coverage, identifier resolution and version range interpretation. The approach of publishing a rebuild tool for a database-derived ground truth is close to our snapshot procedure.

### Container image scanners

Javed and Toor ([arXiv 2101.03844](https://arxiv.org/abs/2101.03844)) compared Clair, Anchore and Microscanner on 59 Java container images and found that they miss vulnerabilities in application packages. Other container scanner comparisons we found measure agreement between tools rather than accuracy against a verified ground truth.

## Public benchmark repositories

### SBOM-Generator-Benchmark

<https://github.com/noregressions/SBOM-Generator-Benchmark> (read at commit 5ec3dc2, 2026-11-24).

Seven adversarial test cases in five ecosystems are each scanned at three stages (source, built artifact, container image) by 14 free generators with pinned versions. The ground truth is written from the built artifact and each case has a script that checks what ships; components are classed as shipped, not shipped and hidden (for example shaded jars or unlinked Go modules). Content accuracy and conformance (measured with sbomqs) are reported separately, and a vulnerability view looks components up in a recorded Grype database. Test and development components count against a tool only when they carry no scope label. The author develops one of the measured tools and states this in the README. On its Java case with 40 shipped components, Trivy finds 38 and Syft 9 at the source stage; on its Go case, Syft and Trivy list unlinked modules at the source stage.

Comparison with ours: this is the public project closest to our method (ground truth from the built artifact, pinned tools, disclosed operator interest). Its findings agree with ours on the same kinds of input: Syft's low recall on Maven source (ours: 0.31 on java-maven) and the listing of Go modules that are not linked (ours: the Windows-only mousetrap module on go-mod, listed by Syft, Trivy, osv-scanner, osv-scalibr and ORT). It treats scope labels the same way we treat `scope: excluded`. It is smaller (7 cases), has no license or reachability axis and no repository license file, and does not state an update schedule.

### Other repositories

The artifact of the DSN 2024 paper (<https://github.com/DeepBitsTechnology/sbom-benchmark>) contains test manifests and a small ground truth but no leaderboard. A report comparing nine tools on 36 fixtures ([gist](https://gist.github.com/mlieberman85/cb0ed7b600efb211dce0633e2c392626)) was written to evaluate one tool and does not explain how its ground truth was derived. The repository `ci-jy/sbom-truth-check` could not be found (it returns 404), so it is not covered here.

## SBOM document quality checkers

Several open source tools score SBOM documents rather than tool accuracy: [sbomqs](https://github.com/interlynk-io/sbomqs) (a 0 to 10 score and compliance profiles), [sbom-scorecard](https://github.com/eBay/sbom-scorecard) and the SPDX [ntia-conformance-checker](https://github.com/spdx/ntia-conformance-checker). Like our SBOM quality table, they check whether fields are present, not whether values are correct. Wang et al. and Prado et al. both point out this limit, which is why our quality table is kept out of the overall score.

## License detection

- ScanCode keeps a large data-driven test corpus for license detection (<https://github.com/aboutcode-org/scancode-toolkit/tree/develop/tests/licensedcode/data>). It is a regression suite for one tool, not a comparison between tools.
- Wolter, Barcomb, Riehle and Harutyunyan, "Open Source License Inconsistencies on GitHub" (2022, <https://oss.cs.fau.de/wp-content/uploads/2022/10/wolter-2022-open.pdf>), checked 250 repositories and 500 files by hand (one annotator) and report, for licenses inside source files, precision 0.83 and recall 0.77 for the FOSSology Nomos scanner and 0.75 and 0.79 for ScanCode. They count the difference between "only" and "or later" GPL variants as an error, which is a stricter match than our license family matching.
- The Software Heritage License Dataset ([arXiv 2308.11258](https://arxiv.org/abs/2308.11258)) labels 6.9 million license files with ScanCode and includes a hand-checked subset, which could serve as a source of ground truth for license texts.
- ClearlyDefined (<https://clearlydefined.io>) combines scanner output with curation by people through pull requests. Its data is useful as supporting evidence but is itself partly derived from the tools we measure.

We did not find a maintained public benchmark that compares license scanners against a shared ground truth.

## Reachability

- Ponta, Plate and Sabetta describe code-level detection and reachability for Java and Python dependencies (Empirical Software Engineering 25, 2020, DOI [10.1007/s10664-020-09830-x](https://doi.org/10.1007/s10664-020-09830-x)), implemented as [Eclipse Steady](https://github.com/eclipse/steady). Their manually curated dataset of vulnerability fixes (MSR 2019, <https://arxiv.org/abs/1902.02595>, data in <https://github.com/SAP/project-kb>) maps 624 vulnerabilities to fix commits, from which vulnerable functions can be derived.
- Mir, Keshani and Proksch (SANER 2023, <https://arxiv.org/abs/2301.07972>) build call graphs for Maven packages and report that only about 1% of projects that depend transitively on a vulnerable package call the vulnerable code. This measures the ecosystem, not tools.
- The Go vulnerability documentation (<https://go.dev/security/vuln>) describes govulncheck's call analysis and notes that it may over-approximate.
- Research on call graph soundness validates static call graphs against dynamic traces (for example the Jelly analyzer, <https://github.com/cs-au-dk/jelly>).

Commercial vendors publish descriptions of their reachability features, but we found no public, multi-tool reachability benchmark with an independent ground truth. Our reachability axis is limited to Go and uses the build result (linked packages and the binary's symbol table) plus OSV function lists as ground truth.

## Benchmark rules from neighboring fields

- [OWASP Benchmark](https://owasp.org/www-project-benchmark/) for static and dynamic application security testing contains test cases with known true and false results and scores each category with the Youden index (true positive rate minus false positive rate), then averages categories. It accepts only results that can be reproduced.
- NIST [SATE](https://www.nist.gov/itl/ssd/software-quality-group/static-analysis-tool-exposition-sate) (Static Analysis Tool Exposition) states that its purpose is not to choose the best tools. Detailed tool outputs were not released, participants could withdraw without being named, and test cases include pairs of vulnerable and fixed programs ([SATE V report](https://www.nist.gov/publications/sate-v-report-ten-years-static-analysis-tool-expositions)).
- [MLPerf submission rules](https://github.com/mlcommons/policies/blob/master/submission_rules.adoc) separate a Closed division (fixed reference model and settings) from an Open division, require that submitters review each other's results during a fixed review period before publication, and allow results to be moved or removed after objections.
- [SPEC fair use rules](https://www.spec.org/products/fairuse/) require that published comparisons cite the source and date, mark estimates, and do not compare results across major benchmark versions.
- van der Kouwe et al., "SoK: Benchmarking Flaws in Systems Security" (EuroS&P 2019, <https://www.vusec.net/projects/benchmarking-crimes/>), and the [SIGPLAN empirical evaluation checklist](https://www.sigplan.org/Resources/EmpiricalEvaluation/) list common faults such as selective benchmarks, unsuitable baselines and missing variance.
- SWE-bench Verified (<https://openai.com/index/introducing-swe-bench-verified/>) had each sample checked by three annotators and released the annotations. LiveCodeBench (<https://livecodebench.github.io>) tags each problem with its release date so that models are scored only on problems published after their training data.

## Where our design agrees and differs

Ground truth. Most studies take the result of a package manager or build tool as the reference (`mvn dependency:tree`, `npm list`, `pip install`, lockfiles), and several support the principle that a declared dependency which is not installed is a false positive (Yu et al., Benedetti et al., Reichmann et al., SBOM-Generator-Benchmark). Our ground truth goes one step further and uses what ends up in the built artifact (for example, Go modules whose code remains in the executable). Studies differ on scope: Balliu et al. and Wu et al. include test dependencies, Benedetti et al. include optional extras, and Prado et al. reject counting development dependencies as errors. Our choice follows from measuring the deployment SBOM; tools that state `scope: excluded` are not penalized.

Lockfiles. Zhou et al. and Prado et al. measure with lockfiles, where tools converge. We use lockfiles where we need fixed components (license and vulnerability axes) and leave them out where we measure component detection, because that is where tools diverge.

Sample size. Academic studies use hundreds to thousands of repositories, usually without a verified ground truth for most of them; studies with a verified ground truth use tens of projects or synthetic cases, as we do. Our real application fixtures (Caddy, bat, BookStack, Saleor) are a step towards larger verified samples, and bootstrap intervals on the leaderboard show how much the current fixture set can settle.

Versions and databases. Balliu et al., Wang et al., Prado et al. and SBOM-Generator-Benchmark record tool versions; Imtiaz et al. and Benedetti et al. run tools at the same time instead of freezing databases; SBOM-Generator-Benchmark records the database build date. We did not find another study that freezes the databases of several vulnerability tools together and re-verifies the complete CVE lists against each snapshot.

Repeated rounds. Wang et al. is the only study we found that measures the same tools again after a year. Most studies and repositories are single measurements. Our rounds repeat the measurement with new pinned versions and a new database snapshot.

Neutrality. Several sources disclose a relationship to a measured tool (Balliu et al., SBOM-Generator-Benchmark) or have authors affiliated with an SBOM vendor (Yu et al.), and one evaluates its own proposal (Benedetti et al.). Benchmark programs in other fields add procedures that we have only in part: peer review of submissions and a review period before publication (MLPerf), and statements that the results are not a purchasing ranking (SATE). Our operator's interest and the rules we apply are described in the [README](../README.md#operators-interests).

To our knowledge, among the sources above there is no other public SCA benchmark that is re-run in versioned rounds and publishes a leaderboard covering component, license and vulnerability accuracy across several ecosystems. SBOM-Generator-Benchmark does similar work on a smaller scope, and we may have missed projects that are not indexed by search engines.

## Sources that could not be read in full

- Wu et al., TOSEM 2026: the publisher page refused access; the abstract and replication package were read.
- Mandl et al., preprint 2026: only the abstract was read.
- `ci-jy/sbom-truth-check`: the repository could not be found.
- Rabbi et al., SAC 2024: the original link redirects; a copy listed on the author's site was read.
