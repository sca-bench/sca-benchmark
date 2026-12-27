<img src="docs/assets/logo.svg" alt="SCA Bench logo" width="64" height="64">

# SCA Bench

English | [한국어](README.ko.md)

SCA Bench is a neutral benchmark that measures how accurate SCA (Software Composition Analysis) tools are across various development environments, using ground truth data, and publishes the results on a public leaderboard. It is run by the independent organization [sca-bench](https://github.com/sca-bench). The leaderboard is at https://sca-bench.github.io/leaderboard/.

## Evaluate your own tool

Score the SCA tool you use, commercial or open source, on your own computer and compare it with the published tools. Tools are compared through the SBOM (software bill of materials, the list of components in a piece of software) they produce; CycloneDX is one standard SBOM format. The benchmark sends nothing out. You need Node.js 20 or later and access to the npm registry. Docker is needed only if you scan the container image inputs, and you do not need `scripts/install-tools.sh`.

```bash
npm ci
npm run try -- "my-tool scan {src} --format cyclonedx-json -o {out}"   # a tool with a command line
npm run try                                                            # a tool with only a web page: follow the printed steps
```

Replace `my-tool scan ...` with your tool's own command; `{src}` is the input folder and `{out}` is the result file. If `npm ci` fails with a certificate error on a company network (such as `SELF_SIGNED_CERT_IN_CHAIN`), point Node.js at your company CA certificate: `NODE_EXTRA_CA_CERTS=/path/to/ca.pem npm ci`. If it still fails, also try npm's own `cafile` setting (`npm config set cafile /path/to/ca.pem`). Other tools need their own variables: see [networks that intercept TLS](docs/reproduce.md#networks-that-intercept-tls).

Result formats and how to get a tool listed: https://sca-bench.github.io/docs/evaluate. To submit results of a tool you run yourself (self-reported), see [docs/vendor-submission.md](docs/vendor-submission.md).

## Reading the scores

A fixture is a project under test, with its own ground truth. An axis is one thing that is measured, such as components, licenses or vulnerabilities. A round is one dated measurement of the tools (for example `2026-12`) with the tool versions and the vulnerability database frozen. The grade says where a result came from (see Reproducibility below). An AIBOM is a bill of materials for AI models.

F1 is the basis for comparing tools. It combines precision (the share of reported items that are correct) and recall (the share of ground truth items that were found). It is a value from 0 to 1. The leaderboard's summary cards and its tables by ecosystem show it as a decimal (0.95), and the All metrics tables show it as a percentage (95%). The leaderboard marks cells that are not ordinary scores as follows.

| On the leaderboard | Meaning | In the average |
|---|---|---|
| unsupported | not a run target for that fixture, or the tool does not produce the metric | left out |
| `—` | not measured, or nothing to compare | left out |
| 0 | a measured target that the tool did not find | counted as 0 |
| input unsupported n | n fixtures whose input the tool does not accept | counted as 0 |
| partial failure | the tool reported a failure during the scan, so its result may be incomplete | scored as reported |
| ⚠ | a run error left no score | left out |
| run error n | n fixtures where the tool failed again when rerun | counted as 0 |

The limits of these numbers are listed under Scope and limits below.

## Why

Published studies of SCA and SBOM tools are mostly one-time measurements, and we did not find a public SCA leaderboard that is updated in rounds, uses ground truth data, and covers components, licenses, vulnerabilities, remediation, firmware and AIBOM (AI model bill of materials) together; we may have missed some. This project aims to provide one. See [docs/related-work.md](docs/related-work.md).

## Methodology essentials

Each axis fixes one variable at a time. When a lockfile is present, most tools produce the same component list and the comparison is meaningless, so fixtures are built differently depending on the axis being measured.
- Component completeness and false positives: measured on sources without a lockfile, vendored code, binaries, and firmware (inputs where tools diverge).
- License accuracy: fix the components and compare licenses.
- Vulnerability accuracy and remediation: fix the vulnerable versions and the DB snapshot, then compare.

Ground truth is derived from actual build and install results, not from tool output. Each ground truth file records how it was derived and how it was reviewed (`derivation`, `review`). Every fixture has been checked by an independent re-derivation that did not see the ground truth; no reviewer outside the operator has checked it yet, and disputes with evidence are welcome. Fixtures whose vulnerability ground truth is not complete are scored on recall only (precision is scored only when the ground truth is complete).

How these choices compare with published studies of SCA and SBOM tools and with other benchmarks is summarized in [docs/related-work.md](docs/related-work.md).

## Scope and limits

- Ground truth: AI agents wrote it from actual build results and separate agents verified it. No ground truth file is recorded as reviewed by a person yet.
- ORT: only its analyzer and CycloneDX reporter run, without an `.ort.yml` file. The scanner, advisor and evaluator are not run, so some cells are low, such as Go licenses ([docs/tool-settings.md](docs/tool-settings.md)).
- Unsupported input is treated in two ways. A tool that does not accept an input counts as 0 in the average. When a fixture's ground truth lists the tools to run (`tools`), a tool not on the list is left out of the average for that fixture. Only some binary fixtures and the fixtures for firmware, AI model files, reachability and file-level licenses have such a list. The operator sets each list per fixture, with any recorded reason in the notes of the ground truth file: binary fixtures list tools whose documentation covers the input (grype is left out because it is not scored on components), and file-level license fixtures list tools that read files directly. No reason is recorded for the reachability lists, so there is no settled criterion for them.
- There is no overall score (the overall row of the SBOM quality table is an exception: it is the average of 16 field items, not a ground-truth score). In Dependencies, tools have values in one to four of the columns (components, licenses, vulnerabilities, remediation), so an average of the columns would not be comparable between tools. Each column is ranked on its own.
- Some scoring rules still accept answers that are not exactly right: extra licenses are not penalized, license families do not distinguish `-only` from `-or-later`, BSD clause counts or Apache and MPL versions, transitive components are matched without their version, and CVEs are matched without the package. These are to be reviewed in the next round ([docs/methodology.md](docs/methodology.md)).
- The operator maintains one of the measured tools, OWASP BomLens (see Operator's interests below).

## Structure

```
fixtures/   Projects under test (built per axis strategy)
expected/   Ground truth JSON (per fixture, derived from the actual build)
adapters/   Per-tool adapters (normalize to a common output)
core/       Common schema, identifier normalization and matching, scoring engine
runner/     Run orchestration + leaderboard generation (CLI)
results/    Run outputs (raw output + score JSON)
site/       Leaderboard static site (English by default, Korean under ko/)
docs/       Methodology, governance, reproduction procedure
```

## Running

To reproduce the published results, follow [docs/reproduce.md](docs/reproduce.md): rescoring the published raw outputs needs only Node.js, and measuring again needs the round's vulnerability databases and tool versions. The commands below run the open-source tools with whatever databases are current on that day, so their results are a new measurement, not a reproduction. You need Node.js 20 or later, network access, and Docker (container image fixtures and BomLens). `scripts/install-tools.sh` also needs curl, tar, unzip, Go (for osv-scalibr) and Java 25 (for ORT). To check only the ground truth of a fixture, see [docs/reviewer-guide.md](docs/reviewer-guide.md).

```bash
npm ci
sh scripts/install-tools.sh           # Install measurement tools at the pinned versions in tools.lock (separate from global installs)
sh scripts/install-tools.sh scancode  # ScanCode Toolkit, only for the file-level license fixtures (needs Python)
npx tsx runner/cli.ts run [fixture]   # Run tools + score + generate leaderboard
npx tsx runner/cli.ts site            # Regenerate only the site from results
npx tsx runner/cli.ts site --deploy <dir> --home <url> --home-label <name>  # Bundle for an external static site (English <dir>/, Korean <dir>/ko/)
```

`tools.lock` is the single source of tool versions. If the install path (`~/.local/share/sca-benchmark/tools`, changed with `SCAB_TOOLS_HOME`) exists, the runner puts its `bin` at the front of PATH, so measurements use the pinned versions even if other versions are installed globally. For BomLens, `SCAB_BOMLENS_TAG` (for example `1.13.2`) sets the image tag, and `SCAB_BOMLENS_SCAN_SH` sets the `scan-sbom.sh` from the same release.

## Reproducibility

- Reproducible: anyone can rerun the same version of the tool (OSS tools). With the same versions and the same round's vulnerability database snapshot, the results should be the same, except where a tool reads live data. The snapshot is a CI artifact that can be downloaded with a GitHub login and expires after 90 days. After that, `vuln-db restore` brings back part of them ([methodology](docs/methodology.md#restoring-a-rounds-databases)): grype and trivy only while their upstream providers keep the files, OSV as a selection without the Debian file, and nothing for dependency-check. It also needs the same tool versions installed, so results from a later rerun can differ. Rescoring the published raw outputs (`npm run score`) is always possible. The steps are in [docs/reproduce.md](docs/reproduce.md). The ranked tables on the public leaderboard include only this grade.
- Self-reported: the vendor runs the tool and submits the results, and it is stated when independent reproduction is not possible. These results (grade 3) are shown in a separate section of the leaderboard and are not ranked together with the reproducible ones.

## Public scope

The project is published as open source, and the leaderboard is publicly accessible. The results the benchmark measures and publishes itself come only from open-source tools that anyone can reproduce. Results of tools that require a license or an account are published only through the self-reported path, and the adapters and settings for such tools are kept in a private overlay (gitignore).

Transparency: the raw outputs that produced the scores are published under `results/public/raw/` and linked directly from the score details on the leaderboard. The run record (`results/public/run-info.json`: run date, vulnerability DB snapshot, list of pinned tool versions) is published as well.

## Operator's interests

The current operator is a maintainer of OWASP BomLens, one of the tools being measured. To keep results from favoring the operator's tool, the following rules apply. Decisions that change BomLens's scores need approval from an external reviewer ([GOVERNANCE.md](GOVERNANCE.md)).

- Scoring axes are chosen from public standards (CISA, G7 AI SBOM minimum elements, and others) and this repository's roadmap, not from any tool's feature list. Axes on which the operator's tool loses are included in the same round.
- Each round uses the public release of each tool as is. Improvements made after seeing the results are reflected in the next round, and no single tool is remeasured within a round. In round 2026-12 the rule that improvements are reflected in the next round was not kept: all tools were remeasured on 2026-12-16 on the standard GitHub runner, replacing the results published on 2026-12-14, and that run used BomLens 1.15.16, which includes fixes made after seeing those results (see the round record in [docs/methodology.md](docs/methodology.md)).
- Ground truth is determined from actual build and install results, not from tool output, and each ground truth file records how it was derived. All raw outputs that produced the scores are published.
- Anyone can dispute ground truth or scoring through the issue templates, and disputes are accepted when the evidence is reproduced (CONTRIBUTING.md).
- The operator uses the public fixtures and their published results to find and fix BomLens defects. For example, BomLens v1.15.14 (December 2026) fixes false positives and missed components first seen on seven public fixtures in round 2026-12. Every other maintainer has the same files and raw outputs. Because this makes BomLens the tool most exposed to the public fixtures, each round publishes its average on existing fixtures next to its average on fixtures new to that round.

## Contributing (tool listing, fixtures, ground truth disputes)

To add your tool to the leaderboard, see [CONTRIBUTING.md](CONTRIBUTING.md). A tool that outputs CycloneDX is listed without code through a PR that adds one entry to `adapters/community-tools.json`, and when the PR is opened, CI runs the tool and shows a preview of the scores. Commercial tools have a self-reported path (grade 3: the vendor runs the tool and submits the results) (`docs/vendor-submission.md`). Fixture proposals and ground truth disputes use the issue templates (tool listing request, fixture proposal, ground truth dispute). What external reviewers do and how they start is in [docs/reviewer-guide.md](docs/reviewer-guide.md).

How each tool is invoked, and the optional recommended profile (`SCAB_PROFILE=recommended`) that turns on settings the tools' own documentation recommends, are described in [docs/tool-settings.md](docs/tool-settings.md). Tool maintainers are welcome to propose better settings by PR.

## License

The code is licensed under the [Apache License 2.0](LICENSE) (`Apache-2.0`).

The ground truth data in `expected/` and the scoring results in `results/public/` (`scores.json`, `outputs.json`, `quality.json`, `run-info.json`) are licensed under [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/) (`CC-BY-4.0`). When you reuse or cite them, credit "SCA Bench (sca-bench)", link to https://github.com/sca-bench/sca-benchmark, name the license, and state the round and tool versions. See [expected/README.md](expected/README.md) and [results/public/README.md](results/public/README.md).

These are not covered by either license:

- `results/public/raw/` holds each tool's original output as it was produced, published so that scores can be checked. It contains text that the tools copy from their data sources, such as vulnerability advisories and package metadata, so it keeps the terms of those tools and sources.
- `results/public/submissions/` holds files that vendors submitted. They keep the vendor's terms.
- Third-party software in `fixtures/` (the BusyBox executable, modules included in the Go executable, the Gradle Wrapper) is used only as benchmark input and remains under its original license. The list, license texts, and the corresponding BusyBox source are in [NOTICE](NOTICE) and `third_party/`.

### How to cite

To cite the benchmark itself, use [CITATION.cff](CITATION.cff) (GitHub shows it as "Cite this repository"). To cite a number, write "SCA Bench (sca-bench), round, tool and version, https://sca-bench.github.io/leaderboard/, CC BY 4.0". How each round is released is described in [docs/release.md](docs/release.md).

## Status

v1 in operation. Ten open-source tools are measured per round, and the results are published at https://sca-bench.github.io/leaderboard/. The repository is https://github.com/sca-bench/sca-benchmark.
