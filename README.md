<img src="docs/assets/logo.svg" alt="SCA Bench logo" width="64" height="64">

# SCA Bench

English | [한국어](README.ko.md)

SCA Bench is a neutral benchmark that measures how accurate SCA (Software Composition Analysis) tools are across various development environments, using ground truth data, and publishes the results on a public leaderboard. It is run by the independent organization [sca-bench](https://github.com/sca-bench). The leaderboard is at https://sca-bench.github.io/leaderboard/.

## Evaluate your own tool

Score the SCA tool you use, commercial or open source, on your own computer and compare it with the published tools. The benchmark sends nothing out. You need Node.js 20 or later.

```bash
npm install
npm run try -- "my-tool scan {src} --format cyclonedx-json -o {out}"   # a tool with a command line
npm run try                                                            # a tool with only a web page: follow the printed steps
```

Result formats and how to get a tool listed: https://sca-bench.github.io/docs/evaluate

## Why

Published studies of SCA and SBOM tools are mostly one-time measurements, and we did not find a public SCA leaderboard that is updated in rounds, uses ground truth data, and covers components, licenses, vulnerabilities, remediation, firmware and AIBOM together; we may have missed some. This project aims to provide one. See [docs/related-work.md](docs/related-work.md).

## Methodology essentials

Each axis fixes one variable at a time. When a lockfile is present, most tools produce the same component list and the comparison is meaningless, so fixtures are built differently depending on the axis being measured.
- Component completeness and false positives: measured on sources without a lockfile, vendored code, binaries, and firmware (inputs where tools diverge).
- License accuracy: fix the components and compare licenses.
- Vulnerability accuracy and remediation: fix the vulnerable versions and the DB snapshot, then compare.

Ground truth is derived from actual build and install results, not from tool output. Each ground truth file records how it was derived and how it was reviewed (`derivation`, `review`). Every fixture has been checked by an independent re-derivation that did not see the ground truth; no reviewer outside the operator has checked it yet, and disputes with evidence are welcome. Fixtures whose vulnerability ground truth is not complete are scored on recall only (precision is scored only when the ground truth is complete).

How these choices compare with published studies of SCA and SBOM tools and with other benchmarks is summarized in [docs/related-work.md](docs/related-work.md).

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

```bash
npm install
sh scripts/install-tools.sh           # Install measurement tools at the pinned versions in tools.lock (separate from global installs)
npx tsx runner/cli.ts run [fixture]   # Run tools + score + generate leaderboard
npx tsx runner/cli.ts site            # Regenerate only the site from results
npx tsx runner/cli.ts site --deploy <dir> --home <url> --home-label <name>  # Bundle for an external static site (English <dir>/, Korean <dir>/ko/)
```

`tools.lock` is the single source of tool versions. If the install path (`~/.local/share/sca-benchmark/tools`, changed with `SCAB_TOOLS_HOME`) exists, the runner puts its `bin` at the front of PATH, so measurements use the pinned versions even if other versions are installed globally. For BomLens, `SCAB_BOMLENS_TAG` (for example `1.13.2`) sets the image tag, and `SCAB_BOMLENS_SCAN_SH` sets the `scan-sbom.sh` from the same release.

## Reproducibility

- Reproducible: anyone can rerun the same version and get the same result (OSS tools). The public leaderboard includes only this grade.
- Self-reported: the vendor runs the tool and submits the results, and it is stated when independent reproduction is not possible.

## Public scope

The project is published as open source, and the leaderboard is publicly accessible. Public materials include only results from open-source tools that anyone can reproduce. Tools that require a license or an account are published only through the self-reported path, and the adapters and settings for such tools are kept in a private overlay (gitignore).

Transparency: the raw outputs that produced the scores are published under `results/public/raw/` and linked directly from the score details on the leaderboard. The run record (`results/public/run-info.json`: run date, vulnerability DB snapshot, list of pinned tool versions) is published as well.

## Operator's interests

The current operator is a maintainer of OWASP BomLens, one of the tools being measured. To keep results from favoring the operator's tool, the following rules apply. Decisions that change BomLens's scores need approval from an external reviewer ([GOVERNANCE.md](GOVERNANCE.md)).

- Scoring axes are chosen from public standards (CISA, G7 AI SBOM minimum elements, and others) and this repository's roadmap, not from any tool's feature list. Axes on which the operator's tool loses are included in the same round.
- Each round uses the public release of each tool as is. Improvements made after seeing the results are reflected in the next round, and no single tool is remeasured within a round.
- Ground truth is determined from actual build and install results, not from tool output, and each ground truth file records how it was derived. All raw outputs that produced the scores are published.
- Anyone can dispute ground truth or scoring through the issue templates, and disputes are accepted when the evidence is reproduced (CONTRIBUTING.md).
- The operator uses the public fixtures and their published results to find and fix BomLens defects. For example, BomLens v1.15.14 (December 2026) fixes false positives and missed components first seen on seven public fixtures in round 2026-12. Every other maintainer has the same files and raw outputs. Because this makes BomLens the tool most exposed to the public fixtures, each round publishes its average on existing fixtures next to its average on fixtures new to that round.

## Contributing (tool listing, fixtures, ground truth disputes)

To add your tool to the leaderboard, see [CONTRIBUTING.md](CONTRIBUTING.md). A tool that outputs CycloneDX is listed without code through a PR that adds one entry to `adapters/community-tools.json`, and when the PR is opened, CI runs the tool and shows a preview of the scores. Commercial tools have a self-reported (grade 3) path (`docs/vendor-submission.md`). Fixture proposals and ground truth disputes use the issue templates (tool listing request, fixture proposal, ground truth dispute). What external reviewers do and how they start is in [docs/reviewer-guide.md](docs/reviewer-guide.md).

How each tool is invoked, and the optional recommended profile (`SCAB_PROFILE=recommended`) that turns on settings the tools' own documentation recommends, are described in [docs/tool-settings.md](docs/tool-settings.md). Tool maintainers are welcome to propose better settings by PR.

## License

The code is licensed under the [Apache License 2.0](LICENSE) (`Apache-2.0`).

The ground truth data in `expected/` and the scoring results in `results/public/` (`scores.json`, `outputs.json`, `quality.json`, `run-info.json`) are licensed under [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/) (`CC-BY-4.0`). When you reuse or cite them, credit "SCA Bench (sca-bench)", link to https://github.com/sca-bench/sca-benchmark, name the license, and state the round and tool versions. See [expected/README.md](expected/README.md) and [results/public/README.md](results/public/README.md).

These are not covered by either license:

- `results/public/raw/` holds each tool's original output as it was produced, published so that scores can be checked. It contains text that the tools copy from their data sources, such as vulnerability advisories and package metadata, so it keeps the terms of those tools and sources.
- `results/public/submissions/` holds files that vendors submitted. They keep the vendor's terms.
- Third-party software in `fixtures/` (the BusyBox executable, modules included in the Go executable, the Gradle Wrapper) is used only as benchmark input and remains under its original license. The list, license texts, and the corresponding BusyBox source are in [NOTICE](NOTICE) and `third_party/`.

## Status

v1 in operation. Ten open-source tools are measured per round, and the results are published at https://sca-bench.github.io/leaderboard/. The repository is https://github.com/sca-bench/sca-benchmark.
