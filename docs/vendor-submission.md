# Vendor Self-Reported Submission

English | [한국어](vendor-submission.ko.md)

This is the path to the leaderboard for tools we do not run ourselves, for example because their license or account terms make independent reproduction difficult. The vendor runs the tool on the round's public fixtures and submits the raw outputs. The benchmark code scores them. Only the vendor, or someone the vendor has authorized, can submit. Results are published in a separate grade (grade 3) labeled "Vendor self-reported, not independently reproduced" and are not ranked together with the reproducible (grade 1) tools.

## Before you start

You need Git, Node.js 20 or later and network access.

```bash
git clone https://github.com/sca-bench/sca-benchmark.git
cd sca-benchmark
npm install
```

If `npm install` fails with a certificate error on a company network, set `NODE_EXTRA_CA_CERTS` to your company CA certificate file and run it again. If it still fails, also try npm's own `cafile` setting (`npm config set cafile /path/to/ca.pem`). `submission prepare` downloads remote sources, so it uses the network and can take several minutes with little output. Container image inputs are written only as `image-ref.txt`: pull the image named there with Docker (`docker pull "$(cat image-ref.txt)"`) before scanning it.

## Which round and which fixtures

A submission targets one measurement round (for example `2026-12`). The fixture set of a round is the public fixtures measured in that round, and each round freezes its vulnerability database on one date (the DB freeze, shown as the vulnerability database snapshot on the leaderboard).

- `npx tsx runner/cli.ts submission inputs --out inputs.json` lists every input of the current round: fixture, input kind, build target, scored axes, and how the input is pinned (repository path with a sha256 over its files, remote repository with commit and archive sha256, or container image reference with its sha256 hash).
- `npx tsx runner/cli.ts submission prepare <dir>` puts every input in `<dir>/<fixture>/` (repository fixtures as tracked files only, remote sources downloaded and checked against their sha256, binaries and firmware as files, images as `image-ref.txt`) and writes `inputs.json` next to them.
- Submission period: from the day the round's results are published until the measurement of the next round starts (`submissionsClosed` in `reports/highlights.json`; while it is absent, submissions are open). `runDate` must be on or after the freeze. Late submissions wait for the next round.

The short way is `npm run try -- "<command>" --all` and then `npm run try -- --submit`: it fills in the manifest, runs the check and builds one zip. The rest of this page describes what is in it and how to build it by hand, which you need for container images.

## What to submit

A directory with `submission.json` (the manifest) and one raw output file per fixture.

```json
{
  "schema": 1,
  "tool": "example-scanner",
  "version": "4.2.1",
  "round": "2026-12",
  "runDate": "YYYY-MM-DD",
  "environment": "Ubuntu 24.04 x86_64, JDK 21, Node 22",
  "settings": "example-scanner scan <input> --format cyclonedx-json --offline",
  "singleConfiguration": true,
  "axes": ["component", "license", "vulnerability"],
  "inputKinds": ["source", "image"],
  "vulnDbDate": "2026-12-19",
  "contact": "Jane Doe <jane@example.com>",
  "homepage": "https://example.com/scanner",
  "reproduction": "how a license holder reproduces the run",
  "publicationConsent": true,
  "raws": [
    { "fixture": "node-lock", "file": "raw/node-lock.cdx.json", "format": "cyclonedx-json", "sha256": "..." }
  ]
}
```

- Formats: CycloneDX JSON or SPDX 2.x JSON. SPDX packages count when they carry a `purl` external reference; licenses come from `licenseConcluded`, or `licenseDeclared` when the former is empty or NOASSERTION. Vulnerabilities are read only from CycloneDX, so submit CycloneDX for every fixture when `axes` includes `vulnerability` (a VEX `analysis.state` of `not_affected` counts as a reachability verdict).
- One configuration for all fixtures of an input kind, stated in `settings` and confirmed by `singleConfiguration: true`. The command may differ between input kinds (for example source folders and JAR files), the same as for the tools we run. Per-fixture tuning is not accepted.
- `inputKinds` declares the input kinds the tool supports. A fixture of a declared kind without a raw scores 0, the same rule we apply to the tools we run. Fixtures restricted to specialist tools (file licenses, reachability, AI model files) are scored only when you submit a raw for them.
- `runDate` is the day you ran the tool, written as `YYYY-MM-DD`.
- `vulnDbDate` is required for the vulnerability axis. The leaderboard shows its difference from each fixture's snapshot.
- `sha256` of every raw is in the manifest. `submission hash <dir>` fills it in (and writes a manifest template when none exists, listing `raw/<fixture>.<anything>.json`).

Before submitting, run `npx tsx runner/cli.ts submission check <dir>`. It validates the manifest and every raw, reports missing fixtures and unparseable files, and prints a preview score table. It writes nothing. Then open a "Tool listing request" issue and attach the directory as a zip (or a link to it). The operators run the same check.

## Verification and publication

1. The operators run `submission import <dir>`. The benchmark code rescores the raws (the vendor does not calculate scores). Import refuses a submission with any check error.
2. Published: the scores, the manifest and the raw outputs, labeled with the tool name, version, round, run date, settings, vulnerability database date and the "Vendor self-reported, not independently reproduced" badge.
3. Scores are stored under the tool name `<tool>@self-reported`, so a submission can never replace the rows of a tool we run ourselves under the same name.
4. Resubmission: the latest valid submission for a round replaces earlier ones. Earlier submissions stay in `results/public/submissions/<tool>/<round>/` as history.

## Disputes and neutrality

- Disputes about ground truth use the "Ground truth dispute" issue template with reproducible evidence, the same path as everyone else.
- No paid rankings. Submission and publication are free and follow the same display rules as other tools.
- If submitted results differ greatly from the reproducible tools, the operators may check the cause before publication and note it with the results.
