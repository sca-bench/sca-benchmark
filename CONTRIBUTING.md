# Contributing a Tool

English | [한국어](CONTRIBUTING.ko.md)

This guide explains how to add an SCA tool to the sca-benchmark leaderboard.

## Model: integrate through contributions, verify with private validation fixtures

This combines the central automated evaluation used by AI model leaderboards (Hugging Face Open LLM Leaderboard) with validation on private problems (SWE-bench). Because SCA tools are deterministic executable code, they are integrated through adapter contributions rather than by submitting model files.

## OSS tools (grade 1, public leaderboard)

If the tool outputs CycloneDX (JSON), it can be listed without code. Add one entry to `adapters/community-tools.json` and send a PR (if a direct PR is difficult, you can also write the same content in the "Tool listing request" issue template).

```json
{
  "tool": "example-sca",
  "kinds": ["source"],
  "produces": ["component", "license"],
  "install": "curl -sSfL https://example.com/install.sh | sh",
  "cmd": "example-sca scan {src} -o {out} --format cyclonedx-json",
  "output": "file"
}
```

| Field | Meaning |
|---|---|
| `tool` | Tool name (lowercase, `[a-z0-9._-]`). Used for the leaderboard label and raw file names |
| `kinds` | Supported input kinds: `source`, `image`, `binary`, `firmware`, `sbom` |
| `produces` | Scoring axes (default `component`, `license` if omitted). Generator tools are not scored on the vulnerability axis |
| `install` | Tool install command. Used only when the PR preview CI installs the tool on the ubuntu runner |
| `cmd` | Run command. The first token is the executable, `{src}` is the scan target path, and `{out}` is the output file path |
| `cmdByKind` | (Optional) Commands per input kind. If absent, `cmd` is used |
| `output` | `stdout` (default) or `file` (for tools that write CycloneDX to the `{out}` path) |

Flow: 1. PR with the manifest entry. 2. CI installs the tool, runs it on all fixtures, and shows the scores as a table in the job summary of the PR check (for reference only: the frozen DB is not applied to the vulnerability axis). 3. After merge, the operator reflects it in the leaderboard through an official full run. If anyone can reproduce the result with the same version through the CLI, the tool is grade 1 (reproducible).

To try the entry on your computer, run `npx tsx runner/cli.ts run --only <tool>`. It also rewrites files under `results/` and `site/`. Do not commit those: restore them with `git restore results site && git clean -fd results`, and send only the manifest entry.

Only tools that do not output CycloneDX or that need special build preparation use a dedicated adapter: implement an `Adapter` in `adapters/<tool>.ts` (`run` returns a `ToolOutput`; `adapters/syft.ts` is a short example), register it in `runner/registry.ts`, and send a PR.

### Private validation fixtures (preventing overfitting)

The operator separately maintains private fixtures of the same types as the public fixtures (`fixtures/holdout/`, with ground truth in `expected/holdout/`, both gitignored). `npx tsx runner/cli.ts run --holdout` runs the same tools and scores the same axes, and the results are kept only in `results/private/holdout-scores.json` (not published on the public leaderboard). The private leaderboard shows, per tool, the public fixture average next to the private validation average, and marks a possible overfitting signal when the public average is clearly higher than the private validation average (by 0.2 or more). The inputs, ground truth, and individual scores of the private validation fixtures are not published, because publishing them would remove their effect against overfitting.

So that anyone can confirm later that their contents did not change, the file count and a bundle hash of each private validation fixture are published in `results/public/holdout-hashes.json` before a round is measured, and `run-info.json` records the sha256 of that file. Each fixture is used for two rounds and then becomes a public fixture; at that point `npx tsx runner/cli.ts holdout-hashes verify` checks that it matches the first published hashes (see the section on checking fixtures each round in the methodology).

## Commercial tools

Their licenses make it difficult to publish and reproduce results. There are two paths.

1. **Vendor self-reported (grade 3, self-reported)**: when the vendor submits the raw output for the standard fixtures in the defined format, the operators rescore it with the benchmark scoring code and publish it labeled "not independently reproduced". The submission, verification, and publication rules are in `docs/vendor-submission.md`. `runner/cli.ts submission inputs` and `submission prepare` give the round's inputs, and `submission check` validates a submission and previews its scores before you open the "Tool listing request" issue.
2. **Private runs by license holders**: license holders can run the tool in their own environment using the `adapters/private` overlay. Those results are not published on the public leaderboard.

## Disputing ground truth

If you believe the ground truth data (expected) is wrong, raise it with evidence using the "Ground truth dispute" issue template.

- Criteria: the ground truth is the actual build result (the contents of the shipped artifact), and vulnerabilities are as of the dbSnapshot date. Decisions are based only on reproducible evidence (build reproduction logs, distribution security trackers, NVD/OSV, original file header text). The ground truth derivation procedure recorded in the notes of each expected file is the starting point for verification.
- Decision makers: the benchmark operators (repository maintainers of the sca-bench organization), with external reviewers approving disputes that involve the operator's interests ([GOVERNANCE.md](GOVERNANCE.md)). Vendors raise disputes through the same path and under the same criteria.
- If accepted: the expected file is corrected and rescored (`score`), and the reason for the change is recorded in the notes and the PR. If rejected: the issue is answered with the reasons.

## Neutrality principles

- No paid rankings.
- Ground truth is derived from actual build and install results, not from tool output.
- Vendor submissions are labeled self-reported.
- Raw outputs are published (transparency): each score detail on the leaderboard links to the raw output (`results/public/raw/`) that produced the score, and the run record (`results/public/run-info.json`: run date, vulnerability DB snapshot) is published with it. The run logs of the PR preview CI are also public.

## Contributing new fixtures

Apart from tool adapters, fixture contributions are welcome. Put the project in `fixtures/<name>/` and write the ground truth in `expected/<name>.json` (decide whether to expose a lockfile based on the axis the fixture targets). [docs/fixtures.md](docs/fixtures.md) describes how the existing fixtures are designed.

## Regenerating scores when scoring code or ground truth changes

A PR that changes scoring logic (`core/`) or ground truth (`expected/`) must regenerate `results/public/{scores,outputs}.json` with `npm run score` in the same PR and commit them together. The golden rescoring test in CI checks that "rescoring of preserved raw output == committed scores", so the test fails if the regeneration is missed.
