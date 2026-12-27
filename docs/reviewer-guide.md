# External Reviewer Guide

English | [한국어](reviewer-guide.ko.md)

What external reviewers of SCA Bench do, and how to start a first review. [GOVERNANCE.md](../GOVERNANCE.md) defines the role and its authority.

## Why reviewers are needed

The operator is a maintainer of OWASP BomLens, one of the measured tools. AI agents wrote the ground truth from actual build results, and other agents checked it separately. No ground truth file is recorded as reviewed by a person yet. Reviewers check that the ground truth is correct and that the operator's decisions do not favor one tool.

## What reviewers do

| Task | Description |
|---|---|
| Review ground truth | Pick a fixture and check that its ground truth matches the actual build result |
| Approve changes | Read PRs that change BomLens's scores or the governance rules, and approve or object |
| Decide disputes | Look at the evidence in a ground truth dispute and give an opinion |

## Before you start

1. Tell the operator whether you have an interest in any measured tool. For example, if you take part in developing or selling one, you cannot be an external reviewer.
2. Say whether you agree to have your name, affiliation and term published in the governance document. They are not written down before you agree.
3. Tell the operator which GitHub account you will use for reviews.

## Your first ground truth review

We suggest starting with `java-maven`, a small fixture with 13 components in its ground truth.

1. Read [fixtures/java-maven/pom.xml](../fixtures/java-maven/pom.xml) and think about which libraries end up in the shipped software.
2. Open [expected/java-maven.json](../expected/java-maven.json). `components` is the ground truth list, `notes` explains the reasons (in Korean), and `derivation` describes how it was made.
3. Check the following.
   - Is a shipped component missing, or is a component listed that is not shipped?
   - Are the versions and licenses correct?
   - Does each listed vulnerability apply to that version? Unless `vulnComplete` is true, the vulnerability list is partial, so check only the listed ones.
   - Are the reasons in `notes` clear and well supported?
4. To repeat the build yourself, run the following on a computer with Node.js and Docker. It prints `✓ java-maven` when the result matches the ground truth.

   ```bash
   git clone https://github.com/sca-bench/sca-benchmark.git
   cd sca-benchmark
   npm install
   npx tsx runner/cli.ts truth-check java-maven
   ```

   To see only the list produced by the build, run `sh truth/java-maven/derive.sh`. Both commands check components and versions only, not licenses or vulnerabilities. Vulnerabilities are checked with `npx tsx runner/cli.ts truth-check --vulns java-maven --db <snapshot>`, which looks up the ground truth components in the round's frozen OSV DB. It checks only within those components and within OSV: a component missing from the ground truth, or a record outside OSV, is not caught by it. It needs that snapshot (see "Checking the vulnerability ground truth against the frozen OSV DB" in the methodology). The Android fixtures (`android-app`, `android-flavor`) need an SDK image that you build yourself; when it is missing, the command prints how to build it.

## Recording your review

If you find no problem, open a [new issue](https://github.com/sca-bench/sca-benchmark/issues/new) with the text below. The operator then records in the `review` field of the ground truth file that a person reviewed it.

```
Ground truth review: java-maven
Commit checked: (output of git rev-parse HEAD, or the commit you viewed on GitHub)
Items checked: which of components, versions, licenses, vulnerabilities
How: read the files only, or ran truth-check
Result: no problems found
```

If something is wrong, use the "Ground truth dispute" issue template and add evidence. A partial review is fine as long as you say what you checked.

## Approving PRs

Changes that affect BomLens's scores or the governance rules need approval from at least one external reviewer. Approve by commenting on the PR: write "Approved as an external reviewer" and what you checked. If you object, write the reason.

Changes merged before reviewers were in place need retroactive approval. As of 2026-12-27, these PRs are waiting.

- [#22](https://github.com/sca-bench/sca-benchmark/pull/22): individual maintainer notices start in the second half of 2027 (that plan was withdrawn on 2026-12-18; see "Asking maintainers for comments" in GOVERNANCE)
- [#26](https://github.com/sca-bench/sca-benchmark/pull/26): publish the 2026-12 results without a review period
- [#27](https://github.com/sca-bench/sca-benchmark/pull/27): describe the comparison of averages on existing and new fixtures in the conflict of interest note
- [#29](https://github.com/sca-bench/sca-benchmark/pull/29): change the period and eligibility for self-reported submissions, and the number of external reviewers
- [#31](https://github.com/sca-bench/sca-benchmark/pull/31): correct execution and scoring errors in the 2026-12 round, which changes BomLens's app-caddy scores
- [#34](https://github.com/sca-bench/sca-benchmark/pull/34): includes a change to the BomLens adapter (run diagnostics), with no score change

See the [pending external review search](https://github.com/sca-bench/sca-benchmark/pulls?q=is%3Apr+%22pending+external+review%22) for the current list.

## Questions

Ask in an issue. The [methodology](methodology.md) explains how ground truth is decided, and the [fixture list](fixtures.md) describes each fixture.
