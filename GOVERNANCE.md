# Governance

English | [한국어](GOVERNANCE.ko.md)

This document sets out who decides what, how the operator's interests are handled, and how each round is measured and published. The methodology (ground truth criteria, scoring axes) is in [docs/methodology.md](docs/methodology.md), and the paths for contributions and disputes are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Roles

- Operator: the repository maintainers of the sca-bench organization. Runs each round, writes fixtures and ground truth, maintains the scoring code, and publishes the leaderboard.
- External reviewers: two people with no interest in any measured tool. They review ground truth, approve decisions that involve the operator's interests, and take part in deciding disputes. Names, affiliations, and terms are listed in the "External reviewers" section below.
- Tool maintainers: the developers of the measured tools. They can comment on the published test plan and draft results during the review period before publication. They are not notified individually during the startup period (see "When individual notices start" below).

## Operator's interests

The current operator is a maintainer of OWASP BomLens, one of the measured tools. The operator does not make the following decisions alone; each needs approval from at least one external reviewer.

- Changes that alter BomLens's scores: any PR that changes ground truth (`expected/`), scoring code (`core/`), adapters, or run settings, where rescoring with `npm run score` changes BomLens's score in at least one cell.
- Changes to the BomLens adapter (`adapters/bomlens.ts`) and BomLens run settings.
- Decisions on disputes about BomLens results, and on disputes another tool raises on the basis of a comparison with BomLens.

Approval is recorded as an approving comment by an external reviewer on the PR or issue. Such changes merged before external reviewers are in place are marked "pending external review" on the PR and receive retroactive approval before the first round published after the reviewers are in place.

BomLens defect reports and improvement requests are handled in the BomLens repository. This repository's `docs/` does not hold documents for any single tool. The existing BomLens-specific documents will move to the BomLens repository.

## Round procedure

A round is measured once per quarter, in the following order.

1. Test plan published: at the start of the round, the fixture list, tool versions (`tools.lock`), vulnerability DB freeze date, and run settings profile are published as an issue, together with the per-file sha256 hash list of the private validation fixtures.
2. Comments open: anyone can comment on the test plan issue. Once individual notices start, every measured tool's maintainers also receive the test plan in the same format.
3. Measurement: the official measurement runs on a linux/amd64 CI runner. Tools that only license holders can run and self-reported tools are not mixed into these results.
4. Review before publication: the draft results are posted on a public branch and in the test plan issue, and comments are accepted for 14 days. Once individual notices start, the results are also sent to every maintainer. In the same period, the external reviewers check the ground truth of new fixtures and changes that involve the operator's interests.
5. Publication: the publication date is written to `published` in `reports/highlights.json`, and self-reported submissions are accepted for 30 days from that date. Comments received and how they were handled are published with the round record. Composition and scoring do not change within a round, and fixes accepted during the review period go into the next round. The exception is ground truth confirmed to be wrong, which is fixed in the current round and recorded in the corrections log.

## When individual notices start

Individual notices to maintainers are planned to start in the second half of 2027. Until then the benchmark is in a startup period, in which the measurement environment and the ground truth review are being stabilized. Results from this period have not been individually checked by the maintainers, and the round record says so. Disputes are accepted as issues at any time, before or after publication.

## Private validation fixtures

To prevent overfitting, some fixtures are not published. Before each round is measured, the per-file sha256 hash list is published so that anyone can later confirm the contents did not change. Each private validation fixture is used for two rounds and then becomes a public fixture, and the same number of new ones are made. When a fixture is published, its file hashes must match the list published earlier.

## Corrections log

When an error in the ground truth or scoring of published results is confirmed, the corrections log records the fix, the affected tools and scores, who confirmed it, and the date. Corrections accumulate and are not deleted.

## External reviewers

Being recruited. Once confirmed, names, affiliations, terms, and the conflict-of-interest check are listed here.

## Changing this document

This document is changed through a PR and needs approval from at least one external reviewer.
