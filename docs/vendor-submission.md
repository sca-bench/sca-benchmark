# Vendor Self-Reported Submission Format

English | [한국어](vendor-submission.ko.md)

This is the path to the leaderboard for tools that are difficult to reproduce externally because of their licenses, such as commercial tools. Results are published in a separate grade (grade 3) labeled "Vendor self-reported (not independently reproduced)". They are not mixed with the reproducible (grade 1) grade on the public leaderboard.

## Submission

Attach the following to an issue (tool listing request template).

1. Run information
   - Tool name, exact version, and run date
   - Summary of the run environment (OS, and any tool settings that affect the results)
   - If submitting the vulnerability axis: the reference date of the tool's vulnerability DB (the difference from the benchmark dbSnapshot is shown)
2. Raw output per fixture
   - The tool's original output files for all public fixtures (or for all supported input types), preferably CycloneDX JSON
   - Submitting raw output is treated as consent to its publication (transparency principle: the leaderboard publishes raw outputs)
3. Reproduction procedure
   - Commands or settings that produce the same result with the same tool version (detailed enough for a license holder to reproduce)

## Verification and publication

1. The operators rescore the submitted raw output with the benchmark's normalization and scoring code (the vendor does not calculate scores; scores are always produced by the benchmark code).
2. If the raw output format cannot be parsed, the operators agree on a format with the vendor and request a resubmission.
3. Labels on publication: tool name, version, run date, and a "Vendor self-reported, not independently reproduced" badge.
4. Private validation fixtures (overfitting check) cannot be applied to the vendor submission path because their inputs are private. The published page shows "Private validation not applied".

## Neutrality

- No paid rankings. Submission and publication are free, and publication order and display follow the same rules as for other tools.
- Vendors raise disputes about ground truth data through the same path (ground truth dispute issue, reproducible evidence).
- If submitted results differ greatly from the public tools and a benchmark consistency review is needed, the operators may confirm the cause before publication and include that information in the publication.
