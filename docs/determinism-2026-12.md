# Determinism measurement (2026-12)

[한국어](determinism-2026-12.ko.md)

Each tool was run 3 times in a row on the same input, and we compared the component, license and vulnerability sets and the resulting scores. Measured on 2026-12-20. Leaderboard scores come from a separate measurement and are not changed by this one.

## Summary

We ran 58 combinations of 8 fixtures and 10 public tools. In all 55 combinations that could be compared, the sets and scores of the three runs were identical. None differed. The other 3 could not be compared.

## Results by combination

`=` means the component, license and vulnerability sets and the scores were the same in all 3 runs (0 differences). The numbers are components, components with a license, and vulnerabilities. `-` marks a combination that is not run.

| Tool | npm-nolock | py-range | gradle-nolock | npm-vuln-transitive | py-vuln-pinned | maven-vuln-pinned | license-mix | src-licenses |
|---|---|---|---|---|---|---|---|---|
| syft 1.57.2 | = 0/0/0 | = 0/0/0 | = 1/1/0 | = 10/9/0 | = 7/0/0 | = 3/0/0 | - | - |
| cdxgen 13.10.0 | = 3/3/0 | = 12/12/0 | = 3/3/0 | = 10/10/0 | = 7/7/0 | = 8/8/0 | - | - |
| trivy 0.77.0 | = 0/0/0 | = 0/0/0 | = 0/0/0 | = 9/9/4 | = 7/0/8 | = 6/6/5 | - | - |
| BomLens 1.15.16 | = 3/3/1 | = 12/12/0 | = 3/3/18 | = 9/9/5 | = 7/7/8 | = 6/6/5 | = 1/1/0 | = 1/1/0 |
| osv-scanner 2.7.1 | unsupported input | = 14/0/2 | unsupported input | = 10/0/10 | = 7/0/8 | = 8/0/6 | - | - |
| grype 0.122.1 | = 0/0/0 | = 0/0/0 | = 0/0/0 | = 4/0/5 | = 2/0/8 | = 3/0/4 | - | - |
| dependency-check 13.1.0 | = 0/0/0 | = 4/0/0 | = 0/0/0 | not measured | = 7/0/0 | = 6/0/5 | - | - |
| OSV-SCALIBR 0.5.4 | = 1/0/0 | = 4/0/0 | = 1/0/0 | = 11/0/0 | = 7/0/0 | = 3/0/0 | - | - |
| ORT 101.0.0 | = 3/3/0 | = 12/10/0 | = 4/4/0 | = 10/10/0 | = 7/7/0 | = 8/8/0 | - | - |
| ScanCode Toolkit 33.0.0 | - | - | - | - | - | - | = 1/1/0 | = 1/1/0 |

## Combinations not compared

- osv-scanner on `npm-nolock` and `gradle-nolock`: all three runs ended with `No package sources found`. These inputs have no lockfile to read, and the published results show the same error.
- dependency-check on `npm-vuln-transitive`: the NPM Audit API query failed in every run. The cause is the corporate network used for this measurement (certificate errors from TLS interception, then response timeouts after adding the corporate CA), so it says nothing about the determinism of the tool. With the certificate error, the adapter did not detect the failure and returned 0 components. This was fixed together with this measurement.

## Conditions

- Tool versions match `tools.lock`. No tool had a different version. BomLens used `scan-sbom.sh` from `v1.15.16` and the `1.15.16` image.
- macOS (arm64) with colima. The official measurement runs on GitHub runners (Linux, amd64).
- Vulnerability DB: osv-scanner and the Go DB use the 2026-12-16 snapshot. The 2026-12-16 snapshot of grype, trivy and dependency-check was not available locally, so a copy of the 2026-12-13 snapshot was used. BomLens reads the trivy DB and the Go DB.
- BomLens on `license-mix` and `src-licenses` ran with `SCAB_BOMLENS_DEEP_LICENSE=1`, as in the official measurement.

## Comparison with the published results

We also compared against the published results, measured on a different machine on a different day. Scores differ in three cells: trivy, grype and BomLens on `npm-vuln-transitive`. Each reported one vulnerability fewer locally, and the item missing from the raw output is `CVE-2026-137201`. The cause is the DB difference: 2026-12-13 locally, 2026-12-16 for the published measurement. The other cells matched the published vulnerability counts and scores.

## What this measurement does not show

- The 3 runs were back to back. It does not show whether a run a few days later gives the same result. Tools that query package registries at scan time (such as cdxgen, BomLens, ORT and osv-scanner) can change on inputs without a lockfile when a new version is published.
- The 8 fixtures are small. Large projects, images, binaries and firmware were not measured.
- One machine with shared caches.

## How to repeat it

```bash
npx tsx scripts/determinism-report.ts npm-nolock,py-range --out <directory under $HOME> --repeat 3
```

`results/` is not changed. For tool installation and DB freezing, see [methodology](methodology.md).
