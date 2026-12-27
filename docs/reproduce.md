# Reproducing the published results

English | [한국어](reproduce.ko.md)

There are two levels. Rescoring takes a few seconds and needs only Node.js: it recomputes the scores from the published raw outputs of the tools (the files each tool produced). Measuring again runs the tools on the fixtures (the projects under test) and needs more preparation. Each score cell is one (fixture, tool, axis) combination, where the axis is what is measured, such as components, licenses or vulnerabilities.

## Rescoring only

You need Node.js 20 or later, git, and access to the npm registry for `npm ci`.

```bash
git clone https://github.com/sca-bench/sca-benchmark.git
cd sca-benchmark
npm ci
npx tsx runner/cli.ts score --compare HEAD
```

The last command writes no file. It recomputes the scores and compares them with the committed ones; see [Comparing](#comparing) for what it prints. A match shows that the published scores follow from the published raw outputs, ground truth and scoring code. It does not show that the tools give the same output again.

## Measuring again

### What you need

The "round 2026-12" column holds only values found in the round's records (`results/public/run-info.json` and `outputs.json`).

| Item | Round 2026-12 | Needed for |
|---|---|---|
| Operating system | `linux-x64` (the measurement workflow asks for `ubuntu-24.04`) | Other platforms can run most tools, but are not what was published |
| Node.js | v22.24.0 | Everything |
| Tool versions | `toolVersion` on each row of `outputs.json`, the same as `tools.lock` | Everything |
| Go | go1.26.11, recorded for the osv-scanner runs only | syft on Go sources, osv-scanner's Go call analysis, installing OSV-SCALIBR |
| JDK | No record of the build. The workflow asks for Temurin 17 and 25 | 17 for Maven and Gradle fixtures, 25 for ORT |
| Maven, Gradle and other host tools | No record | Build caches and dependency resolution of some tools |
| Docker | No record | BomLens, and osv-scanner on container image fixtures (it runs `docker pull` and `docker save`) |

Disk space: the restored vulnerability databases take about 7.3 GB and the archive bundles about 0.3 GB. syft, grype, trivy, osv-scanner, OSV-SCALIBR, cdxgen, ORT and dependency-check take about 1 GB together. Build caches and container images come on top and were not measured.

### Installing the tools

```bash
sh scripts/install-tools.sh syft grype trivy osv-scanner   # or name other tools
```

The script installs the versions in `tools.lock`, apart from any global installation (`~/.local/share/sca-benchmark/tools`, changed with `SCAB_TOOLS_HOME`), and needs curl and tar (unzip for dependency-check). Its messages are in Korean; a line that starts with `✓` is an installed tool. Some tools need more than the script, such as a warmed build cache or extra programs. The table per tool is in [Reproducing a round's measurement](tool-settings.md#reproducing-a-rounds-measurement). For trivy that is:

```bash
sh scripts/warm-build-cache.sh maven   # needs Maven, a JDK and GNU timeout (present on Linux)
```

### Restoring the vulnerability databases

Without this step every tool uses the database of the day you run it. Install grype and trivy first.

```bash
npx tsx runner/cli.ts vuln-db restore 2026-12 --from /path/to/bundles
```

`reports/vuln-db-archive.json` lists the archive bundles with their hashes and download addresses (`url`). A file found in the `--from` folder is used as it is; otherwise it is downloaded from its `url`. While a `url` is empty, the bundle cannot be downloaded and you need a copy of it in the `--from` folder. Without the bundles, grype and trivy are still restored from their providers, the OSV and Go databases are reported as failed, and osv-scanner cannot be measured with the round's data.

Each database is printed as one of these, followed by a `Result:` line:

| Output | Meaning |
|---|---|
| `restored` | in place |
| `not distributed (expected)` | left out on purpose (the OSV Debian file and dependency-check data). Not an error |
| `skipped` | the tool that imports it is not installed. Install it and run again |
| `failed` | it could not be downloaded or its hash differs. The command exits with 1 |

What can and cannot be restored is described in [Restoring a round's databases](methodology.md#restoring-a-rounds-databases).

### Environment variables

```bash
export SCAB_VULN_DB_DIR="$PWD/.vuln-db-2026-12-16"   # printed by the restore command
export SCAB_VULN_DB_DATE=2026-12-16
```

Variables of individual tools (`SCAB_ORT_JAVA_HOME`, `SCAB_BOMLENS_TAG` and others) are in [the table per tool](tool-settings.md#reproducing-a-rounds-measurement).

### Running a fixture and a tool

```bash
npx tsx runner/cli.ts run npm-vuln-pinned --only trivy
npx tsx runner/cli.ts run npm-vuln-pinned --only syft,grype
```

Fixture names are the file names in `expected/`. Leave the fixture out to run all of them with the chosen tools. Do not add `--no-merge` here: it replaces all results with this run only and is meant for the measurement workflow. In the output, `✓` is a scored cell, `✗` is a failed run, and a line ending in `미설치(건너뜀)` means the tool is not installed, so nothing was measured.

A run replaces the rows of those tools and fixtures in `results/public`, records itself under `partialRuns` in `run-info.json` (the record of the round stays), and regenerates `site/`. After comparing, `git checkout -- results site` brings the published files back.

### Keeping one tool from changing another's result

On Go sources syft downloads modules into the Go module cache of the computer, and trivy then reads licenses from that cache. On `go-mod`, running trivy after syft on the same computer reports licenses for `cobra` and `pflag` that the published trivy result does not have. Either give each tool a fresh environment (a new container or virtual machine, as the measurement workflow does), or run trivy before syft on the Go fixtures. If the computer already has Go modules cached, only a fresh environment avoids this.

## Comparing

```bash
npx tsx runner/cli.ts score npm-vuln-pinned --only trivy,syft,grype --compare HEAD
```

`--compare` takes a git ref, or a folder that holds `scores.json` (or a copy of the repository or of the release data, with `results/public` inside). It recomputes the scores from the raw outputs on disk, which now include yours, compares them cell by cell with the baseline, and writes nothing. It prints each differing cell with its metrics, then the number of equal and differing cells. Metrics are precision (share of reported items that are correct), recall (share of ground truth items that were found) and F1 (the two combined). The exit code is 1 if any cell differs or nothing was compared. Without a fixture and `--only`, all cells are compared.

Check the line "Tool runs measured again in this copy". If it is lower than the number of runs you made, some tools were not installed or did not run, and their match only repeats the rescoring.

## What can differ, and what cannot be measured again

- dependency-check: its database is not distributed, and the NVD API cannot return the state of a past date. Its NPM Audit analyzer also reads live data. Only rescoring is possible.
- osv-scanner on the Debian image fixture `image-debian-backport`: the OSV Debian file is not distributed. The run is reported as failed, so that cell differs.
- osv-scanner elsewhere: the restored OSV files are a selection, and transitive dependency resolution reads live data.
- grype and trivy: their databases can be restored only while the providers keep the files.
- Versions that were not recorded or pinned (JDK, Maven, Gradle and other host tools), and packages or images that registries have changed or removed since the round.
- Self-reported results (grade 3) were run by the vendor; they can only be rescored.

A different result is worth reporting with the output of `--compare`, your platform and the tool versions.

## Networks that intercept TLS

Some company networks replace TLS certificates. Tools then fail with certificate errors, and some finish without an error but with an empty result. Point each program at your company CA certificate before installing, restoring and measuring.

| Variable or setting | Read by |
|---|---|
| `NODE_EXTRA_CA_CERTS` | npm, the runner and `vuln-db restore`. If `npm ci` still fails, also set `npm config set cafile /path/to/ca.pem` |
| `SSL_CERT_FILE` | syft, grype, trivy, osv-scanner and other Go programs on Linux. On macOS they use the system keychain, so add the CA there |
| `CURL_CA_BUNDLE` | curl, used by `scripts/install-tools.sh` |
| `GIT_SSL_CAINFO` | git |
| `REQUESTS_CA_BUNDLE` | Python programs |
| `JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=<file>` | Maven, Gradle, ORT, dependency-check |

`NODE_EXTRA_CA_CERTS` adds to the built-in certificates. `SSL_CERT_FILE` and `CURL_CA_BUNDLE` replace them, so give a file that holds the public certificates and yours. Docker pulls follow the Docker daemon's own settings. For the cdxgen container image see [tool settings](tool-settings.md#recommended-profile-settings).
