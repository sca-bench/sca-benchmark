# Round releases

English | [한국어](release.ko.md)

Each round is published as a GitHub release of this repository and as a Zenodo record with a DOI.

## Tag names

`round-YYYY-MM` for the first release of a round, then `round-YYYY-MM.1`, `.2` and so on for corrections.

The round id is the one already used in `reports/highlights.json` and on the leaderboard. A serial number is used instead of a correction date because two corrections can happen on one day and nobody has to type it. Semantic versioning is not used, because a new round changes fixtures and ground truth and is not a compatible update of the previous one.

## Corrections

- A change to the ground truth or to published scores after a release gets a new release with the next number. What may be corrected within a round is set in [GOVERNANCE.md](../GOVERNANCE.md).
- Published releases, their tags and their files are never deleted, moved or replaced. The same holds for Zenodo records: a correction is uploaded as a new version of the record.
- The correcting pull request sets `version` and `date-released` in `CITATION.cff` to the new release. The release script stops if `version` differs.

## Files

| File | Content |
|---|---|
| `sca-bench-<tag>-data.tar.gz` | `expected/`, `reports/`, `results/public/` (with raw outputs), `tools.lock`, methodology, tool settings, governance, licenses, citation file |
| `sca-bench-<tag>-source.tar.gz` | the whole repository at the tagged commit, including fixtures and the third-party source they require |
| `FILES.sha256` | hash of every file in the data archive |
| `SHA256SUMS` | hashes of the release files |
| `RELEASE_NOTES.md` | used as the release description |
| `zenodo-metadata.json` | values to enter in the Zenodo upload form |

## Vulnerability database bundles

The release script does not include vulnerability databases. `reports/vuln-db-archive.json` (in the data archive) lists, per round, the two archive bundles with their sha256, the upstream addresses and digests for grype and trivy, and what cannot be restored. An outsider can measure again only under conditions: the upstream providers still keep the grype and trivy files, the same tool versions are installed, and the OSV files are a selection without Debian (no osv-scanner rerun on `image-debian-backport`, none for dependency-check). See [methodology](methodology.md#restoring-a-rounds-databases).

For a new round, after the freeze:

1. Build the bundles from the frozen snapshot with `npx tsx scripts/make-vuln-db-bundle.ts <snapshot> <out> <YYYY-MM>`. It takes only the OSV and Go databases and reports the records it leaves out.
2. Add the round to the list: bundle sha256, the grype address and checksum from `snapshot.json` (`From:`), the trivy digests (`tools.trivy.oci`) and file hashes.
3. Check the licenses in each `NOTICE` and decide whether to distribute. If so, set `url` to the address the file will have in the release (`https://github.com/sca-bench/sca-benchmark/releases/download/<tag>/<file>`) before tagging, and attach the bundles to the draft release. A published release cannot take more files. Otherwise leave `url` empty. A correction release keeps the addresses of the first one.

## Making a release

Run the script on a full (not shallow) checkout of the public repository, with tags fetched. It reads only committed content and does not tag, publish or upload anything.

```bash
npm ci
npx tsx scripts/make-release.ts --out /tmp/release --commit <commit>
(cd /tmp/release && shasum -a 256 -c SHA256SUMS)
```

The round, dates, tool versions, database snapshot, round summary and correction history come from `reports/highlights.json`, `results/public/run-info.json`, `tools.lock`, `expected/` and the git history. The script stops if `tools.lock` and the run record disagree, or if the gate report does not match `outputs.json`.

Running it twice on the same commit and tags gives the same bytes. A different git or Node.js version may compress or lay out the archives differently, so the published `SHA256SUMS` is the reference for a release, not a rebuild.

Then create a draft release on the commit with the tag the script printed, attach every file, paste `RELEASE_NOTES.md` as the description, check it and publish. Turning on immutable releases in the repository settings before the first release makes GitHub refuse changes to published tags and files.

The release notes have this form, in English followed by Korean: round, first publication date and commit; the operator's interest; database snapshot, run record date, fixture and tool counts; tool versions; the round summary from `reports/highlights.json`; commits since the previous release (or since first publication) that changed ground truth, scoring code, adapters or scores, with the number of score rows each changed; the files; licenses and how to cite.

## Zenodo

Records are uploaded directly in the Zenodo web form, not through the GitHub integration.

- The files listed in `SHA256SUMS` are the same on GitHub and Zenodo. The vulnerability database bundles are on GitHub only. Zenodo's documentation does not say that the integration archives release assets.
- The integration ingests only releases made after it is enabled, and it reads metadata from the tagged commit.
- A DOI can be reserved before publishing, and the resource type and two licenses (`apache-2.0`, `cc-by-4.0`) can be set in the form.

The repository has no `.zenodo.json`. Zenodo would use it instead of `CITATION.cff` if the integration were turned on later, which would leave two sources of metadata. See [Zenodo: describe software](https://help.zenodo.org/docs/vcs/describe-software/) and [create a new upload](https://help.zenodo.org/docs/deposit/create-new-upload/).
