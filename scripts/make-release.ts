// 회차 릴리스 묶음, sha256 목록, 릴리스 노트, Zenodo 메타데이터를 만든다(docs/release.md).
//
//   npx tsx scripts/make-release.ts --out <빈 폴더> [--repo <체크아웃>] [--commit <커밋>]
//
// 내용은 모두 지정한 커밋의 git 객체에서 읽는다(작업 트리의 수정은 들어가지 않는다). 태그, 릴리스, 업로드는 하지 않는다.
// 회차, 날짜, 도구 버전, DB 스냅샷, 정정 이력은 저장소 파일과 git 이력에서 읽는다. 같은 커밋과 태그 상태에서
// 같은 git, Node 로 돌리면 같은 바이트가 나온다.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { logger } from "../core/log.js";

const REPO_URL = "https://github.com/sca-bench/sca-benchmark";
const LEADERBOARD = "https://sca-bench.github.io/leaderboard/";

/** 데이터 묶음에 넣는 경로. 커밋에 없는 것은 건너뛴다. */
const DATA_PATHS = [
  "CITATION.cff", "LICENSE", "NOTICE", "README.md", "README.ko.md", "GOVERNANCE.md", "GOVERNANCE.ko.md", "tools.lock",
  "docs/methodology.md", "docs/methodology.ko.md", "docs/reproduce.md", "docs/reproduce.ko.md", "docs/tool-settings.md", "docs/tool-settings.ko.md",
  "expected", "reports", "results/public",
];
/** 정정 이력으로 보는 경로: 정답, 채점, 어댑터, 게시 점수. */
const CORRECTION_PATHS = ["expected", "core", "adapters", "results/public/scores.json"];

const sha256 = (data: Buffer | string): string => createHash("sha256").update(data).digest("hex");

export function roundTag(round: string, n: number): string {
  return n === 0 ? `round-${round}` : `round-${round}.${n}`;
}

/** 대상 커밋의 태그 이름을 정한다. 그 커밋에 회차 태그가 있으면 그것, 없으면 가장 높은 번호의 다음. */
export function nextTag(round: string, tags: { name: string; commit: string }[], target: string): { tag: string; previous: string | null } {
  const re = new RegExp(`^round-${round.replace(/[^0-9-]/g, "")}(?:\\.([1-9][0-9]*))?$`);
  const found = tags.flatMap((t) => {
    const m = re.exec(t.name);
    return m ? [{ ...t, n: Number(m[1] ?? 0) }] : [];
  }).sort((a, b) => a.n - b.n);
  const here = found.filter((t) => t.commit === target).at(-1);
  const n = here ? here.n : (found.at(-1)?.n ?? -1) + 1;
  return { tag: roundTag(round, n), previous: found.filter((t) => t.n < n).at(-1)?.name ?? null };
}

interface ScoreRow { tool: string; fixture: string; axis: string; metrics: unknown }

/** 점수 행(도구, fixture, 평가 항목) 가운데 값이 달라졌거나 생기거나 없어진 수. */
export function changedScoreRows(before: ScoreRow[], after: ScoreRow[]): number {
  const index = (rows: ScoreRow[]) => new Map(rows.map((r) => [`${r.tool}|${r.fixture}|${r.axis}`, JSON.stringify(r.metrics)]));
  const a = index(before);
  const b = index(after);
  return [...new Set([...a.keys(), ...b.keys()])].filter((k) => a.get(k) !== b.get(k)).length;
}

/** CITATION.cff 의 저자(사람)만 읽는다. */
export function cffAuthors(cff: string): { family: string; given: string }[] {
  const block = /^authors:\n((?:[ \t-].*\n)+)/m.exec(cff)?.[1] ?? "";
  return block.split(/^\s*- /m).flatMap((entry) => {
    const get = (key: string) => new RegExp(`^\\s*${key}:\\s*"?([^"\\n]+?)"?\\s*$`, "m").exec(entry)?.[1];
    const family = get("family-names");
    const given = get("given-names");
    return family && given ? [{ family, given }] : [];
  });
}

export function parseToolsLock(text: string): Record<string, string> {
  return Object.fromEntries(text.split("\n").flatMap((l) => {
    const m = /^([a-z0-9-]+)=(\S+)$/.exec(l.trim());
    return m ? [[m[1]!, m[2]!]] : [];
  }));
}

export interface ReleaseResult { tag: string; commit: string; files: { name: string; sha256: string }[] }

export function makeRelease(opts: { repo: string; commit: string; out: string }): ReleaseResult {
  const { repo, out } = opts;
  // 사용자 git 설정(줄바꿈 변환, 권한 마스크)이 묶음의 바이트를 바꾸지 않게 고정한다.
  const git = (...args: string[]): Buffer => execFileSync(
    "git", ["-c", "core.autocrlf=false", "-c", "core.eol=lf", "-c", "tar.umask=0022", "-c", "core.quotepath=false", ...args],
    { cwd: repo, maxBuffer: 1 << 29, stdio: ["ignore", "pipe", "pipe"] },
  );
  const text = (...args: string[]): string => git(...args).toString("utf8").trim();
  const commit = text("rev-parse", `${opts.commit}^{commit}`);
  const tracked = text("ls-tree", "-r", "--name-only", commit).split("\n");
  const has = (p: string): boolean => tracked.some((f) => f === p || f.startsWith(`${p}/`));
  const show = (rev: string, p: string): string => git("show", `${rev}:${p}`).toString("utf8");
  const read = (p: string): string => show(commit, p);
  const json = <T>(p: string): T => JSON.parse(read(p)) as T;

  if (has("CLAUDE.md")) throw new Error("CLAUDE.md 가 있는 커밋이다. 릴리스는 공개 저장소의 커밋에서 만든다");
  if (text("rev-parse", "--is-shallow-repository") === "true") throw new Error("얕은 복제본이다. 정정 이력을 읽을 수 없으니 전체 이력을 받는다");
  if (existsSync(out) && readdirSync(out).length) throw new Error(`출력 폴더가 비어 있지 않다: ${out}`);

  const hl = json<{ round: string; published: string; items?: string[]; itemsEn?: string[] }>("reports/highlights.json");
  if (!/^\d{4}-\d{2}$/.test(hl.round) || !/^\d{4}-\d{2}-\d{2}$/.test(hl.published)) throw new Error("reports/highlights.json 의 round 나 published 형식이 다르다");
  const run = json<{ generatedAt: string; dbSnapshot: string; platform: string; toolsLock: Record<string, string> }>("results/public/run-info.json");
  const lock = parseToolsLock(read("tools.lock"));
  const differ = Object.keys(run.toolsLock).filter((t) => lock[t] !== run.toolsLock[t]);
  if (differ.length) throw new Error(`tools.lock 과 run-info.json 의 도구 버전이 다르다: ${differ.join(", ")}`);
  const gate = json<{ outputsSha256: string }>("results/public/gate-report.json");
  if (gate.outputsSha256 !== sha256(git("show", `${commit}:results/public/outputs.json`))) throw new Error("gate-report.json 이 outputs.json 과 맞지 않는다");

  const tags = text("tag", "--list", "round-*").split("\n").filter(Boolean).map((name) => ({ name, commit: text("rev-parse", `${name}^{commit}`) }));
  const { tag, previous } = nextTag(hl.round, tags, commit);
  const version = tag.slice("round-".length);
  const cff = has("CITATION.cff") ? read("CITATION.cff") : null;
  if (cff) {
    const v = /^version:\s*"?([^"\n]+?)"?\s*$/m.exec(cff)?.[1];
    if (v !== version) throw new Error(`CITATION.cff 의 version(${v ?? "없음"})이 릴리스 ${version} 과 다르다`);
  }

  // 정정 이력: 직전 릴리스(없으면 이 회차를 처음 게시한 커밋) 뒤에 정답, 채점, 어댑터, 점수를 바꾼 커밋.
  const base = previous ?? text("log", "--reverse", "--format=%H", commit, "--", "reports/highlights.json").split("\n")
    .find((rev) => (JSON.parse(show(rev, "reports/highlights.json")) as { published?: string }).published === hl.published);
  if (!base) throw new Error(`게시일 ${hl.published} 를 적은 커밋을 찾지 못했다`);
  const scoresAt = (rev: string): ScoreRow[] => JSON.parse(show(rev, "results/public/scores.json")) as ScoreRow[];
  const changes = text("log", "--first-parent", "--reverse", "--format=%H%x09%cs%x09%s", `${base}..${commit}`, "--", ...CORRECTION_PATHS)
    .split("\n").filter(Boolean).map((line) => {
      const [hash, date, subject] = line.split("\t") as [string, string, string];
      return { hash, date, subject, rows: changedScoreRows(scoresAt(`${hash}^`), scoresAt(hash)) };
    });

  const scores = scoresAt(commit);
  const expected = tracked.filter((f) => /^expected\/[^/]+\.json$/.test(f)).map((f) => json<{ vulnComplete?: boolean }>(f));
  const counts = {
    fixtures: expected.length,
    vulnComplete: expected.filter((e) => e.vulnComplete).length,
    tools: new Set(scores.map((s) => s.tool)).size,
  };

  // 묶음. git archive 는 커밋 시각을 파일 시각으로 쓰고, Node 의 gzip 헤더에는 시각이 없다.
  const name = `sca-bench-${tag}`;
  const archive = (paths: string[]): Buffer => gzipSync(git("archive", "--format=tar", `--prefix=${name}/`, commit, "--", ...paths), { level: 9 });
  const dataPaths = DATA_PATHS.filter(has);
  const dataFiles = tracked.filter((f) => dataPaths.some((p) => f === p || f.startsWith(`${p}/`))).sort();
  const fileList = dataFiles.map((f) => `${sha256(git("show", `${commit}:${f}`))}  ${name}/${f}\n`).join("");

  const toolRows = Object.entries(lock).map(([t, v]) => `| ${t} | ${v} |`).join("\n");
  const changeList = (lang: "en" | "ko"): string => changes.length
    ? changes.map((c) => `- ${c.date} [\`${c.hash.slice(0, 7)}\`](${REPO_URL}/commit/${c.hash}) ${c.subject} (${lang === "en" ? `${c.rows} score rows changed` : `점수 행 ${c.rows}개 변경`})`).join("\n")
    : lang === "en" ? "None." : "없음.";
  const bullets = (items?: string[]): string => (items ?? []).map((i) => `- ${i}`).join("\n");
  const blob = (p: string): string => `${REPO_URL}/blob/${tag}/${p}`;
  // 취약점 DB 묶음은 이 스크립트가 만들지 않는다. 목록에 주소가 있는 것만 노트에 적는다.
  const archived = has("reports/vuln-db-archive.json")
    ? json<{ rounds: Record<string, { bundles?: { file: string; url: string; sha256: string; license?: string }[] }> }>("reports/vuln-db-archive.json").rounds[hl.round]?.bundles ?? []
    : [];
  const bundles = archived.filter((b) => b.url).map((b) => `- [\`${b.file}\`](${b.url}): part of the frozen vulnerability databases, for measuring again ([steps](${blob("docs/reproduce.md")})). License: ${b.license ?? "see NOTICE"}. Not listed in \`SHA256SUMS\`; sha256 \`${b.sha256}\`.\n`).join("");
  const notes = `# SCA Bench ${tag}

Results of round ${hl.round}. First published ${hl.published}. Commit [\`${commit.slice(0, 7)}\`](${REPO_URL}/commit/${commit}).
The operator is a maintainer of OWASP BomLens, one of the measured tools ([operator's interests](${blob("README.md")}#operators-interests)). Read the [scope and limits](${blob("README.md")}#scope-and-limits) before citing a number.

| Item | Value |
|---|---|
| Vulnerability database snapshot | ${run.dbSnapshot} |
| Run record generated | ${run.generatedAt.slice(0, 10)} (${run.platform}) |
| Fixtures | ${counts.fixtures} (${counts.vulnComplete} with complete vulnerability ground truth) |
| Tools with scores | ${counts.tools} |

| Tool (tools.lock) | Version |
|---|---|
${toolRows}

## This round

${bullets(hl.itemsEn)}

## ${previous ? `Changes since ${previous}` : `Changes since first publication (${hl.published})`}

Commits that changed ground truth, scoring code, adapters or published scores.

${changeList("en")}

## Files

- \`${name}-data.tar.gz\`: ground truth, scores, raw tool outputs, round summary, tool versions and methodology.
- \`${name}-source.tar.gz\`: the whole repository at this commit.
- \`FILES.sha256\`: hash of every file in the data archive. Run \`shasum -a 256 -c FILES.sha256\` after extracting it.
- \`SHA256SUMS\`: hashes of the files above. Run \`shasum -a 256 -c SHA256SUMS\`.
${bundles}
## Licenses and citation

Code: Apache-2.0. Ground truth (\`expected/\`) and \`scores.json\`, \`outputs.json\`, \`quality.json\`, \`run-info.json\` in \`results/public/\`: CC BY 4.0. Raw tool outputs, third-party fixtures and vulnerability database bundles keep their own terms ([NOTICE](${blob("NOTICE")})).

Cite a number as:

\`\`\`
SCA Bench (sca-bench), round ${version}, <tool> <version>, ${LEADERBOARD}, CC BY 4.0
\`\`\`

## 한국어

${hl.round} 회차 결과다. 최초 게시일은 ${hl.published} 이고, DB 스냅샷과 도구 버전은 위 영어 표와 같다. 운영자는 측정 대상 도구인 OWASP BomLens 의 메인테이너다. 수치를 인용하기 전에 [측정 범위와 한계](${blob("README.ko.md")}#측정-범위와-한계)를 읽는다.

### 이번 회차

${bullets(hl.items)}

### ${previous ? `${previous} 이후 변경` : `최초 게시(${hl.published}) 이후 변경`}

${changeList("ko")}
`;

  const authors = cffAuthors(cff ?? "").length ? cffAuthors(cff!) : cffAuthors(readOwnCff(repo));
  if (!authors.length) throw new Error("CITATION.cff 에서 저자를 읽지 못했다");
  // Zenodo 웹 업로드 화면에 옮겨 적는 값(docs/release.md). 저장소에 .zenodo.json 은 두지 않는다.
  const zenodo = {
    resource_type: "dataset",
    title: `SCA Bench: results and ground truth of round ${version}`,
    version,
    publication_date: hl.published,
    creators: authors.map((a) => ({ family_name: a.family, given_name: a.given })),
    description: `Ground truth, scores and raw tool outputs of SCA Bench round ${hl.round} (vulnerability database snapshot ${run.dbSnapshot}, ${counts.fixtures} fixtures), with the benchmark source at commit ${commit}. The operator is a maintainer of OWASP BomLens, one of the measured tools. Raw tool outputs and third-party fixtures are not covered by the licenses listed here and keep their own terms (see NOTICE).`,
    licenses: ["apache-2.0", "cc-by-4.0"],
    keywords: ["software composition analysis", "SCA", "SBOM", "benchmark", "open source"],
    related_identifiers: [
      { identifier: `${REPO_URL}/releases/tag/${tag}`, relation: "isIdenticalTo" },
      { identifier: LEADERBOARD, relation: "isDescribedBy" },
    ],
  };

  const contents: [string, Buffer | string][] = [
    [`${name}-data.tar.gz`, archive(dataPaths)],
    [`${name}-source.tar.gz`, archive(["."])],
    ["FILES.sha256", fileList],
    ["RELEASE_NOTES.md", notes],
    ["zenodo-metadata.json", `${JSON.stringify(zenodo, null, 2)}\n`],
  ];
  mkdirSync(out, { recursive: true });
  const files = contents.map(([file, data]) => {
    writeFileSync(path.join(out, file), data);
    return { name: file, sha256: sha256(data) };
  });
  writeFileSync(path.join(out, "SHA256SUMS"), files.map((f) => `${f.sha256}  ${f.name}\n`).join(""));
  return { tag, commit, files };
}

/** CITATION.cff 가 없는 과거 커밋은 현재 작업 트리의 것에서 저자를 읽는다. */
function readOwnCff(repo: string): string {
  const own = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  for (const dir of [repo, own]) {
    const p = path.join(dir, "CITATION.cff");
    if (existsSync(p)) return readFileSync(p, "utf8");
  }
  return "";
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const arg = (name: string): string | undefined => {
    const i = process.argv.indexOf(`--${name}`);
    return i > 0 ? process.argv[i + 1] : undefined;
  };
  const out = arg("out");
  if (!out) {
    logger.error("usage: npx tsx scripts/make-release.ts --out <빈 폴더> [--repo <체크아웃>] [--commit <커밋>]");
    process.exit(1);
  }
  const repo = path.resolve(arg("repo") ?? path.join(path.dirname(fileURLToPath(import.meta.url)), ".."));
  const r = makeRelease({ repo, commit: arg("commit") ?? "HEAD", out: path.resolve(out) });
  logger.info(`${r.tag} (${r.commit}) -> ${path.resolve(out)}`);
  for (const f of r.files) logger.info(`${f.sha256}  ${f.name}`);
}
