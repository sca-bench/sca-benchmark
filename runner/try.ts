// 내 도구 평가하기: 리더보드에 없는 도구를 사용자가 자기 컴퓨터에서 채점해 공개 도구와 비교한다.
//   npm run try                              입력을 준비한다(이미 있으면 results 의 결과 파일을 채점한다)
//   npm run try -- "my-tool {src} -o {out}"  명령이 있는 도구를 모든 입력에 실행하고 채점까지 한다
//   npm run try -- --submit                  (개발사, 메인테이너) 리더보드에 낼 제출 파일을 만든다. 보내지는 않는다
// 결과는 작업 폴더(기본 my-eval, gitignore)에만 쓴다. results/ 와 site/ 는 건드리지 않고 외부로 보내는 것도 없다.
import path from "node:path";
import os from "node:os";
import { existsSync } from "node:fs";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline/promises";
import { pathToFileURL } from "node:url";
import type { Axis, Expected, NormalizedVuln, Score, ToolOutput } from "../core/schema.js";
import type { ParsedSbom } from "../core/cyclonedx.js";
import { scoreAll, scoredAxes } from "../core/score.js";
import { componentKey, normalizeLicense } from "../core/normalize.js";
import { logger } from "../core/log.js";
import { DATE, MANIFEST_FILE, TOOL_NAME, VAGUE_VERSION, fixtureInputs, hashSubmission, loadSubmission, parseSubmissionRaw, prepareInputs, roundExpecteds } from "./submission.js";
import type { OutRow } from "./rescore.js";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

/** 처음 해 볼 fixture. 작고, 생태계가 다르고, 도구 사이에 점수가 갈리는 것 위주다. */
export const STARTER = ["java-maven", "maven-scope-mix", "gradle-nolock", "npm-nolock", "npm-vuln-pinned", "py-pinned", "go-mod", "php-nolock"];

let ko = false;
const L = (en: string, k: string): string => (ko ? k : en);

// ---------------------------------------------------------------- 결과 파일 읽기

/** 따옴표를 지원하는 CSV 파서(RFC 4180). 구분자는 쉼표, 세미콜론, 탭 중 첫 줄에 많은 것. */
export function parseCsv(text: string): string[][] {
  const src = text.replace(/^﻿/, "");
  const first = src.split(/\r?\n/, 1)[0] ?? "";
  const sep = [",", ";", "\t"].sort((a, b) => first.split(b).length - first.split(a).length)[0]!;
  const rows: string[][] = [];
  let row: string[] = [], cell = "", quoted = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (quoted) {
      if (c === '"' && src[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"' && cell === "") quoted = true;
    else if (c === sep) { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && src[i + 1] === "\n") i++;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += c;
  }
  if (cell !== "" || row.length) { row.push(cell); rows.push(row); }
  return rows.map((r) => r.map((x) => x.trim())).filter((r) => r.some((x) => x !== ""));
}

const PURL_TYPE: Record<string, string> = {
  npm: "npm", node: "npm", javascript: "npm", pypi: "pypi", pip: "pypi", python: "pypi", maven: "maven", gradle: "maven", java: "maven",
  go: "golang", golang: "golang", cargo: "cargo", rust: "cargo", composer: "composer", php: "composer", gem: "gem", ruby: "gem", rubygems: "gem", nuget: "nuget", conan: "conan",
};

/** 표 형식 결과. purl 열, 또는 type, name, version 열이 필요하다. license, vulnerability 열은 선택이다. */
export function parseCsvResult(text: string): ParsedSbom {
  const [head, ...rows] = parseCsv(text);
  const col = (...names: string[]): number => (head ?? []).findIndex((h) => names.includes(h.toLowerCase().replace(/[\s_-]+/g, "")));
  const ip = col("purl", "packageurl"), it = col("type", "ecosystem", "packagemanager"), ig = col("group", "groupid", "namespace");
  const iname = col("name", "package", "packagename", "component", "artifactid"), iv = col("version"), il = col("license", "licenses"), ic = col("cve", "vulnerability", "vulnerabilities");
  if (ip < 0 && (it < 0 || iname < 0 || iv < 0)) throw new Error(L("the CSV needs a purl column, or type, name and version columns", "CSV 에 purl 열이 있거나 type, name, version 열이 모두 있어야 합니다"));
  const comps = new Map<string, ParsedSbom["components"][number]>();
  const vulnerabilities: NormalizedVuln[] = [];
  for (const r of rows) {
    let purl = ip >= 0 ? r[ip] ?? "" : "";
    if (!purl) {
      const type = PURL_TYPE[(r[it] ?? "").toLowerCase()];
      if (!type) throw new Error(L(`unknown type "${r[it] ?? ""}" in the CSV (use ${[...new Set(Object.values(PURL_TYPE))].join(", ")})`, `CSV 의 type "${r[it] ?? ""}" 을 알 수 없습니다(${[...new Set(Object.values(PURL_TYPE))].join(", ")} 중 하나)`));
      const group = ig >= 0 ? r[ig] ?? "" : "";
      const name = (group ? `${group}/` : "") + (type === "maven" ? (r[iname] ?? "").replace(":", "/") : r[iname] ?? "");
      purl = `pkg:${type}/${name.replace(/^@/, "%40")}@${r[iv] ?? ""}`;
    }
    const licenses = il >= 0 ? (r[il] ?? "").split(/[;|]/).map((x) => x.trim()).filter(Boolean).map((x) => (/\s(AND|OR|WITH)\s/.test(x) ? x : normalizeLicense(x))) : [];
    const prev = comps.get(purl);
    if (prev) prev.licenses = [...new Set([...prev.licenses, ...licenses])];
    else comps.set(purl, { purl, name: iname >= 0 ? r[iname] ?? "" : "", version: iv >= 0 ? r[iv] ?? "" : "", licenses, scope: "unknown" });
    if (ic >= 0) for (const id of (r[ic] ?? "").split(/[;|,\s]+/).filter(Boolean)) vulnerabilities.push({ cve: id, affectedPurl: purl });
  }
  return { components: [...comps.values()], vulnerabilities, models: [] };
}

/** 결과 파일 하나를 읽는다. CycloneDX JSON, SPDX 2.x JSON, CSV. */
export function parseResult(file: string, text: string): ParsedSbom {
  if (/\.(csv|tsv)$/i.test(file)) return parseCsvResult(text);
  if (!/\.json$/i.test(file)) throw new Error(L("unsupported file type: export as CycloneDX JSON, SPDX JSON or CSV", "지원하지 않는 파일입니다. CycloneDX JSON, SPDX JSON, CSV 중 하나로 내보내세요"));
  const sbom = parseSubmissionRaw(text.replace(/^﻿/, "")).sbom;
  // purl 이 없는 컴포넌트는 대조할 수 없다. 전부 그러면 0 점이 아니라 형식 문제로 알린다.
  const doc = JSON.parse(text.replace(/^﻿/, "")) as { components?: unknown[]; packages?: unknown[] };
  if (!sbom.components.some((c) => componentKey(c.purl)) && (doc.components?.length ?? 0) + Math.max(0, (doc.packages?.length ?? 0) - 1) > 0) {
    throw new Error(L("no component has a package URL (purl), so nothing can be compared; use an export that includes purl, or a CSV", "purl(패키지 식별자)이 있는 컴포넌트가 없어 대조할 수 없습니다. purl 이 들어가는 형식이나 CSV 로 내보내세요"));
  }
  return sbom;
}

/** 파일 이름에서 fixture 를 찾는다. <fixture>.json, <fixture>_아무거나.json 을 모두 받고, 가장 긴 이름을 고른다. */
export function fixtureOf(file: string, names: string[]): string | undefined {
  return names.filter((n) => file === n || (file.startsWith(n) && /[^a-z0-9-]/i.test(file[n.length] ?? ""))).sort((a, b) => b.length - a.length)[0];
}

// ---------------------------------------------------------------- 채점과 비교

export interface Evaluation {
  fixtures: string[]; // 채점한 fixture
  axes: Axis[]; // 제출 매니페스트에 넣을 평가 항목. 라이선스나 취약점을 한 번도 내지 않으면 뺀다
  scores: Score[];
  failed: { file: string; error: string }[];
}

/** 대표 지표. 정답이 전이 의존성까지 담지 않은 fixture 는 F1 대신 recall 이다(리더보드와 같다). */
export const headline = (s: Score): number | undefined => (s.axis === "license" ? s.metrics.licenseMatchRate : s.axis === "vulnerability" ? s.metrics.recall : s.metrics.f1 ?? s.metrics.recall);

export function evaluate(results: { file: string; text: string }[], expecteds: Expected[], tool: string): Evaluation {
  const byName = new Map(expecteds.map((e) => [e.fixture, e]));
  const parsed = new Map<string, ParsedSbom>();
  const failed: Evaluation["failed"] = [];
  for (const r of results) {
    const f = fixtureOf(r.file, [...byName.keys()]);
    if (!f) { failed.push({ file: r.file, error: L("the file name does not start with the name of a fixture in this round", "파일 이름이 이번 회차의 fixture 이름으로 시작하지 않습니다") }); continue; }
    if (parsed.has(f)) { failed.push({ file: r.file, error: L(`${f} has more than one result file`, `${f} 의 결과 파일이 둘 이상입니다`) }); continue; }
    try { parsed.set(f, parseResult(r.file, r.text)); } catch (e) { failed.push({ file: r.file, error: (e as Error).message }); }
  }
  // 로컬 보고서는 라이선스를 비워도 채점한다(내지 않으면 0). 제출 axes 는 예전처럼, 한 번도 내지 않은 항목을 뺀다.
  const all = [...parsed.values()];
  const reportAxes: Axis[] = ["component", "license"];
  if (all.some((p) => p.vulnerabilities.length > 0)) reportAxes.push("vulnerability");
  const axes: Axis[] = ["component"];
  if (all.some((p) => p.components.some((c) => c.licenses.length > 0))) axes.push("license");
  if (all.some((p) => p.vulnerabilities.length > 0)) axes.push("vulnerability");
  const scores: Score[] = [];
  for (const [f, p] of parsed) {
    const e = byName.get(f)!;
    const out: ToolOutput = { tool, toolVersion: "", fixture: f, axis: "component", grade: 3, components: p.components, vulnerabilities: p.vulnerabilities, models: [], durationMs: 0 };
    scores.push(...scoreAll(e, out, reportAxes).filter((s) => s.axis !== "reachability" && (!e.axes || e.axes.includes(s.axis))));
  }
  return { fixtures: [...parsed.keys()].sort(), axes, scores, failed };
}

export const AXES: Axis[] = ["component", "license", "vulnerability"];
export interface Row { tool: string; mine: boolean; avg: Partial<Record<Axis, { v: number; n: number }>>; scored: Axis[]; measured: Axis[] }

/** 내 도구와 공개 도구를, 내가 채점한 fixture 에서만 평균 내 비교한다. */
export function compareRows(ev: Evaluation, published: Score[], tool: string, expecteds: Expected[] = []): Row[] {
  const used = new Set(ev.fixtures);
  const measured = AXES.filter((a) => expecteds.some((e) => used.has(e.fixture) && scoredAxes(e).includes(a)));
  const row = (name: string, mine: boolean, ss: Score[]): Row => {
    const avg: Row["avg"] = {};
    const scored: Axis[] = [];
    for (const a of AXES) {
      const rows = ss.filter((s) => s.axis === a);
      if (rows.length) scored.push(a);
      const v = rows.map(headline).filter((x): x is number => x !== undefined);
      if (v.length) avg[a] = { v: v.reduce((x, y) => x + y, 0) / v.length, n: v.length };
    }
    return { tool: name, mine, avg, scored, measured: expecteds.length ? measured : [...AXES] };
  };
  const tools = [...new Set(published.filter((s) => !s.tool.includes("@")).map((s) => s.tool))];
  return [row(tool, true, ev.scores), ...tools.map((t) => row(t, false, published.filter((s) => s.tool === t && used.has(s.fixture))))]
    .filter((r) => r.mine || Object.keys(r.avg).length > 0)
    .sort((a, b) => (b.avg.component?.v ?? -1) - (a.avg.component?.v ?? -1) || (b.avg.vulnerability?.v ?? -1) - (a.avg.vulnerability?.v ?? -1));
}

// ---------------------------------------------------------------- 출력

/** 리더보드와 같은 기호 체계. 판정은 고른 fixture 기준 근사다. 측정 대상이 아니면 대시, 채점 행이 있으면 비율(못 찾으면 0), 채점 행이 없으면 미지원. */
export const axisCell = (r: Row, a: Axis): string => (!r.measured.includes(a) ? "-" : r.avg[a] ? `${Math.round(r.avg[a]!.v * 100)}%` : r.scored.includes(a) ? "-" : L("unsupported", "미지원"));
const esc = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const axisName = (a: Axis): string => (a === "component" ? L("Components", "컴포넌트") : a === "license" ? L("Licenses", "라이선스") : L("Vulnerabilities", "취약점"));
// 한글은 터미널에서 두 칸을 차지한다.
const width = (s: string): number => [...s].reduce((n, c) => n + (/[ᄀ-ᇿ　-鿿가-힯＀-｠]/.test(c) ? 2 : 1), 0);
const pad = (s: string, n: number): string => s + " ".repeat(Math.max(1, n - width(s)));

export function reportHtml(ev: Evaluation, rows: Row[], expecteds: Expected[], published: Score[], meta: { tool: string; round: string; pending: string[] }): string {
  const byName = new Map(expecteds.map((e) => [e.fixture, e]));
  const reason = (e: Expected, kind: "fpReasons" | "fnReasons", id: string, axis: Axis): string => {
    const key = componentKey(id, { ignoreVersion: true }) ?? id;
    const r = (e[kind] ?? []).find((x) => (!x.axis || x.axis === axis) && (x.id === id || (componentKey(x.id, { ignoreVersion: true }) ?? x.id) === key));
    return r && ko ? ` <small>${esc(r.reason)}</small>` : "";
  };
  const list = (title: string, ids: string[], e: Expected, kind: "fpReasons" | "fnReasons", axis: Axis): string =>
    ids.length ? `<h4>${title} (${ids.length})</h4><ul>${ids.slice(0, 200).map((i) => `<li><code>${esc(i)}</code>${reason(e, kind, i, axis)}</li>`).join("")}</ul>` : "";
  const best = (f: string, a: Axis): string => {
    const v = published.filter((s) => s.fixture === f && s.axis === a && !s.tool.includes("@")).map(headline).filter((x): x is number => x !== undefined);
    return v.length ? `${Math.round(Math.max(...v) * 100)}%` : "-";
  };
  const details = ev.fixtures.map((f) => {
    const e = byName.get(f)!;
    const ss = AXES.map((a) => ev.scores.find((s) => s.fixture === f && s.axis === a)).filter((s): s is Score => !!s);
    const sum = ss.map((s) => `${axisName(s.axis)} <b>${headline(s) === undefined ? "-" : `${Math.round(headline(s)! * 100)}%`}</b> <small>(${L("best published", "공개 도구 최고")} ${best(f, s.axis)})</small>`).join(" &nbsp; ");
    const body = ss.map((s) => list(`${axisName(s.axis)}: ${s.axis === "license" ? L("wrong or missing", "틀렸거나 없음") : L("missed", "놓친 것")}`, s.detail.falseNegatives, e, "fnReasons", s.axis)
      + (s.axis === "license" ? "" : list(`${axisName(s.axis)}: ${L("reported but not in the shipped software", "배포물에 없는데 보고한 것")}`, s.detail.falsePositives, e, "fpReasons", s.axis))).join("");
    return `<details><summary><code>${f}</code> &nbsp; ${sum}</summary>${body || `<p>${L("Nothing missed and nothing extra.", "놓친 것도, 잘못 보고한 것도 없습니다.")}</p>`}</details>`;
  }).join("\n");
  const cells = (r: Row): string => AXES.map((a) => `<td>${axisCell(r, a)}${r.avg[a] && r.avg[a]!.n < ev.fixtures.length ? ` <small>${r.avg[a]!.n}</small>` : ""}</td>`).join("");
  return `<!DOCTYPE html>
<html lang="${ko ? "ko" : "en"}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(meta.tool)} - SCA Bench</title>
<style>:root{color-scheme:light dark}body{font:16px/1.6 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem}table{border-collapse:collapse;width:100%}th,td{padding:.45rem .7rem;border-bottom:1px solid #8884;text-align:right}th:first-child,td:first-child{text-align:left}tr.mine{background:#0d948822;font-weight:600}details{border:1px solid #8884;border-radius:8px;margin:.5rem 0;padding:.5rem .8rem}summary{cursor:pointer}small{opacity:.7;font-weight:400}code{overflow-wrap:anywhere}.err{color:#c2410c}</style></head><body>
<h1>${esc(meta.tool)}</h1>
<p>${L(`Scored on ${ev.fixtures.length} fixtures and compared with the published tools on the same fixtures (round ${esc(meta.round)}).`, `fixture ${ev.fixtures.length}종을 채점해, 같은 fixture 에서 공개 도구가 받은 점수(${esc(meta.round)} 회차)와 비교했습니다.`)}</p>
<table><thead><tr><th>${L("Tool", "도구")}</th>${AXES.map((a) => `<th>${axisName(a)}</th>`).join("")}</tr></thead><tbody>
${rows.map((r) => `<tr${r.mine ? ' class="mine"' : ""}><td>${esc(r.tool)}</td>${cells(r)}</tr>`).join("\n")}
</tbody></table>
<p><small>${L("Components: F1, which drops for both missed and extra components. Licenses: correct licenses among the components found. Vulnerabilities: share of known vulnerabilities found. A small number shows how many fixtures an average covers when it is not all of them. The symbols follow the leaderboard, judged on the fixtures you scored. 0 means the tool produced that metric and found nothing. \"unsupported\" means the tool does not produce that metric. \"-\" means nothing to compare, or the chosen fixtures do not measure that item.", "컴포넌트는 F1(놓친 것과 잘못 보고한 것이 모두 감점), 라이선스는 찾은 컴포넌트 가운데 라이선스가 맞은 비율, 취약점은 알려진 취약점 가운데 찾은 비율입니다. 작은 숫자는 평균에 든 fixture 수가 전체보다 적을 때의 개수입니다. 기호는 리더보드와 같은 체계이고, 판정은 채점한 fixture 기준입니다. 0 은 그 지표를 냈으나 맞은 것이 없는 경우, \"미지원\" 은 그 지표를 내지 않는 경우, \"-\" 는 대조할 대상이 없거나 고른 fixture 가 그 항목을 재지 않는 경우입니다.")}</small></p>
${ev.failed.length ? `<h2>${L("Files that could not be read", "읽지 못한 파일")}</h2><ul class="err">${ev.failed.map((x) => `<li><code>${esc(x.file)}</code>: ${esc(x.error)}</li>`).join("")}</ul>` : ""}
${meta.pending.length ? `<p>${L("Not scored yet (no result file)", "아직 결과 파일이 없어 채점하지 않은 fixture")}: ${meta.pending.map((f) => `<code>${f}</code>`).join(", ")}</p>` : ""}
<h2>${L("By fixture", "fixture 별 결과")}</h2>
${details}
<p><small>${L("This report is on your computer only. Before sharing results of a commercial tool, check whether its license restricts publishing benchmark results. A few fixtures do not give a ranking: read them as strengths and weaknesses.", "이 보고서는 내 컴퓨터에만 있습니다. 상용 도구의 결과를 외부에 알리기 전에 계약이 성능 비교 결과의 공개를 제한하는지 확인하세요. fixture 몇 종으로 순위를 매기기는 어려우므로 강점과 약점을 보는 용도로 쓰세요.")}</small></p>
</body></html>
`;
}

// ---------------------------------------------------------------- 실행

const q = (s: string): string => (process.platform === "win32" ? `"${s}"` : `'${s.replace(/'/g, "'\\''")}'`);

/** 사용자가 준 명령을 입력마다 실행한다. 도구가 남기는 파일이 입력을 오염시키지 않게 새 사본에서 돈다. */
async function scanOne(cmd: string, src: string, outFile: string): Promise<void> {
  const tmp = await mkdtemp(path.join(os.tmpdir(), "sca-bench-try-"));
  try {
    const work = path.join(tmp, "src");
    await cp(src, work, { recursive: true });
    const files = await readdir(work);
    const ref = files.length === 1 && files[0] === "image-ref.txt" ? (await readFile(path.join(work, files[0]), "utf8")).trim() : undefined;
    const single = files.length === 1 && /\.jar$/i.test(files[0]!) ? path.join(work, files[0]!) : undefined;
    const out = path.join(tmp, "out.json");
    const line = cmd.replaceAll("{src}", q(ref ?? single ?? work)).replaceAll("{out}", q(out));
    const r = await new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
      const p = spawn(line, { shell: true, cwd: work, timeout: 20 * 60 * 1000 });
      let stdout = "", stderr = "";
      p.stdout.on("data", (d: Buffer) => { stdout += d.toString(); });
      p.stderr.on("data", (d: Buffer) => { stderr += d.toString(); });
      p.on("error", reject);
      p.on("close", (code) => resolve({ code, stdout, stderr }));
    });
    const text = cmd.includes("{out}") ? await readFile(out, "utf8").catch(() => "") : r.stdout;
    // 취약점을 찾으면 0 이 아닌 코드로 끝나는 도구가 많으므로, 출력이 있으면 받는다.
    if (!text.trim()) throw new Error(`${L("no output", "출력이 없습니다")} (exit ${r.code}) ${(r.stderr || r.stdout).trim().split("\n").slice(-2).join(" ").slice(0, 300)}`);
    await writeFile(outFile, text);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
}

/** 화면에 올려야 하는 도구를 위해 입력마다 zip 을 만든다. zip 이 없으면 tar(Windows 10 이상의 bsdtar)를 쓴다. */
function zipDir(dir: string, name: string): boolean {
  const z = spawnSync("zip", ["-qr", `${name}.zip`, name], { cwd: dir });
  if (z.status === 0) return true;
  return process.platform === "win32" && spawnSync("tar", ["-a", "-cf", `${name}.zip`, name], { cwd: dir }).status === 0;
}

const USAGE = (): string => L(
  `Evaluate your own SCA tool. Everything stays on your computer.

  npm run try                                  prepare the inputs; run it again to score your result files
  npm run try -- "my-tool {src} -o {out}"      run a command-line tool on every input, then score
                                               ({src} = project folder, {out} = result file; without {out}, standard output is read)
  npm run try -- "my-tool fs {src}" --all --jar "my-tool jar {src}"
                                               the same, with a different command for JAR files
  npm run try -- --submit                      (tool vendors and maintainers) build a submission file for the leaderboard; nothing is sent
Options
  --name <name>     name shown in the report
  --only a,b        these fixtures only
  --all             every source and JAR fixture instead of the ${STARTER.length} starter fixtures
  --jar <command>   command for the JAR fixtures (default: the same command)
  --dir <folder>    work folder (default my-eval); use one folder per tool
  --lang en|ko      language`,
  `내가 쓰는 SCA 도구를 평가합니다. 모든 파일은 내 컴퓨터에만 남습니다.

  npm run try                                  입력을 준비합니다. 결과 파일을 넣고 다시 실행하면 채점합니다
  npm run try -- "my-tool {src} -o {out}"      명령줄 도구를 모든 입력에 실행하고 채점합니다
                                               ({src} 는 프로젝트 폴더, {out} 은 결과 파일. {out} 이 없으면 표준 출력을 읽습니다)
  npm run try -- "my-tool fs {src}" --all --jar "my-tool jar {src}"
                                               JAR 파일에 쓰는 명령이 다른 도구
  npm run try -- --submit                      (개발사, 메인테이너) 리더보드에 낼 제출 파일을 만듭니다. 전송하지는 않습니다
옵션
  --name <이름>     보고서에 표시할 도구 이름
  --only a,b        이 fixture 만
  --all             기본 ${STARTER.length}종 대신 소스와 JAR fixture 전부
  --jar <명령>      JAR fixture 에 쓸 명령(기본은 같은 명령)
  --dir <폴더>      작업 폴더(기본 my-eval). 도구마다 다른 폴더를 쓰세요
  --lang en|ko      언어`);

export interface Question { key: string; ask: string; yes?: boolean; bad?: (v: string) => string | undefined }

/** 도구를 실행한 명령에서 가져온 제안값. 제출할 때 다시 입력하지 않게 한다. */
export interface LastRun { tool?: string; settings?: string }

/** 제출 파일 만들기에서 사용자에게 물어볼 항목. 올바르게 답한 값은 submission.json 에서 다시 쓰고, 비었거나 잘못된 것만 묻는다. */
export function questions(m: Record<string, unknown>, vuln: boolean, today = new Date().toISOString().slice(0, 10)): Question[] {
  const empty = (v: string): string | undefined => (v ? undefined : L("this is required", "필수 항목입니다"));
  const all: Question[] = [
    { key: "tool", ask: L("Tool name (lowercase letters, digits, . _ -)", "도구 이름(영문 소문자, 숫자, . _ -)"), bad: (v) => (TOOL_NAME.test(v) ? undefined : L("use lowercase letters, digits, . _ - only, for example my-tool", "영문 소문자, 숫자, . _ - 만 쓸 수 있습니다(예: my-tool)")) },
    { key: "version", ask: L("Exact tool version", "정확한 도구 버전"), bad: (v) => empty(v) ?? (VAGUE_VERSION.test(v) ? L("give the exact version, not latest", "latest 대신 정확한 버전을 적으세요") : undefined) },
    { key: "settings", ask: L("Command or settings used", "실행에 쓴 명령이나 설정"), bad: empty },
    ...(vuln ? [{ key: "vulnDbDate", ask: L("Date of the tool's vulnerability data (YYYY-MM-DD)", "도구가 쓴 취약점 데이터의 날짜(YYYY-MM-DD)"), bad: (v: string): string | undefined => {
      const t = Date.parse(`${v}T00:00:00Z`);
      // 사용자의 지역 날짜가 UTC 보다 하루 빠를 수 있어 하루는 봐준다.
      return DATE.test(v) && !Number.isNaN(t) && new Date(t).toISOString().startsWith(v) && t <= Date.parse(`${today}T00:00:00Z`) + 86_400_000 ? undefined : L("use a real past date such as 2026-12-17", "2026-12-17 처럼 지난 날짜를 적으세요");
    } }] : []),
    { key: "contact", ask: L("Contact, published with the result (GitHub account or team e-mail)", "연락처. 결과와 함께 공개됩니다(GitHub 계정이나 팀 이메일)"), bad: empty },
    { key: "singleConfiguration", yes: true, ask: L("Did you use the same settings for every fixture of the same input type? (yes/no)", "입력 종류가 같은 fixture 에는 모두 같은 설정을 썼습니까? (yes/no)") },
    { key: "publicationConsent", yes: true, ask: L("May the scores and raw outputs be published, and do you have the right to allow it? (yes/no)", "점수와 원시 출력의 공개에 동의하며, 동의할 권한이 있습니까? (yes/no)") },
  ];
  return all.filter((x) => (x.yes ? m[x.key] !== true : x.bad!(typeof m[x.key] === "string" ? (m[x.key] as string).trim() : "") !== undefined));
}

/** 답 하나를 해석한다. 잘못된 답이면 이유를 돌려주고, 부르는 쪽이 다시 묻는다. */
export function readAnswer(x: Question, answer: string, suggestion?: string): { value: string | boolean } | { error: string } {
  const a = answer.trim() || suggestion || "";
  if (x.yes) {
    if (/^(y|yes|예|네)$/i.test(a)) return { value: true };
    if (/^(n|no|아니오|아니요)$/i.test(a)) return { value: false };
    return { error: L("answer yes or no", "yes 나 no 로 답하세요") };
  }
  const error = x.bad?.(a);
  return error ? { error } : { value: a };
}

/** 제출 폴더와 zip 을 만든다. 보내는 것은 사용자가 이슈에 첨부할 때다. */
export async function buildSubmission(dir: string, files: string[], ev: Evaluation, known: string[], everything: Expected[], meta: { round: string; dbSnapshot?: string; submissionsClosed?: string; today?: string; last: LastRun; rel: (p: string) => string }): Promise<number> {
  const today = meta.today ?? new Date().toISOString().slice(0, 10);
  if (meta.submissionsClosed && today >= meta.submissionsClosed) {
    logger.error(L(`Submissions for round ${meta.round} closed on ${meta.submissionsClosed}, when the measurement of the next round started. Update the repository when the next round is published, and run your tool again.`, `${meta.round} 회차의 제출은 다음 회차 측정을 시작한 ${meta.submissionsClosed} 에 마감했습니다. 다음 회차가 게시되면 저장소를 갱신해 도구를 다시 실행하세요.`));
    return 1;
  }
  logger.info(L(`Round ${meta.round}. Submissions are open until the measurement of the next round starts.`, `${meta.round} 회차에 제출합니다. 다음 회차 측정을 시작하기 전까지 받습니다.`));
  logger.info(L("Only the tool's vendor, or someone the vendor has authorized, can submit these results.", "결과는 도구의 개발사나 개발사의 허락을 받은 사람만 제출할 수 있습니다."));
  const csv = files.filter((f) => !/\.json$/i.test(f));
  if (csv.length) { logger.error(`${L("A submission needs CycloneDX JSON or SPDX JSON, not", "제출에는 CycloneDX JSON 이나 SPDX JSON 이 필요합니다. 쓸 수 없는 파일")}: ${csv.join(", ")}`); return 1; }
  if (ev.failed.length) { logger.error(L("Fix the files above first.", "위 파일을 먼저 고치세요.")); return 1; }
  const out = path.join(dir, "submission"), mf = path.join(out, MANIFEST_FILE);
  const prev = JSON.parse(await readFile(mf, "utf8").catch(() => "{}")) as Record<string, unknown>;
  await rm(path.join(out, "raw"), { recursive: true, force: true });
  await mkdir(path.join(out, "raw"), { recursive: true });
  let newest = 0;
  for (const f of files) {
    await cp(path.join(dir, "results", f), path.join(out, "raw", `${fixtureOf(f, known)}.json`));
    newest = Math.max(newest, (await stat(path.join(dir, "results", f))).mtimeMs);
  }
  const kinds = [...new Set(ev.fixtures.map((f) => everything.find((e) => e.fixture === f)!.input.kind))];
  const axes = Array.isArray(prev.axes) && prev.axes.length ? prev.axes as Axis[] : ev.axes;
  const m: Record<string, unknown> = {
    schema: 1, tool: prev.tool ?? "", version: prev.version ?? "", round: meta.round, runDate: new Date(newest).toISOString().slice(0, 10),
    environment: prev.environment ?? `${os.platform()} ${os.arch()} ${os.release()}`, settings: prev.settings ?? "",
    singleConfiguration: prev.singleConfiguration === true, axes, inputKinds: kinds,
    ...(axes.includes("vulnerability") ? { vulnDbDate: prev.vulnDbDate ?? "" } : {}),
    contact: prev.contact ?? "", publicationConsent: prev.publicationConsent === true, raws: [],
  };
  const ask = questions(m, axes.includes("vulnerability"));
  if (ask.length && process.stdin.isTTY) {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    for (const x of ask) {
      const hint = x.key === "tool" ? meta.last.tool : x.key === "settings" ? meta.last.settings : undefined;
      const suggestion = hint && !x.bad?.(hint) ? hint : undefined;
      for (;;) {
        const r = readAnswer(x, await rl.question(`${x.ask}${suggestion ? ` [${suggestion}]` : ""}: `), suggestion);
        if ("value" in r) { m[x.key] = r.value; break; }
        logger.error(`  ${r.error}`);
      }
    }
    rl.close();
  } else if (ask.length && !process.stdin.isTTY) {
    logger.error(L(
      `Standard input is not a terminal, so the remaining fields were not asked. Fill them in ${meta.rel(mf)} and run npm run try -- --submit again:\n${ask.map((x) => `  - ${x.key}`).join("\n")}`,
      `표준 입력이 터미널이 아니어서 남은 칸을 묻지 않았습니다. ${meta.rel(mf)} 에 아래 칸을 채운 뒤 npm run try -- --submit 을 다시 실행하세요:\n${ask.map((x) => `  - ${x.key}`).join("\n")}`,
    ));
  }
  await writeFile(mf, JSON.stringify(m, null, 2) + "\n");
  await hashSubmission(out);
  const pub = JSON.parse(await readFile(path.join(ROOT, "results/public/outputs.json"), "utf8")) as OutRow[];
  const sub = await loadSubmission(out, { expecteds: roundExpecteds(everything, pub), round: meta.round, dbSnapshot: meta.dbSnapshot, submissionsClosed: meta.submissionsClosed, today: meta.today });
  const errors = sub.problems.filter((p) => p.level === "error"), missing = sub.problems.filter((p) => p.level === "warning" && p.fixture).map((p) => p.fixture!);
  if (missing.length) logger.warn(`\n${L(`${missing.length} fixtures have no result and would score 0 (npm run try -- --all prepares source and JAR inputs)`, `결과가 없어 0 점이 되는 fixture 가 ${missing.length}종 있습니다(npm run try -- --all 로 소스와 JAR 입력을 준비할 수 있습니다)`)}: ${missing.join(", ")}`);
  if (errors.length) {
    logger.error(`\n${L(`Not ready yet. Run this again after fixing the following (your answers are kept in ${meta.rel(mf)}):`, `아직 제출할 수 없습니다. 다음을 고치고 다시 실행하세요(답한 내용은 ${meta.rel(mf)} 에 있습니다).`)}`);
    for (const e of errors) logger.error(`  - ${e.message}`);
    return 1;
  }
  await rm(`${out}.zip`, { force: true });
  const zipped = zipDir(dir, "submission");
  logger.info(`\n${L("Ready", "제출 파일을 만들었습니다")}: ${meta.rel(zipped ? `${out}.zip` : out)}\n${L("Nothing has been sent. To submit, attach it to a new issue", "아직 아무것도 보내지 않았습니다. 제출하려면 새 이슈에 첨부하세요")}:\n  https://github.com/sca-bench/sca-benchmark/issues/new?template=tool-add.md`);
  return 0;
}

export async function main(argv: string[]): Promise<number> {
  const VALUE = ["--name", "--only", "--dir", "--lang", "--jar"], FLAG = ["--all", "--submit", "--help", "-h"];
  const opt: Record<string, string> = {};
  const pos: string[] = [];
  let bad: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (VALUE.includes(a)) { if (argv[i + 1] === undefined) bad = a; else opt[a] = argv[++i]!; }
    else if (FLAG.includes(a)) opt[a] = "1";
    else if (a.startsWith("--")) bad = a;
    else pos.push(a);
  }
  ko = (opt["--lang"] ?? process.env.LC_ALL ?? process.env.LANG ?? "").toLowerCase().startsWith("ko");
  if (opt["--help"] || opt["-h"]) { logger.info(USAGE()); return 0; }
  if (bad || pos.length > 1) {
    logger.error(`${bad ? L(`Unknown or incomplete option: ${bad}`, `알 수 없거나 값이 빠진 옵션입니다: ${bad}`) : L("Put the whole command in one pair of quotes.", "명령 전체를 따옴표 하나로 묶으세요.")}\n\n${USAGE()}`);
    return 1;
  }
  const cmd = pos[0], jarCmd = opt["--jar"];
  if (jarCmd && !cmd) { logger.error(`${L("--jar needs the main command too.", "--jar 는 기본 명령과 함께 쓰세요.")}\n\n${USAGE()}`); return 1; }
  if ([cmd, jarCmd].some((c) => c && !c.includes("{src}"))) { logger.error(`${L("The command needs {src} where the project folder goes.", "명령에서 프로젝트 폴더가 들어갈 자리에 {src} 를 적으세요.")}\n\n${USAGE()}`); return 1; }

  const dir = path.resolve(ROOT, opt["--dir"] ?? "my-eval");
  const inputs = path.join(dir, "inputs"), results = path.join(dir, "results");
  const tool = opt["--name"] ?? cmd?.trim().split(/\s+/)[0]?.split(/[\\/]/).pop() ?? L("my tool", "내 도구");
  const readJson = async <T>(p: string, d: T): Promise<T> => JSON.parse(await readFile(path.join(ROOT, p), "utf8").catch(() => JSON.stringify(d))) as T;
  const names = (await readdir(path.join(ROOT, "expected"))).filter((f) => f.endsWith(".json"));
  const everything = await Promise.all(names.map((f) => readJson<Expected>(`expected/${f}`, {} as Expected)));
  // 정답만 추가하고 아직 측정하지 않은 fixture 는 비교할 공개 점수가 없고 제출 대상도 아니라 뺀다.
  // 파일 단위 라이선스, 도달성, AI 모델처럼 특정 도구만 재는 fixture 도 뺀다.
  const expecteds = roundExpecteds(everything, await readJson<OutRow[]>("results/public/outputs.json", [])).filter((e) => e.components.length > 0 && !["source", "reachability", "aibom"].includes(e.category ?? "dependency"));
  const known = new Set(expecteds.map((e) => e.fixture));
  const { round = "?", submissionsClosed } = await readJson<{ round?: string; submissionsClosed?: string }>("reports/highlights.json", {});
  const dbSnapshot = (await readJson<{ dbSnapshot?: string }>("results/public/run-info.json", {})).dbSnapshot;
  const lastFile = path.join(dir, "last-run.json");
  const isJar = (f: string): boolean => expecteds.find((e) => e.fixture === f)?.input.ref.endsWith(".jar") ?? false;
  const rel = (p: string): string => path.relative(process.cwd(), p) || ".";

  const picked = opt["--only"] ? opt["--only"].split(",").map((s) => s.trim()).filter(Boolean)
    : opt["--all"] ? expecteds.filter((e) => e.input.kind === "source" || e.input.ref.endsWith(".jar")).map((e) => e.fixture) : undefined;
  const unknown = (picked ?? []).filter((f) => !known.has(f));
  if (unknown.length) { logger.error(`${L("No such fixture", "없는 fixture 입니다")}: ${unknown.join(", ")}\n${L("Available", "쓸 수 있는 것")}: ${[...known].sort().join(", ")}`); return 1; }

  // 1. 입력 준비(없는 것만)
  const has = async (d: string): Promise<string[]> => (existsSync(d) ? (await readdir(d, { withFileTypes: true })).filter((x) => !x.name.startsWith(".")).map((x) => x.name) : []);
  const ready = (await has(inputs)).filter((f) => known.has(f));
  const want = picked ?? (ready.length ? ready : STARTER);
  const need = want.filter((f) => !ready.includes(f));
  await mkdir(results, { recursive: true });
  if (need.length) {
    logger.info(L(`Preparing ${need.length} inputs...`, `입력 ${need.length}종을 준비합니다...`));
    const r = await prepareInputs(ROOT, inputs, await fixtureInputs(ROOT, expecteds, { round }), expecteds, { only: new Set(need) });
    for (const f of r.failed) { await rm(path.join(inputs, f.fixture), { recursive: true, force: true }); logger.error(`  x ${f.fixture}: ${f.error}`); }
    if (!r.prepared.length) return 1;
    if (!cmd) for (const f of r.prepared) zipDir(inputs, f);
  }

  // 2. 명령이 있으면 실행
  const runs = want.filter((f) => existsSync(path.join(inputs, f)));
  if (cmd) {
    let okCount = 0;
    for (const f of runs) {
      for (const old of (await has(results)).filter((x) => fixtureOf(x, [...known]) === f)) await rm(path.join(results, old));
      const t = Date.now();
      try {
        await scanOne(isJar(f) ? jarCmd ?? cmd : cmd, path.join(inputs, f), path.join(results, `${f}.json`));
        okCount++;
        logger.info(`  ok ${f} (${((Date.now() - t) / 1000).toFixed(1)}s)`);
      } catch (e) { logger.error(`  x  ${f}: ${(e as Error).message}`); }
    }
    if (!okCount) { logger.error(L("The command produced no result. Try it by hand on one folder first: ", "명령이 결과를 하나도 내지 못했습니다. 폴더 하나에 직접 실행해 보세요: ") + rel(path.join(inputs, runs[0] ?? ""))); return 1; }
    await writeFile(lastFile, JSON.stringify({ tool, settings: jarCmd ? `${cmd} (JAR: ${jarCmd})` : cmd } satisfies LastRun, null, 2) + "\n");
  }

  // 3. 결과가 있으면 채점, 없으면 다음에 할 일 안내
  const files = (await has(results)).filter((f) => !picked || picked.includes(fixtureOf(f, [...known]) ?? f));
  if (!files.length) {
    logger.info(L(
      `\nReady. Next:\n  1. Scan each project in ${rel(inputs)} with your tool (upload the .zip if it only has a web page).\n  2. Export each result as CycloneDX JSON, SPDX JSON or CSV, and save it in ${rel(results)} under the project's name, for example java-maven.json.\n  3. Run npm run try again.\n\nYou can start with one project.`,
      `\n준비했습니다. 다음 순서로 하세요.\n  1. ${rel(inputs)} 의 프로젝트를 내 도구로 하나씩 스캔합니다(웹 화면만 있으면 .zip 을 올립니다).\n  2. 결과를 CycloneDX JSON, SPDX JSON, CSV 중 하나로 내보내 ${rel(results)} 에 프로젝트 이름으로 저장합니다(예: java-maven.json).\n  3. npm run try 를 다시 실행합니다.\n\n하나만 해도 채점합니다.`));
    return 0;
  }
  const ev = evaluate(await Promise.all(files.map(async (f) => ({ file: f, text: await readFile(path.join(results, f), "utf8").catch(() => "") }))), expecteds, tool);
  for (const x of ev.failed) logger.error(`  x  ${x.file}: ${x.error}`);
  if (!ev.fixtures.length) { logger.error(L("No result file could be scored.", "채점할 수 있는 결과 파일이 없습니다.")); return 1; }
  if (opt["--submit"]) return buildSubmission(dir, files, ev, [...known], everything, { round, dbSnapshot, submissionsClosed, rel, last: JSON.parse(await readFile(lastFile, "utf8").catch(() => "{}")) as LastRun });
  const published = await readJson<Score[]>("results/public/scores.json", []);
  // 공개 도구와 이름이 같으면 어느 줄이 내 결과인지 구별되게 적는다.
  const shown = published.some((s) => s.tool === tool) ? `${tool} (${L("mine", "내 결과")})` : tool;
  const rows = compareRows(ev, published, shown, expecteds);
  const pending = runs.filter((f) => !ev.fixtures.includes(f));
  const html = path.join(dir, "report.html");
  await writeFile(html, reportHtml(ev, rows, expecteds, published, { tool: shown, round, pending }));
  const w = Math.max(18, ...rows.map((r) => width(r.tool) + 4));
  logger.info(`\n${L(`${ev.fixtures.length} fixtures scored, compared on the same fixtures`, `fixture ${ev.fixtures.length}종 채점, 같은 fixture 로 비교`)}\n`);
  logger.info(`  ${pad(L("Tool", "도구"), w)}${AXES.map((a) => pad(axisName(a), 17)).join("")}`.trimEnd());
  for (const r of rows) logger.info(`${r.mine ? "> " : "  "}${pad(r.tool, w)}${AXES.map((a) => pad(axisCell(r, a), 17)).join("")}`.trimEnd());
  // 소스와 JAR 의 명령이 다른 도구가 많다. 같은 명령으로 JAR 에서 아무것도 찾지 못했으면 알려 준다.
  const emptyJars = ev.scores.filter((s) => s.axis === "component" && isJar(s.fixture) && !headline(s)).map((s) => s.fixture);
  if (cmd && !jarCmd && emptyJars.length) logger.warn(`\n${L("Nothing matched in these JAR files. If your tool scans a JAR with a different command, add it with --jar", "다음 JAR 에서는 맞게 찾은 것이 없습니다. JAR 을 스캔하는 명령이 다르면 --jar 로 적으세요")}: ${emptyJars.join(", ")}`);
  if (pending.length) logger.info(`\n${L("No result yet", "아직 결과 없음")}: ${pending.join(", ")}`);
  logger.info(`\n${L("What was missed or wrong, by fixture", "놓친 것과 틀린 것은 여기에서 보세요")}: ${rel(html)}`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then((c) => { process.exitCode = c; }, (e: Error) => { logger.error(e.message); process.exitCode = 1; });
}
