// 채점 규칙 옵션(core/scoring-rules.ts)의 영향표를 만든다. 커밋된 공개 raw 를 규칙마다 다시 채점해 현행과 비교한다.
// 결과 파일은 바꾸지 않는다. 표는 표준 출력(또는 --out 파일)에 마크다운으로 쓴다.
//   npx tsx scripts/scoring-rules-impact.ts [--out <파일>] [--json <파일>] [--rule <이름>]
// 모든 도구를 같은 형식으로 싣는다. 운영자가 만드는 도구(BomLens)의 점수가 바뀌거나, BomLens 는 그대로인데 다른 도구가 내려가는
// 규칙은 외부 검토자 승인 대기로 표시한다. 규칙을 켰을 때 사라진 행이나 값이 없어진 칸이 있으면 실패로 표시하고 종료 코드 1 을 낸다.
import { existsSync } from "node:fs";
import { readFile, readdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Adapter } from "../adapters/types.js";
import { PROPOSED_RULES, type ScoringRules } from "../core/scoring-rules.js";
import type { Expected, Score, ToolOutput } from "../core/schema.js";
import { validateExpected } from "../core/validate.js";
import { loadPublicAdapters } from "../runner/registry.js";
import { loadResults, rescoreRawDirs, type OutRow } from "../runner/rescore.js";
import { CATEGORIES, categoryOf, columnStats, overviewCell, type CellValue } from "../runner/site.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC = path.join(ROOT, "results", "public");
const OPERATOR_TOOL = "bomlens";

interface Variant { name: string; title: string; rules: ScoringRules }
export const VARIANTS: Variant[] = [
  { name: "extra-license", title: "1. 남는 라이선스 감점(불일치로 셈)", rules: { extraLicense: "wrong" } },
  { name: "extra-license-partial", title: "1 의 다른 방식. 맞은 비율만큼 인정", rules: { extraLicense: "partial" } },
  { name: "precise-license", title: "2. 라이선스 구분 강화(특정하지 않은 표기는 불일치)", rules: { preciseLicense: "strict" } },
  { name: "precise-license-accept", title: "2 의 다른 방식. 특정하지 않은 표기를 인정", rules: { preciseLicense: "accept" } },
  { name: "pinned-transitive", title: "3. 전이 컴포넌트의 버전 대조", rules: { pinnedTransitive: true } },
  { name: "vuln-package", title: "4. CVE 를 패키지와 함께 대조(같은 권고의 다른 정답 컴포넌트 인정)", rules: { vulnPackage: "advisory" } },
  { name: "vuln-package-exact", title: "4 의 다른 방식. 정답에 적힌 패키지만 인정", rules: { vulnPackage: "exact" } },
  { name: "unique-false-positives", title: "5. 과탐 중복을 한 번만 셈", rules: { uniqueFalsePositives: true } },
  { name: "all", title: "전부 켬(1, 2, 3, 4, 5 의 제안 방식)", rules: PROPOSED_RULES },
  { name: "all-alternative", title: "전부 켬(1 은 비율 인정, 2 는 특정하지 않은 표기 인정, 4 는 정답 패키지만)", rules: { ...PROPOSED_RULES, extraLicense: "partial", preciseLicense: "accept", vulnPackage: "exact" } },
];

export interface Average { category: string; column: string; tool: string; before: number; after?: number; rankBefore: number; rankAfter?: number }
export interface CellChange { category: string; column: string; tool: string; fixture: string; before: number; after: number; added: string[]; removed: string[] }
/** 규칙을 켜기 전에는 숫자였는데 숫자가 아니게 된 칸(또는 그 반대). 채점 규칙은 값만 바꾸므로 있으면 잘못이다. */
export interface LostCell { category: string; column: string; tool: string; fixture: string; before: CellValue; after: CellValue }
export interface Impact { averages: Average[]; cells: CellChange[]; lost: LostCell[] }

const keyOf = (s: Score): string => `${s.tool}|${s.fixture}|${s.axis}`;

/** 규칙을 켜기 전에는 있던 점수 행 중 켠 뒤에 없는 것. */
export function missingRows(before: Score[], after: Score[]): string[] {
  const got = new Set(after.map(keyOf));
  return before.map(keyOf).filter((k) => !got.has(k));
}

/** 규칙마다의 상태. 실패를 먼저 본다. */
export function approvalStatus(r: Pick<Impact, "cells" | "lost"> & { missing: string[] }): string {
  if (r.missing.length || r.lost.length) return `실패(사라진 행 ${r.missing.length}개, 숫자가 아니게 된 칸 ${r.lost.length}개)`;
  if (r.cells.some((c) => c.tool === OPERATOR_TOOL)) return "외부 검토자 승인 대기(BomLens 점수가 바뀐다)";
  if (r.cells.some((c) => c.after < c.before)) return "외부 검토자 승인 대기(BomLens 는 그대로이고 다른 도구만 내려간다. 상대적으로 유리)";
  return "BomLens 영향 없음";
}

/** raw 는 한 번만 파싱한다. 채점은 파싱 결과를 읽기만 한다. */
function cachedAdapters(adapters: Adapter[]): Adapter[] {
  const cache = new Map<string, ToolOutput>();
  return adapters.map((a) => ({
    ...a,
    parseRaw: (raw: string, fixture: string): ToolOutput => {
      const key = `${a.tool}|${fixture}`;
      const hit = cache.get(key) ?? a.parseRaw(raw, fixture);
      cache.set(key, hit);
      return { ...hit };
    },
  }));
}

/** 같은 값은 같은 순위. 표시 자리(소수 셋째)에서 같으면 같은 값으로 본다. */
function ranks(values: Map<string, number>): Map<string, number> {
  const r = (x: number): number => Math.round(x * 1000);
  return new Map([...values].map(([t, v]) => [t, 1 + [...values.values()].filter((o) => r(o) > r(v)).length]));
}

export function compare(expected: Expected[], outputs: OutRow[], before: Score[], after: Score[]): Impact {
  const averages: Average[] = [];
  const cells: CellChange[] = [];
  const lost: LostCell[] = [];
  const tools = [...new Set(before.map((s) => s.tool))].sort();
  const items = (scores: Score[], tool: string, fixture: string, axis: string): string[] => {
    const d = scores.find((s) => s.tool === tool && s.fixture === fixture && s.axis === axis)?.detail;
    return d ? [...d.truePositives.map((x) => `맞음 ${x}`), ...d.falsePositives.map((x) => `과탐 ${x}`), ...d.falseNegatives.map((x) => `틀림 ${x}`)] : [];
  };
  for (const cat of CATEGORIES) {
    const fxs = expected.filter((e) => categoryOf(e) === cat.key);
    for (const col of cat.cols) {
      const b = new Map<string, number>();
      const a = new Map<string, number>();
      for (const tool of tools) {
        const sb = columnStats(tool, fxs, col, { scores: before, outputs });
        const sa = columnStats(tool, fxs, col, { scores: after, outputs });
        if (sb) b.set(tool, sb.macro);
        if (sa) a.set(tool, sa.macro);
        for (const e of fxs) {
          const vb: CellValue = overviewCell(tool, e, col, { scores: before, outputs });
          const va: CellValue = overviewCell(tool, e, col, { scores: after, outputs });
          if (vb === va) continue;
          if (typeof vb !== "number" || typeof va !== "number") {
            lost.push({ category: cat.key, column: col.h, tool, fixture: e.fixture, before: vb, after: va });
            continue;
          }
          const ib = items(before, tool, e.fixture, col.axis);
          const ia = items(after, tool, e.fixture, col.axis);
          // 과탐 중복 제거는 같은 항목의 개수만 바뀌므로 개수까지 비교한다.
          const minus = (x: string[], y: string[]): string[] => { const rest = [...y]; return x.filter((i) => { const at = rest.indexOf(i); if (at < 0) return true; rest.splice(at, 1); return false; }); };
          cells.push({ category: cat.key, column: col.h, tool, fixture: e.fixture, before: vb, after: va, added: minus(ia, ib), removed: minus(ib, ia) });
        }
      }
      const rb = ranks(b);
      const ra = ranks(a);
      for (const [tool, v] of b) averages.push({ category: cat.key, column: col.h, tool, before: v, after: a.get(tool), rankBefore: rb.get(tool)!, rankAfter: ra.get(tool) });
    }
  }
  return { averages, cells, lost };
}

const f = (x: number): string => x.toFixed(3);
const diff = (x: number): string => (Math.abs(x) < 0.0005 ? "0" : `${x > 0 ? "+" : ""}${x.toFixed(3)}`);

function render(v: Variant, r: Impact & { missing: string[] }, tools: string[]): string {
  const lines = [`## ${v.title}`, "", `바뀐 칸 ${r.cells.length}개. 상태: ${approvalStatus(r)}`, ""];
  if (r.missing.length) lines.push(`사라진 행: ${r.missing.map((k) => k.replace(/\|/g, " ")).join(", ")}`, "");
  if (r.lost.length) lines.push(`숫자가 아니게 된 칸: ${r.lost.map((c) => `${c.fixture} ${c.column} ${c.tool} (${c.before} 에서 ${c.after})`).join(", ")}`, "");
  const touched = [...new Set(r.cells.map((c) => `${c.category}|${c.column}`))];
  if (!touched.length) return lines.join("\n");
  lines.push("| 카테고리, 열 | 도구 | 전 | 후 | 차이 | 순위 전 | 순위 후 | 바뀐 칸 |", "|---|---|---|---|---|---|---|---|");
  for (const t of touched) {
    const [category, column] = t.split("|");
    for (const tool of tools) {
      const a = r.averages.find((x) => x.category === category && x.column === column && x.tool === tool);
      const n = r.cells.filter((c) => c.category === category && c.column === column && c.tool === tool).length;
      lines.push(a
        ? `| ${category}, ${column} | ${tool} | ${f(a.before)} | ${a.after === undefined ? "결측" : f(a.after)} | ${a.after === undefined ? "실패" : diff(a.after - a.before)} | ${a.rankBefore} | ${a.rankAfter ?? "결측"} | ${n} |`
        : `| ${category}, ${column} | ${tool} | 미지원 | 미지원 | | | | 0 |`);
    }
  }
  lines.push("", "바뀐 칸", "", "| fixture | 열 | 도구 | 전 | 후 | 바뀐 항목 |", "|---|---|---|---|---|---|");
  for (const c of [...r.cells].sort((x, y) => x.fixture.localeCompare(y.fixture) || x.tool.localeCompare(y.tool))) {
    const what = c.added.length ? c.added : c.removed.map((x) => `빠짐: ${x}`);
    lines.push(`| ${c.fixture} | ${c.column} | ${c.tool} | ${f(c.before)} | ${f(c.after)} | ${what.length}건. ${what.slice(0, 2).join("; ").replace(/\|/g, "/")} |`);
  }
  return [...lines, ""].join("\n");
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const opt = (n: string): string | undefined => (args.includes(n) ? args[args.indexOf(n) + 1] : undefined);
  const dir = path.join(ROOT, "expected");
  const expected = await Promise.all((await readdir(dir)).filter((x) => x.endsWith(".json")).map(async (x) => validateExpected(JSON.parse(await readFile(path.join(dir, x), "utf8")), x)));
  const adapters = cachedAdapters(await loadPublicAdapters());
  const { scores: committed, outputs } = await loadResults(PUBLIC);
  // raw 가 없는 칸(입력 미지원, 실행 오류로 0점)은 재채점 대상이 아니므로 커밋된 점수를 그대로 쓴다. raw 가 있는데 재채점에서
  // 빠진 행은 채우지 않는다.
  const outside = committed.filter((s) => !existsSync(path.join(PUBLIC, "raw", `${s.fixture}__${s.tool}.rawbom.json`)));
  const score = async (rules: ScoringRules): Promise<Score[]> => [...(await rescoreRawDirs([path.join(PUBLIC, "raw")], expected, adapters, { quiet: true, rules })).scores, ...outside];
  const before = await score({});
  const absent = missingRows(committed, before);
  if (absent.length) throw new Error(`raw 가 있는데 재채점되지 않은 행이 있다: ${absent.join(", ")}`);
  const same = (s: Score): boolean => JSON.stringify(committed.find((c) => keyOf(c) === keyOf(s))?.metrics) === JSON.stringify(s.metrics);
  if (!before.every(same)) throw new Error("옵션 없이 다시 채점한 결과가 커밋된 scores.json 과 다르다. 비교 기준이 맞지 않는다");
  const tools = [...new Set(before.map((s) => s.tool))].sort();
  const only = opt("--rule");
  const results = [];
  for (const v of VARIANTS.filter((x) => !only || x.name === only)) {
    const after = await score(v.rules);
    results.push({ v, r: { ...compare(expected, outputs, before, after), missing: missingRows(before, after) } });
  }

  const summary = ["## 요약(바뀐 칸 수)", "", `| 규칙 | 합계 | ${tools.join(" | ")} | 상태 |`, `|---|---|${tools.map(() => "---").join("|")}|---|`,
    ...results.map(({ v, r }) => `| ${v.title} | ${r.cells.length} | ${tools.map((t) => r.cells.filter((c) => c.tool === t).length).join(" | ")} | ${approvalStatus(r)} |`), "",
    `재채점 대상은 raw 가 있는 점수 행 ${before.length - outside.length}개다. raw 가 없어(입력 미지원, 실행 오류) 커밋된 점수를 그대로 쓴 행은 ${outside.length}개다: ${[...new Set(outside.map((s) => `${s.fixture} ${s.tool}`))].sort().join(", ")}.`, ""];
  const md = [...summary, ...results.map(({ v, r }) => render(v, r, tools))].join("\n");
  if (opt("--json")) await writeFile(opt("--json")!, JSON.stringify(results.map(({ v, r }) => ({ name: v.name, ...r })), null, 1));
  if (opt("--out")) await writeFile(opt("--out")!, md);
  else process.stdout.write(`${md}\n`);
  if (results.some(({ r }) => r.missing.length || r.lost.length)) process.exitCode = 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
