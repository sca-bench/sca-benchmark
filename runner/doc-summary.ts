// reports/SUMMARY.md 의 표와 본문 수치를 results/public 에서 다시 계산해 대조한다. 집계는 리더보드(site.ts)와 같은
// overviewCell 과 categoryOf 를 쓴다. 2026-12-14 게시본의 옛 값(화살표 왼쪽)과 달라진 칸 수는 git 이력이 있어야 해서 대조하지 않는다.
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { COL_COMP, COL_LIC, COL_REACH_FILTER, COL_REACH_KEPT, COL_VULN, categoryOf, overviewCell, type GlanceCol, type OutputRow } from "./site.js";
import type { Expected, Score } from "../core/schema.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string): string => readFileSync(path.join(ROOT, p), "utf8");

export interface SummaryValue { where: string; claim: string; actual: string; ok: boolean }

/** 이번 회차에 새로 넣은 fixture. 요약의 "기존과 새" 표가 이 구분을 쓴다. */
const NEW_FIXTURES = ["app-bat", "app-bookstack", "app-caddy", "app-saleor", "maven-shaded-dependency"];
const APP_COLUMNS = NEW_FIXTURES.slice(0, 4);
const NAMES = "BomLens|cdxgen|ORT|trivy|osv-scanner|osv-scalibr|syft|dependency-check|grype";
const toolId = (name: string): string => name.replace(/\(.*\)$/, "").trim().toLowerCase();
/** 변경 표의 지표 이름과 점수 키. */
const LABELS: Record<string, string> = {
  "컴포넌트 F1": "f1", "컴포넌트 재현율": "recall", "컴포넌트 정밀도": "precision", "라이선스": "licenseMatchRate",
  "취약점 재현율": "recall", "취약점 정밀도": "precision", "호출 취약점 유지": "affectedKept", "미호출 취약점 거름": "notAffectedFiltered",
  "모델 검출": "modelRecall", "형식 식별": "formatAccuracy", "위험 직렬화 탐지": "dangerousRecall",
};
const AXIS: [RegExp, string][] = [[/^컴포넌트/, "component"], [/^라이선스/, "license"], [/^취약점/, "vulnerability"], [/^(호출|미호출)/, "reachability"], [/./, "aibom"]];

export function summaryValues(text: string = read("reports/SUMMARY.md")): SummaryValue[] {
  const scores = JSON.parse(read("results/public/scores.json")) as Score[];
  const outputs = JSON.parse(read("results/public/outputs.json")) as OutputRow[];
  const quality = JSON.parse(read("results/public/quality.json")) as { tool: string; overall: number }[];
  const expected = readdirSync(path.join(ROOT, "expected")).filter((f) => f.endsWith(".json")).map((f) => JSON.parse(read(`expected/${f}`)) as Expected);
  const ctx = { scores, outputs };
  const tools = [...new Set(scores.map((s) => s.tool))];
  const inCategory = (c: string): Expected[] => expected.filter((e) => categoryOf(e) === c);
  const named = (names: string[]): Expected[] => expected.filter((e) => names.includes(e.fixture));
  const mean = (xs: number[]): number | undefined => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : undefined);
  const avg = (tool: string, fxs: Expected[], col: GlanceCol): number | undefined =>
    mean(fxs.map((e) => overviewCell(tool, e, col, ctx)).filter((v): v is number => typeof v === "number"));
  const remediation: GlanceCol = { axis: "vulnerability", h: "", get: (m) => m.remediationRate, den: (e) => e.vulnerabilities.filter((v) => v.fixedVersion).length };
  const ai = (key: string): GlanceCol => ({ axis: "aibom", h: "", get: (m) => m[key], den: (e) => (e.models ?? []).length });

  const out: SummaryValue[] = [];
  const show = (v: number | undefined): string => (v === undefined ? "-" : v.toFixed(4));
  /** 적은 자리에서 반올림이 맞으면 일치. "0" 은 정확히 0 이어야 한다. */
  const value = (where: string, claim: string, actual: number | undefined): void => {
    const digits = claim.split(".")[1]?.length ?? 0;
    const ok = claim === "-" ? actual === undefined : actual !== undefined && (claim === "0" ? actual === 0 : Math.abs(actual - Number(claim)) <= 0.5 * 10 ** -digits + 1e-9);
    out.push({ where, claim, actual: show(actual), ok });
  };
  const section = (heading: string): string => {
    const at = text.indexOf(`\n${heading}`);
    if (at < 0) { out.push({ where: heading, claim: "절", actual: "없음", ok: false }); return ""; }
    const rest = text.slice(at + 1);
    const end = rest.slice(1).search(/\n#{2,3} /);
    return end < 0 ? rest : rest.slice(0, end + 1);
  };
  const rows = (body: string): string[][] => body.split("\n").filter((l) => l.startsWith("|")).slice(2).map((l) => l.split("|").slice(1, -1).map((c) => c.trim()));

  /** 도구별 표. 값이 있는 도구는 모두 행이 있어야 한다. */
  const table = (heading: string, columns: ((tool: string) => number | undefined)[]): void => {
    const seen = new Set<string>();
    for (const [name, ...cells] of rows(section(heading))) {
      const tool = toolId(name!);
      seen.add(tool);
      columns.forEach((get, i) => value(`${heading} ${tool} ${i + 1}열`, cells[i] ?? "", get(tool)));
    }
    for (const t of tools) if (!seen.has(t) && columns.some((get) => get(t) !== undefined)) out.push({ where: heading, claim: `${t} 행 없음`, actual: columns.map((g) => show(g(t))).join(" "), ok: false });
  };
  const over = (fxs: Expected[], col: GlanceCol) => (tool: string): number | undefined => avg(tool, fxs, col);
  const deps = inCategory("dependency");
  table("## 의존성", [COL_COMP, COL_LIC, COL_VULN, remediation].map((c) => over(deps, c)));
  table("### 실제 애플리케이션", APP_COLUMNS.map((f) => over(named([f]), COL_COMP)));
  table("### 기존 fixture 와 새 fixture", [over(deps.filter((e) => !NEW_FIXTURES.includes(e.fixture)), COL_COMP), over(deps.filter((e) => NEW_FIXTURES.includes(e.fixture)), COL_COMP)]);
  table("## 바이너리와 펌웨어", [over(inCategory("firmware"), COL_COMP)]);
  table("## 도달성", [COL_REACH_KEPT, COL_REACH_FILTER].map((c) => over(inCategory("reachability"), c)));
  table("## AI 모델 파일", ["modelRecall", "formatAccuracy", "dangerousRecall"].map((k) => over(inCategory("aibom"), ai(k))));

  /** "A, B 가 1.00, C 0.91" 꼴의 나열. */
  const listed = (heading: string, sentence: RegExp, get: (tool: string) => number | undefined, all: string[]): void => {
    const line = sentence.exec(section(heading))?.[0] ?? "";
    const seen = new Set<string>();
    for (const m of line.matchAll(new RegExp(`((?:(?:${NAMES})(?:, )?)+)(?: 가)? (\\d(?:\\.\\d+)?)`, "g"))) for (const name of m[1]!.split(", ").filter(Boolean)) {
      seen.add(toolId(name));
      value(`${heading} ${name}`, m[2]!, get(toolId(name)));
    }
    for (const t of all) if (!seen.has(t)) out.push({ where: heading, claim: `${t} 없음`, actual: show(get(t)), ok: false });
  };
  const images = inCategory("image");
  // 이미지를 받지 않는 도구(ORT, dependency-check)는 본문에 따로 적는다.
  const imageTools = tools.filter((t) => (avg(t, images, COL_COMP) ?? 0) > 0);
  listed("## 컨테이너 이미지", /컴포넌트는 .*? 이다\./, over(images, COL_COMP), imageTools);
  const qualityOf = (tool: string): number | undefined => mean(quality.filter((q) => q.tool === tool).map((q) => q.overall));
  listed("## SBOM 품질", /\n\n[^\n]*?\. 값을/, qualityOf, [...new Set(quality.map((q) => q.tool))]);
  for (const name of ["BomLens", "ScanCode Toolkit"]) value(`## 파일 라이선스 ${name}`, /모두 (\d\.\d+)/.exec(section("## 파일 라이선스"))?.[1] ?? "", avg(name === "BomLens" ? "bomlens" : "scancode", inCategory("source"), COL_LIC));

  const sentence = (where: string, re: RegExp, actual: number | undefined): void => value(where, re.exec(text)?.[1] ?? "", actual);
  const app = (f: string) => named([f]);
  sentence("bat 의 최고값", /bat 에서는 가장 높은 값이 (\d\.\d+)/, Math.max(...tools.map((t) => avg(t, app("app-bat"), COL_COMP) ?? 0)));
  const shaded = app("maven-shaded-dependency");
  sentence("내장 라이브러리 최고 재현율", /가장 높은 도구도 (\d\.\d+)/, Math.max(...tools.map((t) => avg(t, shaded, COL_VULN) ?? 0)));
  sentence("내장 라이브러리 CVE 수", /적용 CVE (\d+)건/, shaded[0]?.vulnerabilities.length);
  const [oldAvg, newAvg] = [deps.filter((e) => !NEW_FIXTURES.includes(e.fixture)), deps.filter((e) => NEW_FIXTURES.includes(e.fixture))].map((f) => Number(avg("bomlens", f, COL_COMP)!.toFixed(2)));
  sentence("BomLens 의 새 fixture 차이", /새 fixture 에서 (\d\.\d+) 낮고/, oldAvg! - newAvg!);
  const counts: [RegExp, number][] = [
    [/fixture (\d+)종:/, expected.length], [/의존성 (\d+),/, deps.length], [/바이너리와 펌웨어 (\d+),/, inCategory("firmware").length],
    [/도달성 (\d+),/, inCategory("reachability").length], [/이미지 (\d+),/, images.length], [/파일 라이선스 (\d+),/, inCategory("source").length],
    [/AI 모델 파일 (\d+)\./, inCategory("aibom").length], [/(\d+)종은 취약점 정답이 완전하다/, expected.filter((e) => e.vulnComplete).length],
  ];
  for (const [re, n] of counts) sentence(`fixture 개수 ${re.source}`, re, n);

  // 변경 표의 현재 값(화살표 오른쪽). 도구나 fixture 가 여럿인 행은 적은 순서대로 대응한다.
  for (const [toolCell, fixtureCell, change] of rows(section("## 2026-12-14 게시본과 달라진 점"))) {
    const rowTools = toolCell!.split(", ").map(toolId);
    const fixtures = fixtureCell!.split(", ");
    let label = "";
    let i = 0;
    for (const part of change!.split(", ")) {
      const m = /^(.*?) ?(?:[\d.]+|값 없음) → ([\d.]+)$/.exec(part);
      if (!m) { out.push({ where: `변경 표 ${toolCell} ${fixtureCell}`, claim: part, actual: "읽지 못함", ok: false }); continue; }
      if (m[1]) { label = m[1]; i = 0; }
      const tool = rowTools[rowTools.length > 1 ? i : 0]!;
      const fixture = fixtures[fixtures.length > 1 ? i : 0]!;
      const axis = AXIS.find(([re]) => re.test(label))![1];
      const key = LABELS[label];
      const score = scores.find((s) => s.tool === tool && s.fixture === fixture && s.axis === axis);
      value(`변경 표 ${tool} ${fixture} ${label}`, m[2]!, key ? score?.metrics[key] : undefined);
      i++;
    }
  }
  return out;
}
