// 공개 문서와 리더보드 문구의 수치 주장, 영어판과 한국어판의 일치, 링크와 앵커를 점검한다. 읽기만 한다.
// tests/doc-checks.test.ts 가 npm test 에서 돌리고, scripts/check-doc-numbers.ts 로 전체 목록을 볼 수 있다.
//
// 점수와 도구 판 주장의 규칙
// - 지난 회차의 관찰은 수치와 같은 절(isPastObservation)에 "YYYY-MM 회차" 또는 "YYYY-MM round"를 적는다. 대조하지 않는다.
// - 이번 회차(reports/highlights.json 의 round)를 적은 절은 현재 값이므로 대조한다.
// - 그 밖의 예외는 tests/doc-number-exceptions.json 에 적는다(applyExceptions).
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CDXGEN_JDK_IMAGES } from "../adapters/profile.js";
import { COL_COMP, COL_LIC, COL_VULN, OTHER_ECO, ecoOf, measured, overviewCell, type OutputRow } from "./site.js";
import type { Expected } from "../core/schema.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string): string => readFileSync(path.join(ROOT, p), "utf8");
const json = <T>(p: string): T => JSON.parse(read(p)) as T;

const listDir = (dir: string, re: RegExp): string[] => (existsSync(path.join(ROOT, dir)) ? readdirSync(path.join(ROOT, dir)).filter((f) => re.test(f)).map((f) => (dir === "." ? f : `${dir}/${f}`)) : []);
/** 영어판(X.md)과 한국어판(X.ko.md)이 함께 있는 문서. */
export const DOC_PAIRS = [".", "docs"].flatMap((d) => listDir(d, /\.ko\.md$/)).map((f) => f.replace(/\.ko\.md$/, "")).filter((d) => existsSync(path.join(ROOT, `${d}.md`))).sort();
const MD_FILES = [...DOC_PAIRS.flatMap((d) => [`${d}.md`, `${d}.ko.md`]), "results/public/README.md", "expected/README.md"];
const SITE_SOURCES = ["runner/site.ts", "runner/site-en.ts", "runner/site-reasons-en.json"];
const SITE_PAGES = ["site/index.html", "site/analysis.html", "site/tools.html", "site/ko/index.html", "site/ko/analysis.html", "site/ko/tools.html"];

interface ScoreRow { tool: string; toolVersion: string; fixture: string; axis: string; metrics: Record<string, number> }
const scores = json<ScoreRow[]>("results/public/scores.json");
const runInfo = json<{ toolsLock: Record<string, string> }>("results/public/run-info.json");
const highlights = json<{ round: string }>("reports/highlights.json");
export const expected = listDir("expected", /\.json$/).map((f) => json<Expected>(f));
const FIXTURES = expected.map((e) => e.fixture).sort((a, b) => b.length - a.length);
const TOOLS = [...new Set(scores.map((s) => s.tool))];
/** recommended 프로필의 cdxgen 이미지 판. 그 이미지를 적은 줄의 cdxgen 판은 tools.lock 이 아니라 이 값과 대조한다. */
const CDXGEN_PROFILE_VERSIONS = new Set(Object.values(CDXGEN_JDK_IMAGES).map((i) => /:(\d+\.\d+\.\d+)@/.exec(i)![1]!));
const TOOL_ALIAS: [RegExp, string][] = [
  [/\bsyft\b/gi, "syft"], [/\bcdxgen\b/gi, "cdxgen"], [/\btrivy\b/gi, "trivy"], [/\bbomlens\b/gi, "bomlens"],
  [/\bosv-scalibr\b/gi, "osv-scalibr"], [/\bosv-scanner\b/gi, "osv-scanner"], [/\bosv\b(?![-.])/g, "osv-scanner"],
  [/\bgrype\b/gi, "grype"], [/\bdependency-check\b/gi, "dependency-check"], [/\bscancode\b/gi, "scancode"], [/\bORT\b|\bort\b/g, "ort"],
];

/** ok: 일치, mismatch: 불일치, past: 지난 회차 관찰, manual: 기계로 대조할 수 없음. */
export type Verdict = "ok" | "mismatch" | "past" | "manual";
export interface Claim { file: string; line: number; kind: string; claim: string; verdict: Verdict; actual?: string; text: string }

const decimals = (s: string): number => (s.split(".")[1] ?? "").length;
const same = (value: number, claim: string): boolean => Math.abs(value - Number(claim)) < 0.5 * 10 ** -decimals(claim) + 1e-9;

/** 문장 안 도구 이름의 위치. */
function toolHits(s: string): { tool: string; at: number }[] {
  const hits: { tool: string; at: number }[] = [];
  for (const [re, tool] of TOOL_ALIAS) for (const m of s.matchAll(re)) hits.push({ tool, at: m.index });
  return hits.sort((a, b) => a.at - b.at);
}

/** 숫자 앞에서 가장 가까운 도구 묶음("syft, trivy and bomlens")을 고른다. */
function toolsBefore(s: string, at: number): string[] {
  const before = toolHits(s).filter((h) => h.at < at);
  if (!before.length) return [];
  const out = [before.at(-1)!];
  for (let i = before.length - 2; i >= 0; i--) {
    const gap = s.slice(before[i]!.at + before[i]!.tool.length, out[0]!.at);
    if (!/^[A-Za-z]{0,3}\s*(,|and|와|과|,\s*and)?\s*$/.test(gap)) break;
    out.unshift(before[i]!);
  }
  return [...new Set(out.map((h) => h.tool))];
}

const METRIC_WORDS: [RegExp, string[]][] = [
  [/precision|정밀도?/gi, ["precision"]], [/recall|재현율?/gi, ["recall"]], [/\bF1\b/g, ["f1"]],
  [/license match|라이선스 일치율?/gi, ["licenseMatchRate"]], [/remediation|대응/gi, ["remediationRate"]],
];
function metricsBefore(s: string, at: number): string[] | null {
  let best: { at: number; keys: string[] } | null = null;
  // 닫힌 괄호 안의 단어("(recall 1, precision 0.615), dependency-check 0.414")는 괄호 밖 수치의 지표가 아니다.
  const before = s.slice(0, at).replace(/\([^()]*\)/g, "");
  // 괄호를 걷어낸 뒤 40자 안에 지표 단어가 없으면 문장 앞의 F1("component F1 a 0.9, b 0.8, ...")을 쓴다.
  for (const [re, keys] of METRIC_WORDS) for (const m of before.slice(-40).matchAll(re)) {
    if (!best || m.index > best.at) best = { at: m.index, keys };
  }
  return best?.keys ?? (/\bF1\b/.test(before) && before.length > 40 ? ["f1"] : null);
}

const ROUND = /(?<![\d-])(20\d\d-\d\d)(?![\d-])\s*(?:회차|rounds?\b)|\brounds?\s+(20\d\d-\d\d)(?![\d-])/gi;
const roundsIn = (text: string): string[] => [...text.matchAll(ROUND)].map((m) => m[1] ?? m[2]!);
/** 괄호 밖의 ", " 로 나눈 절 가운데 at 위치를 담은 것. */
function clauseAt(sentence: string, at: number): string {
  let depth = 0;
  let start = 0;
  for (let i = 0; i < sentence.length; i++) {
    if (sentence[i] === "(") depth++;
    else if (sentence[i] === ")") depth = Math.max(0, depth - 1);
    else if (depth === 0 && sentence[i] === "," && sentence[i + 1] === " ") {
      if (i >= at) return sentence.slice(start, i);
      start = i + 1;
    }
  }
  return sentence.slice(start);
}
/**
 * at 위치의 수치가 지난 회차의 관찰인지 본다. 다음 가운데 하나에 지난 회차만 적혀 있어야 한다.
 * - 수치가 든 절(괄호 밖의 쉼표로 나눈 구)
 * - 수치 앞의 "Results (2026-07 round):" 같은 콜론 제목
 * - 표 행의 회차만 적은 칸
 * 문장 어딘가에 지난 회차가 있다는 것만으로는 면제하지 않는다.
 */
export function isPastObservation(sentence: string, at: number, currentRound: string = highlights.round): boolean {
  const past = (part: string): boolean => {
    const rounds = roundsIn(part);
    return rounds.length > 0 && rounds.every((r) => r < currentRound);
  };
  const clause = clauseAt(sentence, at);
  if (roundsIn(clause).length) return past(clause);
  const label = /^.*?(?:회차|rounds?|20\d\d-\d\d)[^:,.]{0,10}:(?=\s)/i.exec(sentence)?.[0];
  if (label && label.length <= at) return past(label);
  if (!sentence.startsWith("|")) return false;
  return sentence.split("|").some((cell) => /^\s*(?:20\d\d-\d\d (?:회차|round)|round 20\d\d-\d\d)\s*$/i.test(cell) && past(cell));
}

/** 점수 주장 하나를 대조한다. 문맥(fixture, 도구)이 없으면 수동 확인으로 남긴다. */
function checkScore(all: ScoreRow[], claim: string, tools: string[], fixtures: string[], keys: string[] | null): { verdict: Verdict; actual?: string } {
  if (!tools.length || !fixtures.length) return { verdict: "manual" };
  const bad: string[] = [];
  let checked = 0;
  for (const tool of tools) for (const fixture of fixtures) {
    const rows = all.filter((r) => r.tool === tool && r.fixture === fixture);
    if (!rows.length) continue;
    checked++;
    const values = rows.flatMap((r) => Object.entries(r.metrics).filter(([k]) => /precision|recall|f1|Rate|Accuracy|Recall|Precision/.test(k) && (!keys || keys.includes(k))));
    if (claim.includes("/")) {
      const [a, b] = claim.split("/").map(Number) as [number, number];
      const e = expected.find((x) => x.fixture === fixture)!;
      // 컴포넌트 검출, 취약점 검출, 라이선스 일치 중 하나와 분자와 분모가 맞으면 일치로 본다.
      const pairs = rows.flatMap((r) => r.axis === "component" ? [[Math.round((r.metrics.recall ?? -1) * e.components.length), e.components.length]]
        : r.axis === "vulnerability" ? [[Math.round((r.metrics.recall ?? -1) * (e.vulnerabilities?.length ?? 0)), e.vulnerabilities?.length ?? 0]]
          : r.axis === "license" ? [[Math.round((r.metrics.licenseMatchRate ?? -1) * (r.metrics.evaluated ?? 0)), r.metrics.evaluated ?? 0]] : []);
      if (!pairs.some(([x, y]) => x === a && y === b)) bad.push(`${tool}@${fixture}: ${pairs.map((p) => p.join("/")).join(", ")}`);
    } else if (!values.some(([, v]) => same(v, claim))) {
      bad.push(`${tool}@${fixture}: ${values.map(([k, v]) => `${k}=${v}`).join(" ") || "해당 지표 없음"}`);
    }
  }
  if (!checked) return { verdict: "manual" };
  return bad.length ? { verdict: "mismatch", actual: bad.join("; ") } : { verdict: "ok" };
}

interface Unit { file: string; line: number; text: string; fixtures: string[]; tools: string[] }

/** 파일을 줄 단위로 나누고 각 줄의 fixture, 도구 문맥을 붙인다. */
function units(file: string): Unit[] {
  const out: Unit[] = [];
  let fixtures: string[] = [];
  let tools: string[] = [];
  let log = false;
  read(file).split("\n").forEach((text, i) => {
    if (file.endsWith(".md")) {
      // 정정 기록은 정정 전 값을 남기는 이력이라 현재 결과와 대조하지 않는다.
      if (/^## /.test(text)) log = /^## (Corrections log|정정 기록)$/.test(text);
      if (log) return;
      const row = /^\|\s*([a-z0-9-]+(?:,\s*[a-z0-9-]+)*)\s*\|/.exec(text);
      fixtures = row ? row[1]!.split(/,\s*/).filter((f) => FIXTURES.includes(f)) : [];
    } else {
      const key = /^\s{2}"([a-z0-9-]+)": \[/.exec(text);
      if (key && FIXTURES.includes(key[1]!)) fixtures = [key[1]!];
      else if (/^\s{2}("?[a-z0-9-]+"?: ?\{|\{|\],?$|\},?$)/.test(text)) { fixtures = []; tools = []; }
      const ap = /applies: \{(.*)\}/.exec(text);
      if (ap) {
        fixtures = [...(/fixtures: \[([^\]]*)\]/.exec(ap[1]!)?.[1] ?? "").matchAll(/"([^"]+)"/g)].map((m) => m[1]!);
        tools = [...(/tools: \[([^\]]*)\]/.exec(ap[1]!)?.[1] ?? "").matchAll(/"([^"]+)"/g)].map((m) => m[1]!);
      }
    }
    out.push({ file, line: i + 1, text, fixtures, tools });
  });
  return out;
}

const NUMBER_WORD: Record<string, number> = { two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12 };

/** 수치 바로 앞 괄호 안에 fixture 가 하나 있으면 그 수치의 fixture 다("(ours: 0.31 on java-maven)"). */
function fixtureNear(sentence: string, at: number): string[] {
  const open = sentence.lastIndexOf("(", at);
  if (open < 0 || sentence.lastIndexOf(")", at) > open) return [];
  const close = sentence.indexOf(")", at);
  const group = sentence.slice(open, close < 0 ? undefined : close);
  const hits = fixturesIn(group);
  return hits.length === 1 ? hits : [];
}
const fixturesIn = (s: string): string[] => FIXTURES.filter((f) => new RegExp(`(?<![\\w-])${f}(?![\\w-])`).test(s));
const TOOL_NAME = "syft|cdxgen|trivy|bomlens|osv-scalibr|osv-scanner|grype|dependency-check|scancode|ORT";
/** "0.75 for cdxgen, bomlens and ort" 처럼 도구가 수치 뒤에 오는 영어 표기. */
function toolsAfter(sentence: string, from: number): string[] {
  const m = new RegExp(`^\\s+for ((?:${TOOL_NAME})(?:(?:, (?:and )?| and )(?:${TOOL_NAME}))*)(?![\\w-])`, "i").exec(sentence.slice(from));
  return m ? [...new Set(toolHits(m[1]!).map((h) => h.tool))] : [];
}

export function collectClaims(files: string[] = [...MD_FILES, ...SITE_SOURCES], rows: ScoreRow[] = scores): Claim[] {
  const claims: Claim[] = [];
  for (const file of files) for (const u of units(file)) {
    const isCode = file.endsWith(".ts");
    if (isCode && /^\s*(\/\/|\/?\*|import )/.test(u.text)) continue;
    if (isCode && !/["'`]/.test(u.text)) continue;
    // URL, 날짜가 아닌 식별자(CVE, GHSA, sha256, 커밋)는 수치 주장에서 뺀다.
    const text = u.text.replace(/https?:\/\/[^\s)>"'`]+/g, "").replace(/\b(CVE|GHSA|RUSTSEC|GO|DLA)-[\w-]+/g, "").replace(/sha256:[0-9a-f]+|\b[0-9a-f]{40}\b/g, "");
    // 코드의 근거 항목은 ["2026-07 회차 관찰", "..."] 처럼 회차를 제목에 적으므로 그 줄 전체가 지난 관찰이다.
    const label = isCode ? /^\s*\["([^"]*)",/.exec(u.text)?.[1] : undefined;
    const labelPast = label !== undefined && isPastObservation(label, 0);
    const add = (kind: string, claim: string, verdict: Verdict, actual?: string, sentence: string = u.text, at: number = sentence.indexOf(claim)): void => {
      const past = verdict === "mismatch" && (labelPast || isPastObservation(sentence, Math.max(0, at)));
      claims.push({ file, line: u.line, kind, claim, verdict: past ? "past" : verdict, actual, text: sentence.trim().slice(0, 600) });
    };
    const count = (kind: string, re: RegExp, truth: number): void => {
      for (const m of text.matchAll(re)) {
        const raw = m.slice(1).find((g) => g !== undefined)!.toLowerCase();
        const n = NUMBER_WORD[raw] ?? Number(raw);
        add(kind, m[0], n === truth ? "ok" : "mismatch", n === truth ? undefined : String(truth), text, m.index);
      }
    };
    count("fixture-count", /(?:Current fixtures|현재 (?:fixture|검증 대상))\s*\((\d+)/gi, expected.length);
    count("fixture-count", /(\d+) public fixtures|공개 fixture (?:가 )?(\d+)/gi, expected.length);
    count("tool-count", new RegExp(`\\b(${Object.keys(NUMBER_WORD).join("|")}|\\d+) open[- ]source tools|오픈소스 도구 (\\d+)종`, "gi"), TOOLS.length);
    count("vuln-complete-count", /(\d+) `?vulnComplete`? fixtures|(\d+) fixtures that were `?vulnComplete`?|`?vulnComplete`? (?:fixture |였던 fixture )?(\d+)(?:개|종)/gi, expected.filter((e) => e.vulnComplete).length);

    // 도구 판 번호: tools.lock 과 대조한다. 도구 이름과 판 사이에 쉼표, DB, 다른 도구 이름이 있으면 그 도구의 판으로 보지 않는다.
    const profileLine = u.text.includes("ghcr.io/cdxgen/cdxgen-");
    const truthOf = (key: string, version: string): string | undefined =>
      key === "cdxgen" && profileLine ? (CDXGEN_PROFILE_VERSIONS.has(version) ? version : [...CDXGEN_PROFILE_VERSIONS].join(", ")) : runInfo.toolsLock[key];
    const version = (kind: string, key: string, name: string, v: string, sentence: string, at: number): void => {
      const truth = truthOf(key, v);
      add(kind, `${name} ${v}`, truth === v ? "ok" : "mismatch", truth === v ? undefined : truth, sentence, at);
    };
    for (const sentence of text.split(/(?<=[.;。])\s+/)) for (const m of sentence.matchAll(/\b(syft|grype|trivy|osv-scanner|osv-scalibr|scalibr|cdxgen|ORT|dependency-check|BomLens)\b((?:(?!trivy|syft|grype|cdxgen|BomLens|DB)[^0-9\n|,]){0,14}?)v?(\d+\.\d+\.\d+)/gi)) {
      version("tool-version", m[1]!.toLowerCase().replace("osv-scalibr", "scalibr"), m[1]!, m[3]!, sentence, m.index);
    }
    for (const m of u.text.matchAll(/(anchore\/syft|anchore\/grype|aquasecurity\/trivy|google\/osv-scanner|google\/osv-scalibr|cdxgen\/cdxgen(?:-[a-z0-9-]+)?|oss-review-toolkit\/ort|dependency-check\/DependencyCheck)(?:\/(?:tree|blob)\/|:)v?(\d+\.\d+\.\d+)/g)) {
      const repo = m[1]!;
      const key = repo.includes("osv-scalibr") ? "scalibr" : repo.includes("cdxgen") ? "cdxgen" : repo.includes("DependencyCheck") ? "dependency-check" : repo.split("/")[1]!;
      version("tool-version-link", key, key, m[2]!, u.text, m.index);
    }

    // 점수 주장.
    for (const sentence of text.split(/(?<=[.;。])\s+|\s\|\s/)) {
      const named = fixturesIn(sentence);
      // 문맥 fixture 가 여럿이고 문장에 이름이 없으면 어느 것의 값인지 알 수 없다.
      const fixtures = named.length ? named : u.fixtures.length === 1 ? u.fixtures : [];
      for (const m of sentence.matchAll(/(?<![\w.\/@-])(0\.\d+|1\.0+|\d+\/\d+)(?![\w.\/-]*\d)|(?<=(?:precision|recall|F1|정밀도|재현율|match(?: rate)?|일치율)(?: is| of|은|는|이|가)? )([01])(?![\w.\/])/gi)) {
        const claim = m[1] ?? m[2]!;
        const after = toolsAfter(sentence, m.index + m[0].length);
        const tools = after.length ? after : toolsBefore(sentence, m.index);
        const near = named.length > 1 ? fixtureNear(sentence, m.index) : [];
        const r = checkScore(rows, claim, tools.length ? tools : u.tools, near.length ? near : fixtures, metricsBefore(sentence, m.index));
        add("score", claim, r.verdict, r.actual, sentence, m.index);
      }
      // 퍼센트, "N of M" 꼴은 뜻을 정규식으로 정할 수 없어 수동 확인 목록에 넣는다.
      for (const m of sentence.matchAll(/\d+(?:\.\d+)?%|\b\d+ of (?:the )?\d+\b|\d+개 중 \d+/g)) add("ratio", m[0], "manual");
      // fixture 문맥의 개수 주장(모듈 155개, 6 libraries 등)은 정답의 부분 집합이라 수동.
      if (fixtures.length === 1) {
        const n = expected.find((e) => e.fixture === fixtures[0])!.components.length;
        for (const m of sentence.matchAll(/\b(\d+)[ -](?:entries|components|modules|crates|distributions|libraries|packages)\b|(?:컴포넌트|모듈|라이브러리|패키지|배포판) (\d+)개/g)) {
          const v = Number(m[1] ?? m[2]);
          add("fixture-size", m[0], v === n ? "ok" : "manual", v === n ? undefined : `components=${n}`);
        }
      }
    }
  }
  return claims;
}

// 회차 요약(reports/highlights.json)의 평균. 사이트의 개요 표와 같은 계산(overviewCell)을 생태계에 속한 fixture 에 적용한다.
// 반올림 규칙: 요약은 소수 둘째 자리로 적고, 다시 계산한 값과의 차이가 0.005 이하여야 한다.
const HIGHLIGHT_TOOLS: Record<string, string> = { BomLens: "bomlens", cdxgen: "cdxgen", ORT: "ort", "OSV-Scanner": "osv-scanner", Trivy: "trivy", Grype: "grype" };
const HIGHLIGHT_COLS: [RegExp, typeof COL_COMP][] = [[/component F1|컴포넌트 F1/i, COL_COMP], [/vulnerability recall|취약점 recall/i, COL_VULN], [/license match|라이선스 일치율/i, COL_LIC]];
export interface HighlightValue { lang: "ko" | "en"; tool: string; column: string; claim: string; actual: number; ok: boolean }
export function highlightValues(): HighlightValue[] {
  const outputs = json<OutputRow[]>("results/public/outputs.json");
  const errored = new Set(outputs.filter((o) => (o as { error?: string }).error).map((o) => `${o.tool}|${o.fixture}`));
  const deps = expected.filter((e) => ecoOf(e.fixture) !== OTHER_ECO);
  const texts = json<{ items: string[]; itemsEn: string[] }>("reports/highlights.json");
  const names = Object.keys(HIGHLIGHT_TOOLS).join("|");
  const out: HighlightValue[] = [];
  for (const [lang, items, re] of [
    ["ko", texts.items, new RegExp(`(?<tool>${names}) (?<value>\\d\\.\\d\\d)`, "g")],
    ["en", texts.itemsEn, new RegExp(`(?<value>\\d\\.\\d\\d) for (?<tool>${names})`, "g")],
  ] as const) for (const sentence of items.flatMap((i) => i.split(/(?<=\.)\s+/))) {
    const col = HIGHLIGHT_COLS.find(([c]) => c.test(sentence))?.[1];
    if (!col) continue;
    for (const m of sentence.matchAll(re)) {
      const tool = HIGHLIGHT_TOOLS[m.groups!.tool!]!;
      const values = deps.map((e) => overviewCell(tool, e, col, { scores: scores as never, outputs, errored })).filter((v): v is number => typeof v === "number");
      const actual = values.reduce((a, b) => a + b, 0) / values.length;
      out.push({ lang, tool, column: col.axis, claim: m.groups!.value!, actual, ok: same(actual, m.groups!.value!) });
    }
  }
  return out;
}
/** 회차 요약이 "소스 fixture N종"으로 적는 N. 생태계에 속한 fixture 가운데 컴포넌트를 채점하는 것이다. */
export const highlightFixtureCount = (): number => expected.filter((e) => ecoOf(e.fixture) !== OTHER_ECO && measured(e as never, COL_COMP.axis)).length;

/** 회차 요약이 적는 공개 fixture 개수. */
export function highlightTotals(): number[] {
  const t = json<{ items: string[]; itemsEn: string[] }>("reports/highlights.json");
  return [...[...t.items, ...t.itemsEn].join(" ").matchAll(/public suite now has (\d+)|공개 fixture 가 (\d+)종/g)].map((m) => Number(m[1] ?? m[2]));
}

// 영한 일치
function mdShape(file: string): { headings: number[]; rows: number[]; fences: number } {
  const text = read(file);
  const noFence = text.replace(/^\s*```[\s\S]*?^\s*```/gm, "");
  const rows: number[] = [];
  let n = 0;
  for (const l of [...noFence.split("\n"), ""]) {
    if (l.startsWith("|")) n++;
    else if (n) { rows.push(n); n = 0; }
  }
  return {
    headings: [...noFence.matchAll(/^(#{1,6}) /gm)].map((m) => m[1]!.length),
    rows,
    fences: (text.match(/^\s*```/gm)?.length ?? 0) / 2,
  };
}

export interface ParityDiff { pair: string; item: string; en: string; ko: string }
/** 영한 문서 쌍의 헤딩 순서, 표 행 수, 코드 블록 수. */
export function parity(): ParityDiff[] {
  const out: ParityDiff[] = [];
  for (const d of DOC_PAIRS) {
    const en = mdShape(`${d}.md`), ko = mdShape(`${d}.ko.md`);
    for (const [item, key] of [["heading levels", "headings"], ["table rows", "rows"], ["code fences", "fences"]] as const) {
      if (JSON.stringify(en[key]) !== JSON.stringify(ko[key])) out.push({ pair: d, item, en: JSON.stringify(en[key]), ko: JSON.stringify(ko[key]) });
    }
  }
  return out;
}

// 링크와 앵커
export interface LinkReport { checked: number; broken: string[] }
const slug = (h: string): string => h.trim().toLowerCase().replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/[^\p{L}\p{N}\s_-]/gu, "").replace(/\s/g, "-");
function anchors(abs: string): Set<string> {
  const text = readFileSync(abs, "utf8");
  if (abs.endsWith(".html")) return new Set([...text.matchAll(/\s(?:id|name)="([^"]+)"/g)].map((m) => m[1]!));
  const seen = new Map<string, number>();
  const out = new Set<string>();
  for (const m of text.replace(/^\s*```[\s\S]*?^\s*```/gm, "").matchAll(/^#{1,6} (.+)$/gm)) {
    const s = slug(m[1]!);
    const n = seen.get(s) ?? 0;
    out.add(n ? `${s}-${n}` : s);
    seen.set(s, n + 1);
  }
  return out;
}
const OWN_REPO = /^https:\/\/github\.com\/sca-bench\/sca-benchmark\/(?:blob|tree)\/main\/([^#?]+)(?:#(.*))?$/;

export function links(): LinkReport {
  const report: LinkReport = { checked: 0, broken: [] };
  const files = [...new Set([
    ...[".", "docs", ".github/ISSUE_TEMPLATE"].flatMap((d) => listDir(d, /\.md$/)).filter((f) => f !== "CLAUDE.md"),
    ...listDir("fixtures", /./).map((d) => `${d}/README.md`).filter((f) => existsSync(path.join(ROOT, f))),
    ...MD_FILES, ...SITE_PAGES,
  ])];
  for (const file of files) {
    const raw = read(file);
    const text = file.endsWith(".md") ? raw.replace(/^\s*```[\s\S]*?^\s*```/gm, "").replace(/`[^`\n]*`/g, "") : raw.replace(/<(style|script)[\s\S]*?<\/\1>/g, "");
    const targets = file.endsWith(".md")
      ? [...text.matchAll(/\]\(([^)\s]+)\)|<(https?:[^>]+)>|(?:src|href)="([^"]+)"|(?<![(<"])(https?:\/\/[^\s)>"']+?)(?=[.,]?(?:\s|$))/g)].map((m) => (m[1] ?? m[2] ?? m[3] ?? m[4])!)
      : [...text.matchAll(/(?:href|src)="([^"]*)"/g)].map((m) => m[1]!.replace(/&amp;/g, "&"));
    for (const t of targets) {
      const own = OWN_REPO.exec(t);
      if (/^(https?:|mailto:|data:)/.test(t) && !own) continue;
      report.checked++;
      const [rel, hash] = own ? [own[1]!, own[2]] : (t.split("#") as [string, string?]);
      const abs = own ? path.join(ROOT, rel) : rel ? path.resolve(ROOT, path.dirname(file), rel) : path.join(ROOT, file);
      if (!existsSync(abs)) { report.broken.push(`${file}: ${t} (파일 없음)`); continue; }
      if (hash && statSync(abs).isFile() && !anchors(abs).has(decodeURIComponent(hash))) report.broken.push(`${file}: ${t} (앵커 없음)`);
    }
  }
  return report;
}

// 예외 목록
/**
 * 불일치를 받아들이는 항목. 문장 조각(contains)과 지금의 실제값(expectActual)까지 맞아야 덮는다. 문서의 값이나 결과가 바뀌면
 * 덮지 못하고 테스트가 실패한다. 예외는 인용한 다른 연구의 도구 판(cited)뿐이다. 그 판은 우리 결과와 무관한 출처의 사실이라
 * 실제값(tools.lock) 대신 claims 와 문장 조각으로만 묶는다.
 */
export interface DocException { file: string; kind: string; claim?: string; claims?: string[]; contains: string; expectActual?: string; cited?: boolean; reason: string }
const matches = (e: DocException, c: Claim): boolean =>
  e.file === c.file && e.kind === c.kind && c.text.includes(e.contains) &&
  (e.cited ? e.claims!.includes(c.claim) : e.claim === c.claim && e.expectActual === c.actual);
/** 예외 항목의 형식 문제. 빈 배열이어야 한다. */
export function invalidExceptions(exceptions: DocException[]): DocException[] {
  return exceptions.filter((e) => !e.reason || !e.contains ||
    (e.cited ? !(e.kind === "tool-version" && e.file.startsWith("docs/related-work") && e.claims?.length) : !(e.claim && e.expectActual)));
}
/** 불일치 주장에서 예외를 뺀 나머지와, 쓰이지 않는 낡은 예외(cited 는 claims 하나라도 안 쓰이면)를 함께 돌려준다. */
export function applyExceptions(claims: Claim[], exceptions: DocException[]): { open: Claim[]; unused: DocException[] } {
  const bad = claims.filter((c) => c.verdict === "mismatch");
  const used = (e: DocException): boolean => (e.cited ? e.claims!.every((v) => bad.some((c) => c.claim === v && matches(e, c))) : bad.some((c) => matches(e, c)));
  return { open: bad.filter((c) => !exceptions.some((e) => matches(e, c))), unused: exceptions.filter((e) => !used(e)) };
}
