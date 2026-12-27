// raw 재채점 핵심 — 보존된 raw 출력을 어댑터 parseRaw 로 복원해 expected 와 대조한다.
// CLI(score 명령)와 테스트(골든 재채점 회귀)가 이 한 함수를 공유한다. 필터 규칙(tools 한정,
// optIn, axes)이 두 곳에 복제되면 드리프트로 채점이 갈리므로 여기 한 곳에만 둔다.
import os from "node:os";
import { createHash } from "node:crypto";
import { readFile, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Diagnostics, Expected, Score, ToolOutput } from "../core/schema.js";
import type { Adapter } from "../adapters/types.js";
import { scoreAll } from "../core/score.js";
import type { ScoringRules } from "../core/scoring-rules.js";
import { mergeDiagnostics, publicDiagnostics, sanitizeDiagnostics } from "../adapters/diagnostics.js";
import { logger } from "../core/log.js";

export interface OutRow {
  tool: string;
  toolVersion: string;
  fixture: string;
  grade: ToolOutput["grade"];
  durationMs: number;
  error?: string;
  // 입력 미지원이 아닌 오류가 재실행에서도 났다(실행 오류 규칙). 이런 칸은 0 으로 채점해 평균에 넣는다.
  errorPersistent?: boolean;
  // 검출 요약: 발견 컴포넌트 수와 직접/전이/미상, 발견 취약점 수.
  components?: number;
  direct?: number;
  transitive?: number;
  unknownScope?: number;
  vulnerabilities?: number;
  // 실행 프로필과 결과에 영향을 준 실행 조건(ToolOutput 에서 그대로 옮긴다, 없으면 생략).
  profile?: ToolOutput["profile"];
  settings?: ToolOutput["settings"];
  // 실행 진단. 메모리에서만 행에 붙어 있고, 파일에는 outputs.json 이 아니라 diagnostics.json 에 쓴다.
  diagnostics?: Diagnostics;
}

// 결과 파일의 행 순서. 재채점, 전체 측정, 병합이 같은 순서로 써야 값이 같을 때 파일도 같다.
// 로캘에 좌우되지 않게 코드 값으로 비교한다.
const byCode = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function sortScores<T extends { fixture: string; tool: string; axis: string }>(rows: T[]): T[] {
  return [...rows].sort((a, b) => byCode(a.fixture, b.fixture) || byCode(a.tool, b.tool) || byCode(a.axis, b.axis));
}

export function sortOutputs<T extends { fixture: string; tool: string }>(rows: T[]): T[] {
  return [...rows].sort((a, b) => byCode(a.fixture, b.fixture) || byCode(a.tool, b.tool));
}

export type DiagnosticsRow = Pick<OutRow, "tool" | "fixture"> & { diagnostics: Diagnostics };

/** outputs.json 에 쓸 행(진단 제외). 게시 전 점검이 outputs.json 의 해시를 고정하므로 진단은 섞지 않는다. */
export function withoutDiagnostics(rows: OutRow[]): OutRow[] {
  return rows.map(({ diagnostics: _diagnostics, ...row }) => row);
}

/** scope 가 public 이면 공개해도 되는 값만 남긴다(publicDiagnostics). */
export function diagnosticsRows(rows: Pick<OutRow, "tool" | "fixture" | "diagnostics">[], scope: "public" | "private" = "public"): DiagnosticsRow[] {
  return rows
    .flatMap((r) => {
      const diagnostics = r.diagnostics && (scope === "public" ? publicDiagnostics(r.diagnostics) : r.diagnostics);
      return diagnostics ? [{ tool: r.tool, fixture: r.fixture, diagnostics }] : [];
    })
    .sort((a, b) => a.fixture.localeCompare(b.fixture) || a.tool.localeCompare(b.tool));
}

/** 공개 진단 파일에 표준 오류 원문 키가 있는가. 공개 동기화(sync-public)가 이 경우 실패한다. */
export function hasStderrTail(text: string): boolean {
  return /"stderrTail"\s*:/.test(text);
}

export function attachDiagnostics<T extends { tool: string; fixture: string }>(rows: T[], diagnostics: DiagnosticsRow[]): (T & { diagnostics?: Diagnostics })[] {
  const byKey = new Map(diagnostics.map((d) => [`${d.tool}|${d.fixture}`, d.diagnostics]));
  return rows.map((r) => {
    const d = byKey.get(`${r.tool}|${r.fixture}`);
    return d ? { ...r, diagnostics: d } : r;
  });
}

/** 진단 파일을 읽는다. 진단은 채점과 무관하므로, 읽지 못하거나 형식이 틀리면 경고하고 비운다(던지지 않는다). */
export async function readDiagnostics(file: string): Promise<DiagnosticsRow[]> {
  try {
    const rows: unknown = JSON.parse(await readFile(file, "utf8"));
    if (!Array.isArray(rows)) throw new Error("배열이 아니다");
    return (rows as (Partial<DiagnosticsRow> | null)[]).flatMap((r) => {
      const diagnostics = sanitizeDiagnostics(r?.diagnostics);
      return r && typeof r.tool === "string" && typeof r.fixture === "string" && diagnostics ? [{ tool: r.tool, fixture: r.fixture, diagnostics }] : [];
    });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") logger.warn(`진단 파일을 읽지 못해 진단을 비운다. 실행 진단은 다시 실행해야 복원된다(${file}: ${(e as Error).message})`);
    return [];
  }
}

/** 점수와 검출 요약을 읽고 진단을 붙인다. 점수 파일을 읽지 못하면 빈 결과다. 진단 파일의 문제는 점수에 영향이 없다. */
export async function loadResults(dir: string, scoresFile = "scores.json", outputsFile = "outputs.json"): Promise<{ scores: Score[]; outputs: OutRow[] }> {
  let scores: Score[];
  let outputs: OutRow[];
  try {
    scores = JSON.parse(await readFile(path.join(dir, scoresFile), "utf8")) as Score[];
    outputs = JSON.parse(await readFile(path.join(dir, outputsFile), "utf8")) as OutRow[];
  } catch {
    return { scores: [], outputs: [] };
  }
  return { scores, outputs: attachDiagnostics(outputs, await readDiagnostics(path.join(dir, outputsFile.replace("outputs", "diagnostics")))) };
}

/**
 * 재채점과 병합의 기준이 되는 이전 결과를 고른다. 공개 도구의 행은 공개 결과에서, 나머지(비공개 도구)는 비공개 결과에서 가져온다.
 * 공식 측정은 CI 에서 돌고 results/public 에만 합쳐지므로(scripts/merge-tool-results.ts), 기기에 남은 results/private 의
 * 공개 도구 행은 지난 회차 것일 수 있다. 그것을 기준으로 삼으면 옛 버전이나 unknown 이 scores.json 에 적힌다(2026-12 회차 9행).
 * 실행 진단은 비공개 쪽이 더 자세하므로, 같은 실행의 행이면 비공개 진단을 쓴다.
 */
export function mergePrevResults(
  pub: { scores: Score[]; outputs: OutRow[] },
  priv: { scores: Score[]; outputs: OutRow[] },
): { scores: Score[]; outputs: OutRow[] } {
  const pubTools = new Set([...pub.outputs, ...pub.scores].map((r) => r.tool));
  const privOut = new Map(priv.outputs.map((o) => [`${o.tool}|${o.fixture}`, o]));
  const outputs = pub.outputs.map((o) => {
    const p = privOut.get(`${o.tool}|${o.fixture}`);
    const sameRun = p !== undefined && p.toolVersion === o.toolVersion && p.durationMs === o.durationMs;
    return sameRun && p.diagnostics ? { ...o, diagnostics: p.diagnostics } : o;
  });
  return {
    scores: [...priv.scores.filter((s) => !pubTools.has(s.tool)), ...pub.scores],
    outputs: [...priv.outputs.filter((o) => !pubTools.has(o.tool)), ...outputs],
  };
}

/**
 * 원시 출력의 해시. 공개 저장소로 옮길 때 홈 경로만 ~ 로 바뀌므로(scripts/sync-public.ts) 그 차이는 무시한다.
 */
export function rawHash(content: string): string {
  return createHash("sha256").update(content.replace(/(?:\/Users|\/home)\/[^/"\n]+\//g, "~/")).digest("hex");
}

/** run 의 진단에 원시 출력 해시를 적는다. */
export async function stampRawHash(out: ToolOutput): Promise<void> {
  if (!out.diagnostics || !out.rawPath) return;
  const content = await readFile(out.rawPath, "utf8").catch(() => undefined);
  if (content !== undefined) out.diagnostics.rawSha256 = rawHash(content);
}

/** 진단을 쓴다. 남길 것이 없으면 옛 파일을 지운다. */
export async function writeDiagnostics(file: string, rows: Pick<OutRow, "tool" | "fixture" | "diagnostics">[], scope: "public" | "private" = "public"): Promise<void> {
  const d = diagnosticsRows(rows, scope);
  if (d.length) await writeFile(file, JSON.stringify(d, null, 2));
  else await rm(file, { force: true });
}

/** ToolOutput 을 검출 요약 행(OutRow)으로 만든다. run 과 score 가 공유한다. */
/** 문자열 안의 홈 디렉토리 경로를 ~ 로 바꾼다. */
export function redactHome(s: string, home = os.homedir()): string {
  return home && home !== "/" ? s.split(home).join("~") : s;
}

export function toOutRow(out: ToolOutput): OutRow {
  return {
    tool: out.tool, toolVersion: out.toolVersion, fixture: out.fixture, grade: out.grade,
    // 오류 메시지에는 도구 경로가 들어가 측정 기기의 홈 경로(계정 이름)가 공개 결과에 남는다. ~ 로 바꾼다.
    durationMs: out.durationMs, error: out.error && redactHome(out.error),
    components: out.components.length,
    direct: out.components.filter((c) => c.scope === "direct").length,
    transitive: out.components.filter((c) => c.scope === "transitive").length,
    unknownScope: out.components.filter((c) => c.scope === "unknown").length,
    vulnerabilities: out.vulnerabilities.length,
    ...(out.profile ? { profile: out.profile } : {}),
    ...(out.settings && Object.keys(out.settings).length ? { settings: out.settings } : {}),
    ...(out.diagnostics ? { diagnostics: out.diagnostics } : {}),
  };
}

export function stripAnsi(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\x1b\[[0-9;]*m/g, "").trim();
}

/** expected 의 tools 한정에 어긋나는 이전 결과를 병합에서 걸러낸다. tools 한정이 나중에 생긴
 * fixture 에 과거 실행의 점수가 유령으로 남는 것을 청소한다. 전달된 expecteds 에 있는 fixture 만
 * 대상이므로(run 병합은 이번에 로드된 것만, score 는 전체) 정당한 점수는 지워지지 않는다. */
export function dropToolLimited<T extends { tool: string; fixture: string }>(rows: T[], expecteds: Expected[]): T[] {
  const limited = new Map(expecteds.filter((e) => e.tools).map((e) => [e.fixture, new Set(e.tools)] as const));
  return rows.filter((r) => !limited.has(r.fixture) || limited.get(r.fixture)!.has(r.tool));
}

/** 공개 결과 필터. 재현 가능 등급(grade 1)이고 private 도구가 아닌 것, 그리고 공개 쪽에 보관된 자체 보고 제출
 * (grade 3, 도구 이름 <tool>@self-reported, runner/submission.ts)만 results/public 에 쓴다.
 * 공개/비공개 분리는 전적으로 이 함수에 의존한다(tests/public-leak.test.ts 가 결과물을 검사). */
export function isPub(grade: number, tool: string, privTools: Set<string>, publicSubmissions: Set<string> = new Set()): boolean {
  // 제출 키(<tool>@self-reported)는 grade 3 일 때만, 공개 쪽 제출일 때만 통과한다.
  if (grade === 3 || tool.endsWith("@self-reported")) return grade === 3 && publicSubmissions.has(tool);
  return grade === 1 && !privTools.has(tool);
}

/** 일시 오류 셀 수 — 오류가 기록됐는데 점수 행이 없는 (도구, fixture). 리더보드가 ⚠ 로 그리는 셀과 같은 기준이다.
 * 미지원(입력 형식을 못 다룸)은 0점 행이 있으므로 세지 않는다. */
export function countTransientErrors(scores: Pick<Score, "tool" | "fixture">[], outputs: Pick<OutRow, "tool" | "fixture" | "error" | "errorPersistent">[]): number {
  const scored = new Set(scores.map((s) => `${s.tool}|${s.fixture}`));
  return new Set(outputs.filter((o) => o.error && !o.errorPersistent && !scored.has(`${o.tool}|${o.fixture}`)).map((o) => `${o.tool}|${o.fixture}`)).size;
}

/** 입력 형식을 다루지 못해 스캔이 성립하지 않은 오류(미지원). 일시 오류와 달리 0점으로 채점한다. */
export function isUnsupportedInputError(msg: string): boolean {
  return /no package sources|could not determine extractor|unsupported|not supported/i.test(msg);
}

export interface RescoreOptions {
  /** 이 fixture 만 재채점한다. */
  fixture?: string;
  /** 건너뛸 fixture 집합(비공개 검증 fixture 를 본 채점에서 제외). */
  skipFixtures?: Set<string>;
  /** 이전 점수 — 0 하락 경고 비교용. */
  prevScores?: Score[];
  /** 이전 출력 행 — raw 에 없는 실행 메타(toolVersion, durationMs) 보존용. */
  prevOutputs?: OutRow[];
  /** 건별 성공 로그를 끈다(테스트용). 경고는 항상 남긴다. */
  quiet?: boolean;
  /** 채점 규칙 옵션. 없으면 현행 규칙이다. */
  rules?: ScoringRules;
}

export interface RescoreOutcome {
  scores: Score[];
  outputs: OutRow[];
  rescored: number;
  /** 이전에 0 이 아니던 점수가 0 으로 떨어진 건수(구형 raw 회귀 신호). */
  zeroDrops: number;
}

/** rawDirs 의 *.rawbom.json 을 순회해 재채점한다. run 과 같은 필터(tools 한정, optIn, axes)를 적용한다. */
export async function rescoreRawDirs(
  rawDirs: string[],
  expecteds: Expected[],
  adapters: Adapter[],
  opts: RescoreOptions = {},
): Promise<RescoreOutcome> {
  const expByFixture = new Map(expecteds.map((e) => [e.fixture, e]));
  const byTool = new Map(adapters.map((a) => [a.tool, a]));
  const prevOut = new Map((opts.prevOutputs ?? []).map((o) => [`${o.tool}|${o.fixture}`, o]));
  const prevScore = new Map((opts.prevScores ?? []).map((s) => [`${s.tool}|${s.fixture}|${s.axis}`, s]));
  const info = (m: string): void => { if (!opts.quiet) logger.info(m); };

  const allScores: Score[] = [];
  const allOutputs: OutRow[] = [];
  let rescored = 0;
  let zeroDrops = 0;

  for (const dir of rawDirs) {
    let files: string[];
    try {
      files = (await readdir(dir)).filter((f) => f.endsWith(".rawbom.json"));
    } catch {
      continue; // raw 디렉토리 없음(예: 공개 환경의 private)
    }
    for (const f of files) {
      const stem = f.slice(0, -".rawbom.json".length);
      const sep = stem.indexOf("__"); // fixture 이름에 '-' 가 있으니 '__' 구분자로 나눈다.
      if (sep < 0) continue;
      const fx = stem.slice(0, sep);
      const tool = stem.slice(sep + 2);
      if (opts.fixture && fx !== opts.fixture) continue;
      if (opts.skipFixtures?.has(fx)) continue; // 비공개 검증 raw 는 본 채점 대상이 아니다(scab score --holdout 으로)
      const exp = expByFixture.get(fx);
      if (!exp) {
        logger.warn(`  - ${fx} / ${tool}: 정답 데이터 없음(건너뜀)`);
        continue;
      }
      // fixture 가 도구를 한정하면(예: 라이선스 fixture) 그 외 도구의 stale raw 는 채점하지 않는다(run 과 동일).
      if (exp.tools && !exp.tools.includes(tool)) continue;
      const ad = byTool.get(tool);
      if (!ad) {
        logger.warn(`  - ${fx} / ${tool}: 어댑터 없음(건너뜀)`);
        continue;
      }
      // 전문 도구(optIn)는 fixture 가 tools 로 명시한 경우에만 채점한다(run 과 동일). 명시 안 한 fixture 의
      // stale raw(예: py-pinned__scancode)가 끼어 점수를 오염시키지 않게 한다.
      if (ad.optIn && !exp.tools?.includes(tool)) continue;
      let out: ToolOutput;
      let hash: string;
      try {
        const content = await readFile(path.join(dir, f), "utf8");
        out = ad.parseRaw(content, fx);
        hash = rawHash(content);
      } catch (e) {
        logger.warn(`  ✗ ${fx} / ${tool}: raw 파싱 실패 ${stripAnsi((e as Error).message)}`);
        continue;
      }
      // parseRaw 가 오류로 판정한 raw(네트워크 실패 보고서 등)는 채점하지 않는다. run 도 이런 raw 는 남기지 않는다.
      if (out.error) {
        logger.warn(`  ✗ ${fx} / ${tool}: raw 가 실행 오류를 담고 있어 재채점하지 않는다(${stripAnsi(out.error)})`);
        continue;
      }
      // raw 에 없는 실행 메타는 이전 결과에서 보존한다.
      const po = prevOut.get(`${tool}|${fx}`);
      out.rawPath = path.join(dir, f);
      if (po) {
        out.toolVersion = po.toolVersion;
        out.durationMs = po.durationMs;
        // 실행 프로필과 실행 조건도 raw 에 없으므로 보존한다(재채점이 지우지 않게).
        if (po.profile) out.profile = po.profile;
        if (po.settings) out.settings = po.settings;
        // 실행 진단은 그 실행이 만든 raw 에만 해당한다. raw 가 바뀌었으면 옛 실행의 오류를 버린다.
        if (po.diagnostics?.rawSha256 === hash) out.diagnostics = mergeDiagnostics(out.diagnostics, po.diagnostics);
      }
      // 재채점은 parseRaw 복원 결과를 그대로 신뢰한다(모든 어댑터가 run 과 parseRaw 를 공유하고,
      // bomlens 도 합본 raw 로 복원 가능). 이전의 "빈 산출물 평가 항목은 기존 점수 보존" 안전장치는
      // 정당한 빈 출력(도구가 실제 0건)까지 옛 점수로 고착시켜, expected 나 채점 로직 변경이
      // 그 셀에 영원히 반영되지 않았다(채점 감사에서 stale 2건 실측). 대신 0 이 아니던 점수가
      // 0 으로 떨어지면 경고를 남겨 구형 raw 회귀를 눈에 띄게 한다.
      const scores = scoreAll(exp, out, ad.produces, opts.rules).filter((s) => !exp.axes || exp.axes.includes(s.axis));
      const found = (m: Record<string, number>): boolean =>
        (m.recall ?? 0) > 0 || (m.f1 ?? 0) > 0 || (m.licenseMatchRate ?? 0) > 0;
      for (const s of scores) {
        const prevS = prevScore.get(`${tool}|${fx}|${s.axis}`);
        if (prevS && found(prevS.metrics) && !found(s.metrics)) {
          zeroDrops++;
          logger.warn(`  ! ${fx} / ${tool} [${s.axis}] 재채점이 0 으로 하락(이전 ${JSON.stringify(prevS.metrics)}) — raw 복원 확인 필요`);
        }
        allScores.push(s);
        const m = Object.entries(s.metrics).map(([k, v]) => `${k}=${v}`).join(" ");
        info(`  ✓ ${fx} / ${tool} [${s.axis}] ${m}`);
      }
      allOutputs.push(toOutRow(out));
      rescored++;
    }
  }

  return { scores: allScores, outputs: allOutputs, rescored, zeroDrops };
}
