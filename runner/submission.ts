// 자체 보고(grade 3) 제출 경로. 벤더가 자기 도구를 공개 fixture 에 직접 돌려 원시 출력(raw)과 매니페스트를
// 제출하면, 벤치마크 코드가 그 raw 를 일반 형식(CycloneDX JSON, SPDX 2.x JSON) 파서로 읽어 채점한다.
// 점수는 언제나 벤치마크 코드가 계산한다(벤더가 계산한 점수는 받지 않는다).
//
// 제출 디렉토리:  <dir>/submission.json(매니페스트) + 매니페스트 raws[].file 이 가리키는 fixture 별 raw 파일
// 보관 위치:      results/<public|private>/submissions/<tool>/<round>/<가져온 시각>/ (이전 제출도 지우지 않는다)
// 점수 행의 도구 이름은 "<tool>@self-reported" 다. 같은 이름의 재현 가능(grade 1) 행과 키가 겹치지 않아,
// 제출이 우리가 직접 측정한 행을 덮어쓸 수 없다.
//
// 이 파일은 공개 저장소에 들어간다. 특정 도구 이름이나 특성을 적지 않는다.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { cp, mkdir, readFile, readdir, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Axis, Expected, NormalizedComponent, Score, ToolOutput } from "../core/schema.js";
import type { InputKind } from "../adapters/types.js";
import { parseCycloneDX, type ParsedSbom } from "../core/cyclonedx.js";
import { isSpdxJson, parseSpdx } from "../core/spdx.js";
import { scoreAll, expectedAxes } from "../core/score.js";
import { logger } from "../core/log.js";
import { toOutRow, isPub, withoutDiagnostics, sortScores, sortOutputs, type OutRow } from "./rescore.js";
import { ensureGitSource, archiveUrl } from "./fetch-source.js";

export const SELF_REPORTED_SUFFIX = "@self-reported";
export const MANIFEST_FILE = "submission.json";
/** 제출이 채점받을 수 있는 평가 항목. 도달성은 취약점 평가 항목에서 따라온다(CycloneDX 의 analysis.state). */
export const SUBMISSION_AXES: readonly Axis[] = ["component", "license", "vulnerability", "aibom"];
export const SUBMISSION_KINDS: readonly InputKind[] = ["source", "binary", "firmware", "image"];
export type SubmissionFormat = "cyclonedx-json" | "spdx-json";

export const submissionKey = (tool: string): string => `${tool}${SELF_REPORTED_SUFFIX}`;

/**
 * 회차의 fixture 집합: 재현 가능 도구로 이번 회차에 측정한 fixture(결과의 도구 행이 있는 것). 정답만 추가하고 아직 측정하지
 * 않은 fixture 는 다음 회차 몫이라, 제출 대상에서도 빼고 빠졌다고 0 점을 주지도 않는다.
 */
export function roundExpecteds<T extends { tool: string; fixture: string }>(expecteds: Expected[], rows: T[]): Expected[] {
  const measured = new Set(rows.filter((r) => !isSubmissionKey(r.tool)).map((r) => r.fixture));
  return measured.size ? expecteds.filter((e) => measured.has(e.fixture)) : expecteds;
}
export const isSubmissionKey = (tool: string): boolean => tool.endsWith(SELF_REPORTED_SUFFIX);
export const submissionToolName = (key: string): string => (isSubmissionKey(key) ? key.slice(0, -SELF_REPORTED_SUFFIX.length) : key);

export interface SubmissionRaw {
  fixture: string;
  file: string; // 제출 디렉토리 기준 상대 경로
  sha256: string;
  format?: SubmissionFormat;
}

export interface SubmissionManifest {
  schema: 1;
  tool: string;
  version: string;
  round: string; // YYYY-MM
  runDate: string; // YYYY-MM-DD
  environment: string;
  settings: string;
  singleConfiguration: boolean;
  axes: Axis[];
  inputKinds: InputKind[];
  vulnDbDate?: string;
  contact: string;
  homepage?: string;
  reproduction?: string;
  publicationConsent: boolean;
  raws: SubmissionRaw[];
  importedAt?: string; // 운영자가 가져온 시각(import 가 채운다)
}

export interface Problem {
  level: "error" | "warning";
  fixture?: string;
  message: string;
}

export interface ParsedRaw {
  format: SubmissionFormat;
  sbom: ParsedSbom;
  fileLicenses: string[];
}

export interface LoadedSubmission {
  dir: string;
  manifest: SubmissionManifest;
  parsed: Map<string, ParsedRaw>;
  problems: Problem[];
}

/** 제출 검사 문맥: 회차, 동결일, 공개 fixture 정답. */
export interface SubmissionContext {
  expecteds: Expected[];
  round?: string; // 지정하면 매니페스트 회차가 같아야 한다
  dbSnapshot?: string; // 회차 DB 동결일. 지정하면 실행일을 점검한다
  submissionsClosed?: string; // 다음 회차 측정을 시작해 이 회차의 제출을 마감한 날. 없으면 제출을 받는 중이다
  allowLate?: boolean;
  today?: string;
}

export const DATE = /^\d{4}-\d{2}-\d{2}$/;
export const TOOL_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const sha256 = (b: Buffer | string): string => createHash("sha256").update(b).digest("hex");
const days = (a: string, b: string): number => Math.round((Date.parse(`${a}T00:00:00Z`) - Date.parse(`${b}T00:00:00Z`)) / 86_400_000);
export const VAGUE_VERSION = /^(latest|unknown|dev)$/i;
const str = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0;

/** 매니페스트 필드를 검사한다. 고칠 수 있게 무엇이 왜 틀렸는지 적는다. */
export function validateManifest(m: unknown, ctx: SubmissionContext): Problem[] {
  const p: Problem[] = [];
  const err = (message: string): void => void p.push({ level: "error", message });
  const warn = (message: string): void => void p.push({ level: "warning", message });
  if (typeof m !== "object" || m === null || Array.isArray(m)) return [{ level: "error", message: `${MANIFEST_FILE} is not a JSON object` }];
  const x = m as Record<string, unknown>;
  if (x.schema !== 1) err("schema must be 1");
  if (!str(x.tool) || !TOOL_NAME.test(x.tool)) err("tool must be a lowercase name (a-z, 0-9, '.', '_', '-'), for example \"example-scanner\"");
  if (!str(x.version) || VAGUE_VERSION.test(x.version.trim())) err("version must be the exact tool version (not latest, unknown or dev)");
  if (!str(x.round) || !/^\d{4}-\d{2}$/.test(x.round)) err("round must be YYYY-MM");
  else if (ctx.round && x.round !== ctx.round) err(`round ${x.round} is not the current round ${ctx.round}. Run the current round's inputs (submission inputs) and set round to ${ctx.round}`);
  if (!str(x.runDate) || !DATE.test(x.runDate)) err("runDate must be YYYY-MM-DD");
  else {
    const today = ctx.today ?? new Date().toISOString().slice(0, 10);
    // UTC 날짜보다 앞선 지역(한국 등)의 오늘이 미래로 거절되지 않게 하루를 봐 준다.
    const latest = new Date(Date.parse(`${today}T00:00:00Z`) + 86_400_000).toISOString().slice(0, 10);
    if (x.runDate > latest) err(`runDate ${x.runDate} is in the future`);
    if (ctx.dbSnapshot && x.runDate < ctx.dbSnapshot) err(`runDate ${x.runDate} is before the round's vulnerability database freeze ${ctx.dbSnapshot}. Run on the round's inputs after the freeze`);
    if (ctx.submissionsClosed && today >= ctx.submissionsClosed) (ctx.allowLate ? warn : err)(`submissions for round ${String(x.round)} closed on ${ctx.submissionsClosed}, when the measurement of the next round started. Submit to the next round`);
  }
  if (!str(x.environment)) err("environment must summarize the run environment (OS, architecture, runtimes the tool needs)");
  if (!str(x.settings)) err("settings must give the exact command line or configuration used (one per input kind)");
  if (x.singleConfiguration !== true) err("singleConfiguration must be true: confirm you used one configuration for all fixtures of an input kind (per-fixture tuning is not accepted), then set singleConfiguration to true");
  if (!Array.isArray(x.axes) || x.axes.length === 0 || !x.axes.every((a) => (SUBMISSION_AXES as readonly unknown[]).includes(a))) {
    err(`axes must be a non-empty subset of ${SUBMISSION_AXES.join(", ")}`);
  }
  if (!Array.isArray(x.inputKinds) || x.inputKinds.length === 0 || !x.inputKinds.every((k) => (SUBMISSION_KINDS as readonly unknown[]).includes(k))) {
    err(`inputKinds must be a non-empty subset of ${SUBMISSION_KINDS.join(", ")} (the input kinds the tool supports; missing fixtures of these kinds score 0)`);
  }
  if (Array.isArray(x.axes) && x.axes.includes("vulnerability")) {
    if (!str(x.vulnDbDate) || !DATE.test(x.vulnDbDate)) err("vulnDbDate (YYYY-MM-DD) is required when axes includes vulnerability");
  } else if (x.vulnDbDate !== undefined && !(str(x.vulnDbDate) && DATE.test(x.vulnDbDate))) err("vulnDbDate must be YYYY-MM-DD");
  if (!str(x.contact)) err("contact must name a person or team and how to reach them (e-mail or GitHub account)");
  if (x.homepage !== undefined && !(str(x.homepage) && /^https?:\/\//.test(x.homepage))) err("homepage must be an http(s) URL");
  if (x.publicationConsent !== true) err("publicationConsent must be true: confirm that the scores, manifest and raw outputs may be published and that you have the right to allow it, then set publicationConsent to true");
  if (!Array.isArray(x.raws) || x.raws.length === 0) {
    err("raws must list one raw output per fixture");
    return p;
  }
  const fixtures = new Set(ctx.expecteds.map((e) => e.fixture));
  const seen = new Set<string>();
  for (const [i, r] of (x.raws as unknown[]).entries()) {
    const rr = (r ?? {}) as Record<string, unknown>;
    const where = `raws[${i}]`;
    if (!str(rr.fixture)) { err(`${where}.fixture is missing`); continue; }
    if (!fixtures.has(rr.fixture)) p.push({ level: "error", fixture: rr.fixture, message: `${where}: ${rr.fixture} is not a public fixture of this round (see submission inputs)` });
    if (seen.has(rr.fixture)) p.push({ level: "error", fixture: rr.fixture, message: `${where}: more than one raw for ${rr.fixture}` });
    seen.add(rr.fixture);
    if (!str(rr.file) || path.isAbsolute(rr.file) || rr.file.split(/[\\/]/).includes("..")) p.push({ level: "error", fixture: rr.fixture, message: `${where}.file must be a relative path inside the submission directory` });
    if (!str(rr.sha256) || !/^[0-9a-f]{64}$/.test(rr.sha256)) p.push({ level: "error", fixture: rr.fixture, message: `${where}.sha256 must be 64 lowercase hex characters (run: submission hash <dir>)` });
    if (rr.format !== undefined && rr.format !== "cyclonedx-json" && rr.format !== "spdx-json") p.push({ level: "error", fixture: rr.fixture, message: `${where}.format must be cyclonedx-json or spdx-json` });
  }
  return p;
}

interface CdxVulnLike { id?: string; analysis?: { state?: string } }
interface CdxCompLike { type?: string; licenses?: { license?: { id?: string; name?: string }; expression?: string }[] }

/** raw 하나를 형식에 따라 파싱한다. CycloneDX JSON 과 SPDX 2.x JSON 만 받는다. */
export function parseSubmissionRaw(content: string): ParsedRaw {
  let doc: unknown;
  try {
    doc = JSON.parse(content);
  } catch (e) {
    throw new Error(`not valid JSON (${(e as Error).message})`);
  }
  const d = doc as { bomFormat?: string; components?: CdxCompLike[]; vulnerabilities?: CdxVulnLike[] };
  if (d && d.bomFormat === "CycloneDX") {
    const sbom = parseCycloneDX(doc);
    // VEX 판정: analysis.state 가 not_affected 면 "보고는 하되 영향 없음"으로 본다(도달성 평가 항목).
    const states = (d.vulnerabilities ?? []).filter((v) => v.id).map((v) => v.analysis?.state);
    sbom.vulnerabilities.forEach((v, i) => { if (states[i] === "not_affected") v.reachable = false; });
    // 파일 항목(type: file)의 라이선스는 파일 단위 라이선스 검증 대상에서 쓴다(파서는 파일 항목을 컴포넌트에서 뺀다).
    const fileLicenses = new Set<string>();
    for (const c of d.components ?? []) {
      if (c.type !== "file") continue;
      for (const l of c.licenses ?? []) {
        const v = l.expression ?? l.license?.id ?? l.license?.name;
        if (v) fileLicenses.add(v.trim());
      }
    }
    return { format: "cyclonedx-json", sbom, fileLicenses: [...fileLicenses] };
  }
  if (isSpdxJson(doc)) {
    const s = parseSpdx(doc);
    return { format: "spdx-json", sbom: { components: s.components, vulnerabilities: [], models: [] }, fileLicenses: s.fileLicenses };
  }
  throw new Error("unrecognized format: expected CycloneDX JSON (bomFormat CycloneDX) or SPDX 2.x JSON (spdxVersion SPDX-2.x)");
}

/** 이 제출에서 raw 가 없으면 0 점으로 셀 fixture 인가. 선언한 입력 종류이고, 도구를 한정하지 않은 fixture 만 해당한다. */
function countsWhenMissing(m: SubmissionManifest, e: Expected): boolean {
  if (!m.inputKinds.includes(e.input.kind as InputKind)) return false;
  // 도구를 한정한 fixture(파일 단위 라이선스, 도달성, AI 모델 파일 등 전문 도구용)는 제출했을 때만 채점한다.
  if (e.tools) return false;
  return expectedAxes(e).some((a) => m.axes.includes(a) && (!e.axes || e.axes.includes(a)));
}

/** 제출 디렉토리를 읽고 검사한다. 오류가 있어도 가능한 데까지 파싱해 문제 목록을 모두 돌려준다. */
export async function loadSubmission(dir: string, ctx: SubmissionContext): Promise<LoadedSubmission> {
  const problems: Problem[] = [];
  const parsed = new Map<string, ParsedRaw>();
  let raw: unknown;
  try {
    raw = JSON.parse(await readFile(path.join(dir, MANIFEST_FILE), "utf8"));
  } catch (e) {
    problems.push({ level: "error", message: `cannot read ${MANIFEST_FILE}: ${(e as Error).message}` });
    return { dir, manifest: {} as SubmissionManifest, parsed, problems };
  }
  problems.push(...validateManifest(raw, ctx));
  const m = raw as SubmissionManifest;
  const byFixture = new Map(ctx.expecteds.map((e) => [e.fixture, e]));
  for (const r of Array.isArray(m.raws) ? m.raws : []) {
    if (!str(r?.fixture) || !str(r?.file) || path.isAbsolute(r.file) || r.file.split(/[\\/]/).includes("..")) continue;
    const file = path.join(dir, r.file);
    let buf: Buffer;
    try {
      buf = await readFile(file);
    } catch {
      problems.push({ level: "error", fixture: r.fixture, message: `raw file not found: ${r.file}` });
      continue;
    }
    const got = sha256(buf);
    if (str(r.sha256) && got !== r.sha256) problems.push({ level: "error", fixture: r.fixture, message: `sha256 mismatch for ${r.file}: manifest ${r.sha256}, file ${got}` });
    try {
      const pr = parseSubmissionRaw(buf.toString("utf8"));
      if (r.format && r.format !== pr.format) problems.push({ level: "error", fixture: r.fixture, message: `${r.file} is ${pr.format} but the manifest says ${r.format}` });
      if (pr.format === "spdx-json" && Array.isArray(m.axes) && m.axes.includes("vulnerability")) {
        problems.push({ level: "error", fixture: r.fixture, message: `${r.file} is SPDX, which carries no vulnerabilities. Submit CycloneDX JSON for every fixture when axes includes vulnerability` });
      }
      if (byFixture.has(r.fixture)) parsed.set(r.fixture, pr);
    } catch (e) {
      problems.push({ level: "error", fixture: r.fixture, message: `${r.file}: ${(e as Error).message}` });
    }
  }
  if (Array.isArray(m.inputKinds) && Array.isArray(m.axes)) {
    for (const e of ctx.expecteds) {
      if (!(m.raws ?? []).some((r) => r?.fixture === e.fixture) && countsWhenMissing(m, e)) {
        problems.push({ level: "warning", fixture: e.fixture, message: `no raw for ${e.fixture} (${e.input.kind}): scored as 0 because inputKinds includes ${e.input.kind}` });
      }
    }
  }
  return { dir, manifest: m, parsed, problems };
}

const hasErrors = (p: Problem[]): boolean => p.some((x) => x.level === "error");

/** 제출 raw 하나를 ToolOutput 으로. 파일 단위 라이선스 검증 대상은 찾은 라이선스를 합성 컴포넌트 하나에 모은다(재현 가능 도구와 같은 비교). */
export function submissionOutput(m: SubmissionManifest, e: Expected, pr?: ParsedRaw): ToolOutput {
  const out: ToolOutput = {
    tool: submissionKey(m.tool), toolVersion: m.version, fixture: e.fixture, axis: "component", grade: 3,
    components: pr?.sbom.components ?? [], vulnerabilities: pr?.sbom.vulnerabilities ?? [], models: pr?.sbom.models ?? [], durationMs: 0,
  };
  if (pr && e.category === "source") {
    const lics = [...new Set([...pr.sbom.components.flatMap((c) => c.licenses), ...pr.fileLicenses])];
    const synth: NormalizedComponent = { purl: `pkg:generic/${e.fixture}@1.0.0`, name: e.fixture, version: "1.0.0", licenses: lics, scope: "direct" };
    out.components = lics.length ? [synth] : [];
  }
  if (!pr) out.error = "input unsupported: no raw submitted for this fixture (scored as 0)";
  return out;
}

/** 제출을 채점한다. raw 가 있는 fixture 는 도구 한정과 무관하게 채점하고, 빠진 fixture 는 countsWhenMissing 규칙으로 0 점을 준다. */
export function scoreSubmission(sub: LoadedSubmission, expecteds: Expected[]): { scores: Score[]; outputs: OutRow[] } {
  const m = sub.manifest;
  const scores: Score[] = [];
  const outputs: OutRow[] = [];
  for (const e of [...expecteds].sort((a, b) => a.fixture.localeCompare(b.fixture))) {
    const pr = sub.parsed.get(e.fixture);
    if (!pr && !countsWhenMissing(m, e)) continue;
    const out = submissionOutput(m, e, pr);
    const s = scoreAll(e, out, m.axes).filter((x) => !e.axes || e.axes.includes(x.axis));
    if (!s.length) continue;
    scores.push(...s);
    outputs.push(toOutRow(out));
  }
  return { scores, outputs };
}

/** 점수 행의 대표 지표(미리보기 표용). */
function headline(s: Score): string {
  const m = s.metrics;
  const pick = (k: string): string | undefined => (m[k] === undefined ? undefined : `${k}=${m[k]}`);
  const keys = s.axis === "component" ? ["f1", "precision", "recall"] : s.axis === "license" ? ["licenseMatchRate"] : s.axis === "vulnerability" ? ["recall", "precision", "remediationRate"] : Object.keys(m);
  return keys.map(pick).filter(Boolean).join(" ") || "-";
}

/** check 결과를 사람이 읽는 표로 적는다. 아무것도 쓰지 않는다. */
export function reportCheck(sub: LoadedSubmission, scored: { scores: Score[]; outputs: OutRow[] } | undefined): void {
  const errs = sub.problems.filter((p) => p.level === "error");
  const warns = sub.problems.filter((p) => p.level === "warning");
  logger.info(`Submission: ${sub.manifest.tool ?? "?"} ${sub.manifest.version ?? "?"} (round ${sub.manifest.round ?? "?"}, run ${sub.manifest.runDate ?? "?"}) from ${sub.dir}`);
  logger.info(`Raw outputs parsed: ${sub.parsed.size}/${(sub.manifest.raws ?? []).length}`);
  for (const p of errs) logger.error(`  error${p.fixture ? ` [${p.fixture}]` : ""}: ${p.message}`);
  for (const p of warns) logger.warn(`  warning${p.fixture ? ` [${p.fixture}]` : ""}: ${p.message}`);
  if (scored) {
    logger.info("\nPREVIEW (not written anywhere; the operators rescore on import):");
    const w = Math.max(8, ...scored.scores.map((s) => s.fixture.length));
    logger.info(`  ${"fixture".padEnd(w)}  ${"axis".padEnd(13)}  metrics`);
    for (const s of scored.scores) logger.info(`  ${s.fixture.padEnd(w)}  ${s.axis.padEnd(13)}  ${headline(s)}`);
    const avg = (axis: Axis, get: (m: Record<string, number>) => number | undefined): string => {
      const vs = scored.scores.filter((s) => s.axis === axis).map((s) => get(s.metrics)).filter((v): v is number => v !== undefined);
      return vs.length ? `${(vs.reduce((a, b) => a + b, 0) / vs.length).toFixed(3)} over ${vs.length} fixtures` : "-";
    };
    logger.info(`\n  average component F1 (recall where precision is not scored): ${avg("component", (m) => m.f1 ?? m.recall)}`);
    logger.info(`  average license match rate: ${avg("license", (m) => m.licenseMatchRate)}`);
    logger.info(`  average vulnerability recall: ${avg("vulnerability", (m) => m.recall)}`);
  }
  const missing = warns.filter((p) => p.fixture).length;
  const missingNote = missing === 0 ? "" : missing === 1 ? " 1 missing fixture will be published as 0." : ` ${missing} missing fixtures will be published as 0.`;
  logger.info(errs.length ? `\nFAILED: ${errs.length} errors, ${warns.length} warnings. Fix the errors before submitting.` : `\nOK: ${warns.length} warnings. Ready to submit.${missingNote}`);
}

// ── 보관과 재채점 ───────────────────────────────────────────────

export const submissionsRoot = (resultsDir: string): string => path.join(resultsDir, "submissions");

/** 보관된 제출 중 도구마다 가장 최근 회차의 가장 최근 제출(같은 회차는 나중 제출이 앞 제출을 대신한다). */
export async function activeSubmissions(resultsDir: string): Promise<{ tool: string; round: string; dir: string; history: number }[]> {
  const root = submissionsRoot(resultsDir);
  const out: { tool: string; round: string; dir: string; history: number }[] = [];
  const ls = async (d: string): Promise<string[]> => (await readdir(d, { withFileTypes: true }).catch(() => [])).filter((x) => x.isDirectory()).map((x) => x.name).sort();
  for (const tool of await ls(root)) {
    const rounds = await ls(path.join(root, tool));
    const round = rounds.at(-1);
    if (!round) continue;
    const stamps = await ls(path.join(root, tool, round));
    const stamp = stamps.at(-1);
    if (stamp) out.push({ tool, round, dir: path.join(root, tool, round, stamp), history: stamps.length });
  }
  return out;
}

export interface SubmissionInfo {
  key: string;
  manifest: SubmissionManifest;
  /** 결과 디렉토리 기준 상대 경로(submissions/<tool>/<round>/<stamp>). */
  relDir: string;
  public: boolean;
  history: number;
}

/**
 * 보관된 제출을 모두 다시 채점한다(공개 쪽 먼저, 같은 도구의 비공개 제출은 건너뛴다). run, score, import 가 결과를 쓸 때
 * 제출 행을 이것으로 통째로 바꾼다. 해시가 어긋나거나 파싱이 안 되는 보관본은 경고하고 뺀다.
 */
export async function scoreStoredSubmissions(dirs: { publicDir: string; privateDir?: string }, expecteds: Expected[]): Promise<{ scores: Score[]; outputs: OutRow[]; publicKeys: Set<string>; infos: SubmissionInfo[] }> {
  const scores: Score[] = [];
  const outputs: OutRow[] = [];
  const publicKeys = new Set<string>();
  const infos: SubmissionInfo[] = [];
  const done = new Set<string>();
  const sources: [string, boolean][] = [[dirs.publicDir, true], ...(dirs.privateDir ? [[dirs.privateDir, false] as [string, boolean]] : [])];
  for (const [resultsDir, isPublic] of sources) {
    for (const a of await activeSubmissions(resultsDir)) {
      if (done.has(a.tool)) {
        logger.warn(`  ! submission ${a.tool}: a public submission exists, the private one (${path.relative(resultsDir, a.dir)}) is ignored`);
        continue;
      }
      const sub = await loadSubmission(a.dir, { expecteds });
      if (hasErrors(sub.problems) || sub.manifest.tool !== a.tool) {
        logger.warn(`  ! submission ${a.tool} (${a.dir}): stored submission is invalid, skipped: ${sub.problems.filter((p) => p.level === "error").map((p) => p.message).join("; ") || "tool name differs from its directory"}`);
        continue;
      }
      done.add(a.tool);
      const r = scoreSubmission(sub, expecteds);
      scores.push(...r.scores);
      outputs.push(...r.outputs);
      const key = submissionKey(a.tool);
      if (isPublic) publicKeys.add(key);
      infos.push({ key, manifest: sub.manifest, relDir: path.relative(resultsDir, a.dir).split(path.sep).join("/"), public: isPublic, history: a.history });
    }
  }
  return { scores, outputs, publicKeys, infos };
}

/** 점수와 출력 행에서 제출 행을 모두 빼고 새로 채점한 제출 행을 붙인다. */
export function replaceSubmissionRows<T extends { tool: string }>(rows: T[], fresh: T[]): T[] {
  return [...rows.filter((r) => !isSubmissionKey(r.tool)), ...fresh];
}

/** 보관된 제출 중 공개 쪽의 도구 키(공개 필터용). */
export async function publicSubmissionKeys(publicDir: string): Promise<Set<string>> {
  return new Set((await activeSubmissions(publicDir)).map((a) => submissionKey(a.tool)));
}

/**
 * 제출을 결과에 넣는다. 제출 디렉토리를 검사해 오류가 있으면 아무것도 쓰지 않고 실패한다. 통과하면 매니페스트와 raw 를
 * results/<public|private>/submissions/<tool>/<round>/<시각>/ 에 복사한다(이전 제출은 이력으로 남는다).
 */
export async function importSubmission(dir: string, ctx: SubmissionContext, opts: { resultsDir: string; now?: Date }): Promise<{ dest: string; sub: LoadedSubmission }> {
  const sub = await loadSubmission(dir, ctx);
  if (hasErrors(sub.problems)) {
    reportCheck(sub, undefined);
    throw new Error("the submission has errors; nothing was imported");
  }
  const m = sub.manifest;
  const stamp = (opts.now ?? new Date()).toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  const dest = path.join(submissionsRoot(opts.resultsDir), m.tool, m.round, stamp);
  if (existsSync(dest)) throw new Error(`${dest} already exists`);
  await mkdir(dest, { recursive: true });
  for (const r of m.raws) {
    await mkdir(path.dirname(path.join(dest, r.file)), { recursive: true });
    await cp(path.join(dir, r.file), path.join(dest, r.file));
  }
  await writeFile(path.join(dest, MANIFEST_FILE), JSON.stringify({ ...m, importedAt: (opts.now ?? new Date()).toISOString() }, null, 2) + "\n");
  return { dest, sub };
}

/**
 * 결과 디렉토리의 점수와 출력에서 제출 행을 새로 채점한 것으로 바꿔 쓴다. 전체(비공개) 결과를 기준으로 하고, 비공개
 * 결과가 없는 환경(공개 클론)에서는 공개 결과를 기준으로 삼는다. 공개 결과는 언제나 전체에서 공개 필터로 다시 만든다.
 */
export async function refreshSubmissionResults(dirs: { publicDir: string; privateDir: string }, expecteds: Expected[], privTools: Set<string>): Promise<{ total: number; pub: number; submissions: SubmissionInfo[] }> {
  const read = async <T>(d: string, f: string): Promise<T[] | undefined> => {
    try { return JSON.parse(await readFile(path.join(d, f), "utf8")) as T[]; } catch { return undefined; }
  };
  const base = existsSync(path.join(dirs.privateDir, "scores.json")) ? dirs.privateDir : dirs.publicDir;
  const scores0 = (await read<Score>(base, "scores.json")) ?? [];
  const outputs0 = (await read<OutRow>(base, "outputs.json")) ?? [];
  const fresh = await scoreStoredSubmissions(dirs, roundExpecteds(expecteds, outputs0));
  const scores = replaceSubmissionRows(scores0, fresh.scores);
  const outputs = replaceSubmissionRows(outputs0, fresh.outputs);
  const pub = (g: number, t: string): boolean => isPub(g, t, privTools, fresh.publicKeys);
  await mkdir(dirs.privateDir, { recursive: true });
  await mkdir(dirs.publicDir, { recursive: true });
  await writeFile(path.join(dirs.privateDir, "scores.json"), JSON.stringify(sortScores(scores), null, 2));
  await writeFile(path.join(dirs.privateDir, "outputs.json"), JSON.stringify(withoutDiagnostics(sortOutputs(outputs)), null, 2));
  const pubScores = scores.filter((s) => pub(s.grade, s.tool));
  await writeFile(path.join(dirs.publicDir, "scores.json"), JSON.stringify(sortScores(pubScores), null, 2));
  await writeFile(path.join(dirs.publicDir, "outputs.json"), JSON.stringify(withoutDiagnostics(sortOutputs(outputs.filter((o) => pub(o.grade, o.tool)))), null, 2));
  return { total: scores.length, pub: pubScores.length, submissions: fresh.infos };
}

/** 제출 디렉토리의 raw 해시를 매니페스트에 채운다. raws 가 비어 있으면 raw/<fixture>.<...>.json 파일로 목록을 만든다. */
export async function hashSubmission(dir: string): Promise<{ manifest: Record<string, unknown>; created: boolean }> {
  const file = path.join(dir, MANIFEST_FILE);
  let created = false;
  let m: Record<string, unknown>;
  try {
    m = JSON.parse(await readFile(file, "utf8")) as Record<string, unknown>;
  } catch {
    created = true;
    m = {
      schema: 1, tool: "", version: "", round: "", runDate: "", environment: "", settings: "", singleConfiguration: false,
      axes: ["component", "license"], inputKinds: ["source"], contact: "", publicationConsent: false, raws: [],
    };
  }
  let raws = Array.isArray(m.raws) ? (m.raws as SubmissionRaw[]) : [];
  if (raws.length === 0) {
    const rawDir = path.join(dir, "raw");
    const files = (await readdir(rawDir).catch(() => [] as string[])).filter((f) => f.endsWith(".json")).sort();
    raws = files.map((f) => ({ fixture: f.split(".")[0]!, file: `raw/${f}`, sha256: "" }));
  }
  for (const r of raws) {
    try {
      const buf = await readFile(path.join(dir, r.file));
      r.sha256 = sha256(buf);
      try { r.format = parseSubmissionRaw(buf.toString("utf8")).format; } catch { /* check 가 형식 오류를 알린다 */ }
    } catch { /* 없는 파일은 check 가 알린다 */ }
  }
  m.raws = raws;
  await writeFile(file, JSON.stringify(m, null, 2) + "\n");
  return { manifest: m, created };
}

// ── 회차 입력 목록과 준비 ───────────────────────────────────────

export interface FixtureInputEntry {
  fixture: string;
  kind: string;
  category?: string;
  axes: Axis[];
  buildTarget?: string;
  dbSnapshot?: string;
  input:
    | { type: "directory"; path: string; files: number; sha256: string }
    | { type: "file"; path: string; sha256: string }
    | { type: "git"; url: string; commit: string; archiveUrl: string; archiveSha256: string; subdir?: string }
    | { type: "image"; ref: string; sha256?: string };
}

export interface InputsManifest {
  round?: string;
  dbSnapshot?: string;
  published?: string;
  submissionsClosed?: string;
  benchmarkCommit?: string;
  generatedAt: string;
  treeHash: string;
  fixtures: FixtureInputEntry[];
}

const TREE_HASH_NOTE = "directory sha256 = sha256 of the lines '<file sha256>  <relative path>\\n' for every file, sorted by path (same as: find . -type f | sort | xargs sha256sum | sha256sum)";

/** 디렉토리 안 입력 파일 목록(저장소 기준 상대 경로). git 이 추적하는 파일만 쓴다(도구 실행 부산물을 빼려고). */
function trackedFiles(root: string, rel: string): string[] {
  try {
    const out = execFileSync("git", ["ls-files", "-z", "--", rel], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    return out.split("\0").filter(Boolean).filter((f) => existsSync(path.join(root, f))).sort();
  } catch {
    return [];
  }
}

async function walkFiles(dir: string, base = dir): Promise<string[]> {
  const out: string[] = [];
  for (const d of await readdir(dir, { withFileTypes: true })) {
    const p = path.join(dir, d.name);
    if (d.isDirectory()) out.push(...(await walkFiles(p, base)));
    else if (d.isFile()) out.push(path.relative(base, p).split(path.sep).join("/"));
  }
  return out.sort();
}

/** 파일 목록(디렉토리 기준 상대 경로)의 트리 해시. TREE_HASH_NOTE 의 정의를 따른다. */
export async function treeSha256(dir: string, files: string[]): Promise<string> {
  const lines: string[] = [];
  for (const f of [...files].sort()) lines.push(`${sha256(await readFile(path.join(dir, f)))}  ./${f}\n`);
  return sha256(lines.join(""));
}

/** 회차의 공개 fixture 입력 목록을 만든다. 저장소 안 입력은 git 추적 파일 기준으로 해시한다. */
export async function fixtureInputs(root: string, expecteds: Expected[], meta: { round?: string; dbSnapshot?: string; published?: string; submissionsClosed?: string }): Promise<InputsManifest> {
  const fixtures: FixtureInputEntry[] = [];
  for (const e of [...expecteds].sort((a, b) => a.fixture.localeCompare(b.fixture))) {
    const axes = expectedAxes(e).filter((a) => !e.axes || e.axes.includes(a));
    const common = { fixture: e.fixture, kind: e.input.kind, ...(e.category ? { category: e.category } : {}), axes, ...(e.buildTarget ? { buildTarget: e.buildTarget } : {}), ...(e.dbSnapshot ? { dbSnapshot: e.dbSnapshot } : {}) };
    if (e.input.git) {
      const g = e.input.git;
      fixtures.push({ ...common, input: { type: "git", url: g.url, commit: g.commit, archiveUrl: archiveUrl(g), archiveSha256: g.archiveSha256, ...(g.subdir ? { subdir: g.subdir } : {}) } });
    } else if (e.input.kind === "image") {
      const digest = e.input.ref.match(/@sha256:([0-9a-f]{64})/i)?.[1]?.toLowerCase();
      fixtures.push({ ...common, input: { type: "image", ref: e.input.ref, ...(digest ? { sha256: digest } : {}) } });
    } else {
      const abs = path.join(root, e.input.ref);
      if ((await stat(abs)).isDirectory()) {
        const files = trackedFiles(root, e.input.ref).map((f) => path.relative(e.input.ref, f).split(path.sep).join("/"));
        const list = files.length ? files : await walkFiles(abs);
        fixtures.push({ ...common, input: { type: "directory", path: e.input.ref, files: list.length, sha256: await treeSha256(abs, list) } });
      } else {
        fixtures.push({ ...common, input: { type: "file", path: e.input.ref, sha256: sha256(await readFile(abs)) } });
      }
    }
  }
  let benchmarkCommit: string | undefined;
  try { benchmarkCommit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { /* git 없음 */ }
  return {
    ...(meta.round ? { round: meta.round } : {}),
    ...(meta.dbSnapshot ? { dbSnapshot: meta.dbSnapshot } : {}),
    ...(meta.published ? { published: meta.published } : {}),
    ...(meta.submissionsClosed ? { submissionsClosed: meta.submissionsClosed } : {}),
    ...(benchmarkCommit ? { benchmarkCommit } : {}),
    generatedAt: new Date().toISOString(),
    treeHash: TREE_HASH_NOTE,
    fixtures,
  };
}

/**
 * 모든 입력을 한 디렉토리에 준비한다. <out>/<fixture>/ 아래에 소스 디렉토리(저장소 안 fixture 는 추적 파일만,
 * 원격 소스는 고정 커밋을 받아 해시를 대조한 사본), 바이너리나 펌웨어 파일, 이미지 참조(image-ref.txt)를 둔다.
 * 마지막에 <out>/inputs.json(fixtureInputs 결과)을 쓴다. 이미지는 받지 않는다(도구가 sha256 해시로 고정한 참조를 직접 받는다).
 */
export async function prepareInputs(root: string, outDir: string, manifest: InputsManifest, expecteds: Expected[], opts: { only?: Set<string> } = {}): Promise<{ prepared: string[]; failed: { fixture: string; error: string }[] }> {
  const byName = new Map(expecteds.map((e) => [e.fixture, e]));
  const prepared: string[] = [];
  const failed: { fixture: string; error: string }[] = [];
  await mkdir(outDir, { recursive: true });
  for (const f of manifest.fixtures) {
    if (opts.only && !opts.only.has(f.fixture)) continue;
    const e = byName.get(f.fixture)!;
    const dest = path.join(outDir, f.fixture);
    try {
      if (existsSync(dest)) throw new Error(`${dest} already exists (use an empty output directory)`);
      await mkdir(dest, { recursive: true });
      const inp = f.input;
      if (inp.type === "git") {
        const src = await ensureGitSource(e.fixture, e.input.git!);
        await cp(src, dest, { recursive: true });
      } else if (inp.type === "image") {
        await writeFile(path.join(dest, "image-ref.txt"), `${inp.ref}\n`);
      } else if (inp.type === "file") {
        await cp(path.join(root, inp.path), path.join(dest, path.basename(inp.path)));
      } else {
        const abs = path.join(root, inp.path);
        const tracked = trackedFiles(root, inp.path).map((x) => path.relative(inp.path, x).split(path.sep).join("/"));
        const files = tracked.length ? tracked : await walkFiles(abs);
        for (const rel of files) {
          await mkdir(path.dirname(path.join(dest, rel)), { recursive: true });
          await cp(path.join(abs, rel), path.join(dest, rel));
        }
        const got = await treeSha256(dest, files);
        if (got !== inp.sha256) throw new Error(`copied tree sha256 ${got} differs from ${inp.sha256}`);
      }
      prepared.push(f.fixture);
    } catch (err) {
      failed.push({ fixture: f.fixture, error: (err as Error).message });
    }
  }
  await writeFile(path.join(outDir, "inputs.json"), JSON.stringify(manifest, null, 2) + "\n");
  return { prepared, failed };
}

/** 사이트 표시용: 제출의 취약점 DB 날짜와 fixture 스냅샷 날짜의 차이(일). 양수면 스냅샷보다 나중 데이터다. */
export function vulnDbOffsets(m: SubmissionManifest, expecteds: Expected[], fixtures: Set<string>): { snapshot: string; days: number; fixtures: number }[] {
  if (!m.vulnDbDate) return [];
  const by = new Map<string, number>();
  for (const e of expecteds) if (e.dbSnapshot && fixtures.has(e.fixture) && e.vulnerabilities.length) by.set(e.dbSnapshot, (by.get(e.dbSnapshot) ?? 0) + 1);
  return [...by].sort().map(([snapshot, n]) => ({ snapshot, days: days(m.vulnDbDate!, snapshot), fixtures: n }));
}
