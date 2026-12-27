#!/usr/bin/env -S npx tsx
// scab — SCA Bench 러너. fixture x 도구 실행, 정답 대비 채점, 결과 JSON.
// 결과는 공개/비공개로 분리한다. 재현 가능(grade 1) 결과만 results/public 에(공개 repo·사이트),
// 전체 결과는 results/private 에(gitignore, 비공개 오버레이 도구 포함). 공개물에 비공개 도구 흔적이 남지 않게 한다.
import { readFile, readdir, writeFile, mkdir, rm } from "node:fs/promises";
import path from "node:path";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import os from "node:os";
import type { Expected, Score, ToolOutput } from "../core/schema.js";
import type { FixtureInput, InputKind } from "../adapters/types.js";
import { scoreAll, scoredAxes } from "../core/score.js";
import { withPrivateTools } from "./expected-overlay.js";
import { validateExpected } from "../core/validate.js";
import { logger } from "../core/log.js";
import { buildSite, deploySite } from "./site.js";
import { loadAdapters } from "./registry.js";
import { rescoreRawDirs, toOutRow, redactHome, stripAnsi, dropToolLimited, isPub, countTransientErrors, sortScores, sortOutputs, isUnsupportedInputError, loadResults, mergePrevResults, stampRawHash, writeDiagnostics, withoutDiagnostics, type OutRow } from "./rescore.js";
import { run, runTolerant, which, toolsBin } from "../adapters/util.js";
import { vulnDbRoot, vulnDbDate, isCertificateError, vulnDbFailures, downloadTrivyDb, recordFileHashes } from "../adapters/vulndb.js";
import { loadArchiveList, restoreRound } from "./vuln-db-archive.js";
import { collectQuality, writeQuality } from "./quality.js";
import { collectHostTools, mergeHostTools } from "./host-tools.js";
import { mergeRunInfo, type RunInfo } from "./run-info.js";
import { compareScores, loadBaseline, reportCompare } from "./compare.js";
import { ensureGitSource, ArchiveHashMismatch } from "./fetch-source.js";
import { runProfile, resultsDirName } from "../adapters/profile.js";
import { buildHoldoutHashes, verifyTransition, type PublicList } from "./holdout-hashes.js";
import { createHash } from "node:crypto";
import { scoreStoredSubmissions, replaceSubmissionRows, roundExpecteds, loadSubmission, scoreSubmission, reportCheck, importSubmission, refreshSubmissionResults, hashSubmission, fixtureInputs, prepareInputs, activeSubmissions, MANIFEST_FILE } from "./submission.js";
import { compareRuns, type DeterminismRecord } from "./determinism.js";
import { NEXT_SEGMENT, promoteNext, nextFixtureNames } from "./next-round.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EXPECTED_DIR = path.join(ROOT, "expected");
// 실행 프로필(SCAB_PROFILE). default 는 기존 results/public, results/private 를, 그 밖의 프로필은
// results/public-<프로필>, results/private-<프로필> 을 쓴다(두 프로필 결과가 섞이지 않게). docs/tool-settings.md 참조.
const PROFILE = runProfile();
const PUBLIC_DIR = path.join(ROOT, "results", resultsDirName("public", PROFILE));
const PRIVATE_DIR = path.join(ROOT, "results", resultsDirName("private", PROFILE));

// 비공개 검증(holdout): 비공개 fixture 와 정답(gitignore). 공개 fixture 에 과적합한 도구를 걸러내는 용도로,
// 입력·정답·원시 출력·점수 전부 비공개 경로로만 흐른다(results/private 의 holdout-*.json).
const HOLDOUT_EXPECTED_DIR = path.join(EXPECTED_DIR, "holdout");
// 비공개 검증 fixture 의 공개 해시 목록(fixture 별 묶음 해시, 회차 시작 때 생성해 커밋)과 파일별 상세 목록(비공개).
const HOLDOUT_HASHES_FILE = "holdout-hashes.json";
const HOLDOUT_HASH_DETAIL_FILE = "holdout-hashes-files.json";

// 다음 회차 전용 fixture(runner/next-round.ts): `run --next` 로만 재고, 결과는 git 에서 제외한 results/next 에만 쓴다.
const NEXT_EXPECTED_DIR = path.join(EXPECTED_DIR, NEXT_SEGMENT);
const NEXT_DIR = path.join(ROOT, "results", PROFILE === "default" ? NEXT_SEGMENT : `${NEXT_SEGMENT}-${PROFILE}`);

/** 공개 해시 목록 파일의 sha256. 없으면 null. run-info 에 남겨 그 회차가 어느 목록을 전제로 측정했는지 고정한다. */
async function holdoutHashesDigest(): Promise<{ file: string; sha256: string } | null> {
  try {
    const buf = await readFile(path.join(PUBLIC_DIR, HOLDOUT_HASHES_FILE));
    return { file: HOLDOUT_HASHES_FILE, sha256: createHash("sha256").update(buf).digest("hex") };
  } catch {
    return null;
  }
}

// 고정 버전 도구(scripts/install-tools.sh, tools.lock)를 전역 설치보다 앞에 둔다. 어댑터는 실행 시점에
// PATH 를 해석하므로 여기서 한 번 바꾸면 된다. 설치 경로가 없으면 전역 도구를 그대로 쓴다.
const TOOLS_BIN = toolsBin();
if (TOOLS_BIN) process.env.PATH = `${TOOLS_BIN}${path.delimiter}${process.env.PATH ?? ""}`;

/** tools.lock 의 고정 버전 목록. 실행 기록(run-info)에 남긴다. */
async function readToolsLock(): Promise<Record<string, string> | null> {
  try {
    const text = await readFile(path.join(ROOT, "tools.lock"), "utf8");
    return Object.fromEntries(text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).map((l) => l.split("=", 2) as [string, string]));
  } catch {
    return null;
  }
}

/** 동결 스냅샷(snapshot.json)에서 스냅샷 날짜와 다른 데이터 날짜(meta.dataDate)를 가진 도구를 고른다. */
const SNAPSHOT_TOOL_NAMES: Record<string, string> = { grype: "grype", trivy: "trivy", osv: "osv-scanner", dc: "dependency-check" };
async function readToolDataDates(): Promise<Record<string, string>> {
  const root = vulnDbRoot();
  if (!root) return {};
  try {
    const snap = JSON.parse(await readFile(path.join(root, "snapshot.json"), "utf8")) as { date?: string; tools?: Record<string, { meta?: { dataDate?: string } }> };
    const out: Record<string, string> = {};
    for (const [k, t] of Object.entries(snap.tools ?? {})) {
      const d = t.meta?.dataDate;
      if (d && d !== snap.date) out[SNAPSHOT_TOOL_NAMES[k] ?? k] = d;
    }
    return out;
  } catch {
    return {};
  }
}

async function loadExpected(fixture?: string, dir = EXPECTED_DIR): Promise<Expected[]> {
  let files: string[];
  try {
    files = (await readdir(dir)).filter((f) => f.endsWith(".json"));
  } catch {
    return []; // 비공개 검증 fixture 미보유 환경(공개 기여자)
  }
  const picked = fixture ? files.filter((f) => f === `${fixture}.json`) : files;
  const out: Expected[] = [];
  for (const f of picked) out.push(withPrivateTools(validateExpected(JSON.parse(await readFile(path.join(dir, f), "utf8")), path.join(dir, f))));
  return out;
}

/** 비공개 검증 fixture 이름 집합 — 본 채점 경로가 비공개 검증 raw 를 건드리지 않게 하는 구분용. */
async function holdoutNames(): Promise<Set<string>> {
  return new Set((await loadExpected(undefined, HOLDOUT_EXPECTED_DIR)).map((e) => e.fixture));
}

/** fixture 의 입력 경로. 원격 소스(input.git)는 고정 커밋을 받아 해시를 대조한 사본의 경로다. */
async function inputPath(exp: Expected): Promise<string> {
  if (exp.input.git) return ensureGitSource(exp.fixture, exp.input.git);
  return exp.input.kind === "image" ? exp.input.ref : path.join(ROOT, exp.input.ref);
}

async function inputOf(exp: Expected): Promise<FixtureInput> {
  return {
    fixture: exp.fixture,
    kind: exp.input.kind as InputKind,
    path: await inputPath(exp),
    category: exp.category,
    // 채점하는 평가 항목 전부(정답 데이터 기준, exp.axes 로 한정). exp.axes 를 적지 않은 도달성 fixture 에서도 판정 옵션이 켜진다.
    axes: scoredAxes(exp),
  };
}

async function writeResults(dir: string, scores: Score[], outputs: OutRow[]): Promise<void> {
  const scope = dir === PUBLIC_DIR ? "public" : "private";
  await mkdir(dir, { recursive: true });
  // 커밋된 scores.json 은 줄바꿈으로 끝난다. 같은 값이면 같은 바이트가 되게 맞춘다.
  await writeFile(path.join(dir, "scores.json"), `${JSON.stringify(sortScores(scores), null, 2)}\n`);
  await writeFile(path.join(dir, "outputs.json"), JSON.stringify(withoutDiagnostics(sortOutputs(outputs)), null, 2));
  await writeDiagnostics(path.join(dir, "diagnostics.json"), outputs, scope);
}

/** 기존 결과를 읽는다. 공개 도구는 공개 결과, 비공개 도구는 비공개 결과가 기준이다(mergePrevResults). 없으면 빈 결과. */
async function loadPrevResults(scoresFile = "scores.json", outputsFile = "outputs.json"): Promise<{ scores: Score[]; outputs: OutRow[] }> {
  const priv = await loadResults(PRIVATE_DIR, scoresFile, outputsFile);
  // 비공개 검증 결과는 공개 쪽에 없다. 비공개 결과가 없는 공개 클론에서는 공개 결과만 남는다.
  return scoresFile === "scores.json" ? mergePrevResults(await loadResults(PUBLIC_DIR), priv) : priv;
}

/**
 * SBOM 품질(CISA 2026 최소 요소 충족률)을 보존된 raw 에서 다시 잰다. 공개 결과는 공개 raw 만,
 * 비공개 결과는 둘 다 본다(공개 raw 에는 재현 가능 등급 도구만 있다). holdout fixture 는 제외한다.
 */
async function refreshQuality(): Promise<void> {
  const fixtures = new Set((await loadExpected()).map((e) => e.fixture));
  const pubRaw = path.join(PUBLIC_DIR, "raw");
  const privRaw = path.join(PRIVATE_DIR, "raw");
  await mkdir(PRIVATE_DIR, { recursive: true });
  await writeQuality(PUBLIC_DIR, await collectQuality([pubRaw], fixtures));
  await writeQuality(PRIVATE_DIR, await collectQuality([pubRaw, privRaw], fixtures));
}

async function runAll(fixture?: string, only?: Set<string>, merge = false, set: "main" | "holdout" | "next" = "main"): Promise<void> {
  // main 밖의 두 집합은 따로 둔 디렉토리에만 쓰고 공개 결과, 품질, 실행 기록, 리더보드를 건드리지 않는다.
  const aside = set === "holdout" ? { dir: PRIVATE_DIR, prefix: "holdout-", label: "비공개 검증(holdout)" }
    : set === "next" ? { dir: NEXT_DIR, prefix: "", label: "다음 회차 fixture" }
    : undefined;
  const expecteds = await loadExpected(fixture, set === "holdout" ? HOLDOUT_EXPECTED_DIR : set === "next" ? NEXT_EXPECTED_DIR : EXPECTED_DIR);
  if (expecteds.length === 0) {
    logger.error(set === "holdout"
      ? `비공개 검증 정답이 없습니다(expected/holdout/${fixture ?? "*"}.json — 비공개, 보유자만 실행 가능).`
      : `정답 데이터가 없습니다(expected/${set === "next" ? "next/" : ""}${fixture ?? "*"}.json).`);
    process.exit(1);
  }
  const allAdapters = await loadAdapters();
  // private 도구(재현 가능하지만 결과 비공개, 자체 보고 트랙)는 공개 결과에서 제외한다.
  // 반드시 전체 어댑터에서 계산한다 — --only 로 private 도구를 빼도, merge 로 보존된 private 결과가
  // public 으로 새면 안 되기 때문이다(privTools 를 --only 필터 이후로 계산하면 비어 유출된다).
  const privTools = new Set(allAdapters.filter((a) => a.private).map((a) => a.tool));
  const adapters = allAdapters.filter((a) => !only || only.has(a.tool));
  for (const d of aside ? [aside.dir] : [PUBLIC_DIR, PRIVATE_DIR]) await mkdir(path.join(d, "raw"), { recursive: true });

  const allScores: Score[] = [];
  const allOutputs: OutRow[] = [];
  let transientErrors = 0; // 미지원이 아닌 실행 오류(네트워크 등) — 점수 없이 사라지므로 눈에 띄게 집계한다.

  for (const exp of expecteds) {
    let input: FixtureInput;
    try {
      input = await inputOf(exp);
    } catch (e) {
      // 해시 불일치는 입력이 정답과 달라졌다는 뜻이라 실행 전체를 멈춘다. 받기 실패(네트워크)는 그 fixture 만 건너뛴다.
      if (e instanceof ArchiveHashMismatch) {
        logger.error(e.message);
        process.exit(1);
      }
      logger.error(`  ✗ ${exp.fixture}: 입력 소스를 받지 못했다(${(e as Error).message}). 이 fixture 는 건너뛴다`);
      transientErrors++;
      continue;
    }
    if (exp.input.git) logger.info(`  - ${exp.fixture}: ${exp.input.git.url}@${exp.input.git.commit.slice(0, 12)} 받기, sha256 대조 통과(입력 ${input.path})`);
    for (const ad of adapters) {
      if (!ad.supports(input.kind)) continue;
      // fixture 가 도구를 한정하면(예: 라이선스 검출 fixture) 그 외 도구는 건너뛴다.
      if (exp.tools && !exp.tools.includes(ad.tool)) continue;
      // 전문 도구(optIn)는 fixture 가 tools 로 명시한 경우에만 실행한다.
      if (ad.optIn && !exp.tools?.includes(ad.tool)) continue;
      if (!(await ad.available())) {
        logger.info(`  - ${exp.fixture} / ${ad.tool}: 미설치(건너뜀)`);
        continue;
      }
      // 원시 출력도 등급별로 분리: 재현 가능(1)은 public, 등급 2/3 과 private 도구는 private.
      // 비공개 검증은 등급과 무관하게 전부 private(원시 출력에 holdout 입력 내용이 드러나므로).
      const rawDir = path.join(aside ? aside.dir : ad.grade !== 1 || ad.private ? PRIVATE_DIR : PUBLIC_DIR, "raw");
      let out = await ad.run(input, { rawDir });
      // 실행 오류 규칙: 입력 미지원이 아닌 오류는 한 번 다시 실행한다. 다시 실행해도 오류면 입력 미지원처럼
      // 0 으로 채점해 평균에 넣는다(오류 칸이 평균에서 빠져 도구가 유리해지는 것을 막는다).
      let persistent = false;
      if (out.error && !isUnsupportedInputError(out.error)) {
        logger.info(`  ↻ ${exp.fixture} / ${ad.tool}: 오류로 한 번 다시 실행한다(${stripAnsi(out.error).slice(0, 120)})`);
        out = await ad.run(input, { rawDir });
        persistent = out.error !== undefined && !isUnsupportedInputError(out.error);
      }
      out.profile = PROFILE;
      await stampRawHash(out);
      // 오류 전문은 원시 출력 옆에 따로 남긴다(outputs.json 의 error 는 짧은 요약). 홈 경로는 ~ 로 바꾼다.
      const errLog = path.join(rawDir, `${exp.fixture}__${ad.tool}.error.log`);
      if (out.error && out.errorDetail) await writeFile(errLog, redactHome(stripAnsi(out.errorDetail)) + "\n");
      else await rm(errLog, { force: true });
      allOutputs.push({ ...toOutRow(out), ...(persistent ? { errorPersistent: true } : {}) });
      if (out.error) {
        logger.info(`  ✗ ${exp.fixture} / ${ad.tool}: ${stripAnsi(out.error)}${persistent ? " (재실행에서도 오류, 0 으로 채점)" : ""}`);
        // 입력 형식을 다루지 못해 스캔이 성립하지 않은 경우(미지원)와 재실행에서도 오류가 난 경우는 0점으로
        // 채점해 종합 점수에 반영한다.
        if (isUnsupportedInputError(out.error) || persistent) {
          allScores.push(...scoreAll(exp, out, ad.produces).filter((s) => !exp.axes || exp.axes.includes(s.axis)));
          // 이전 실행이 남긴 raw 가 있으면 지운다 — 게시 점수는 0인데 raw 는 옛 결과라, 남겨두면
          // score 재채점이 유령 점수를 되살리고 공개 raw 링크가 점수와 모순된다(npm-nolock/osv-scanner 실측).
          await rm(path.join(rawDir, `${exp.fixture}__${ad.tool}.rawbom.json`), { force: true });
        } else {
          transientErrors++;
        }
        continue;
      }
      const scores = scoreAll(exp, out, ad.produces).filter((s) => !exp.axes || exp.axes.includes(s.axis));
      allScores.push(...scores);
      for (const s of scores) {
        const m = Object.entries(s.metrics).map(([k, v]) => `${k}=${v}`).join(" ");
        logger.info(`  ✓ ${exp.fixture} / ${ad.tool} [${s.axis}] ${m}`);
      }
    }
  }

  // --merge: 이번에 돌린 (도구, fixture) 만 교체하고 나머지 기존 결과는 보존한다(전체 재실행 회피).
  let mergedScores = allScores;
  let mergedOutputs = allOutputs;
  if (merge) {
    const prev = aside ? await loadResults(aside.dir, `${aside.prefix}scores.json`, `${aside.prefix}outputs.json`) : await loadPrevResults();
    const ran = new Set(allOutputs.map((o) => `${o.tool}|${o.fixture}`));
    const keepScore = dropToolLimited(prev.scores.filter((s) => !ran.has(`${s.tool}|${s.fixture}`)), expecteds);
    const keepOut = dropToolLimited(prev.outputs.filter((o) => !ran.has(`${o.tool}|${o.fixture}`)), expecteds);
    mergedScores = [...keepScore, ...allScores];
    mergedOutputs = [...keepOut, ...allOutputs];
    logger.info(`\n병합: 기존 보존 ${keepScore.length}건 + 이번 ${allScores.length}건`);
  }

  if (aside) {
    // 비공개 검증과 다음 회차 fixture 의 점수는 공개 리더보드에 올리지 않는다. 별도 파일로만 쓴다.
    const file = (name: string): string => path.join(aside.dir, `${aside.prefix}${name}`);
    await mkdir(aside.dir, { recursive: true });
    await writeFile(file("scores.json"), JSON.stringify(sortScores(mergedScores), null, 2));
    await writeFile(file("outputs.json"), JSON.stringify(withoutDiagnostics(sortOutputs(mergedOutputs)), null, 2));
    await writeDiagnostics(file("diagnostics.json"), mergedOutputs, "private");
    logger.info(`${aside.label}: ${mergedScores.length}건 → ${path.relative(ROOT, file("scores.json"))}`);
    return;
  }

  // 자체 보고 제출(grade 3)은 보관된 제출에서 매번 새로 채점해 바꿔 넣는다(재현 가능 행과 키가 겹치지 않는다).
  const subs = await scoreStoredSubmissions({ publicDir: PUBLIC_DIR, privateDir: PRIVATE_DIR }, roundExpecteds(await loadExpected(), mergedOutputs));
  mergedScores = replaceSubmissionRows(mergedScores, subs.scores);
  mergedOutputs = replaceSubmissionRows(mergedOutputs, subs.outputs);

  // 비공개(전체)와 공개(재현 가능 등급, private 도구 제외, 공개 쪽 자체 보고 제출)를 따로 쓴다.
  const pub2 = (grade: number, tool: string): boolean => isPub(grade, tool, privTools, subs.publicKeys);
  const pubScores = mergedScores.filter((s) => pub2(s.grade, s.tool));
  const pubOutputs = mergedOutputs.filter((o) => pub2(o.grade, o.tool));
  await writeResults(PRIVATE_DIR, mergedScores, mergedOutputs);
  await writeResults(PUBLIC_DIR, pubScores, pubOutputs);
  await refreshQuality();

  const runInfoPath = path.join(PUBLIC_DIR, "run-info.json");
  const prevRunInfo = await readFile(runInfoPath, "utf8").then((t) => JSON.parse(t) as RunInfo).catch(() => undefined);
  // 이번에 실제로 돌린 공개 행. 비공개 도구의 이름은 공개 기록에 남기지 않는다.
  const ranPublic = allOutputs.filter((o) => pub2(o.grade, o.tool));
  const hostTools = mergeHostTools(undefined, [...new Set(ranPublic.map((o) => o.tool))], await collectHostTools());

  // 실행 기록(투명성): 언제, 어떤 취약점 DB 스냅샷으로 실행했는지 공개 결과에 남긴다(도구별 버전은 outputs.json).
  // 부분 실행(병합)은 앞 기록을 덮어쓰지 않고 partialRuns 에 따로 적는다(runner/run-info.ts).
  await writeFile(runInfoPath, JSON.stringify(mergeRunInfo(prevRunInfo, {
    generatedAt: new Date().toISOString(),
    // 실행 프로필(default 또는 recommended). 설정 내용은 docs/tool-settings.md, 행별 설정은 outputs.json 의 settings.
    profile: PROFILE,
    dbSnapshot: vulnDbDate() ?? null,
    platform: `${process.platform}-${process.arch}`,
    nodeVersion: process.version,
    // 고정 버전 도구를 썼는지와 그 목록(실제 실행 버전은 outputs.json 의 toolVersion).
    toolsLock: TOOLS_BIN ? await readToolsLock() : null,
    // 도구별로, 그 도구를 돌린 환경의 호스트 도구 판(JDK, Maven, Gradle 등).
    hostTools,
    // 스냅샷 날짜와 다른 데이터를 쓴 도구(예: NVD 갱신 없이 재사용한 dependency-check)의 실제 데이터 날짜.
    toolDataDates: await readToolDataDates(),
    // 공개 결과에서 점수 없이 빠진 일시 오류 셀 수(투명성). 0 이 아니면 해당 셀은 미측정이다.
    // 이번 실행분만 세면 부분 실행(run <fixture>, --merge)이 공개 결과와 다른 값으로 덮어쓰므로 병합 결과에서 센다.
    transientErrors: countTransientErrors(pubScores, pubOutputs),
    // 회차 시작 때 공개한 비공개 검증 fixture 해시 목록(results/public/holdout-hashes.json)의 sha256. 없으면 null.
    holdoutHashes: await holdoutHashesDigest(),
  }, ranPublic.map((o) => `${o.fixture}|${o.tool}`), merge), null, 2));
  if (transientErrors > 0) {
    logger.warn(`주의: 일시 오류 ${transientErrors}건 — 해당 (도구, fixture) 셀은 점수 없이 빠졌다(리더보드에 ⚠ 표시). 재실행으로 채우는 것을 권장.`);
  }

  const pub = pubScores.length;
  const priv = mergedScores.length - pub;
  logger.info(`공개(results/public): ${pub}건 · 비공개(results/private): 전체 ${mergedScores.length}건(비공개 도구 ${priv}건 제외)`);
}

/**
 * 결정성 검사(determinism): 고른 fixture 와 도구를 repeat 번씩 돌려 정규화한 컴포넌트, 라이선스, 취약점 집합이
 * 첫 실행과 같은지 기록한다. 점수(scores.json)와 공개 raw 는 건드리지 않는다. 원시 출력은 실행마다
 * results/private/determinism-raw/run-<n>/ 에 따로 둔다(colima 가 $HOME 만 공유하므로 저장소 안에 둔다).
 * 결과는 results/private/determinism.json(전체)과 results/public/determinism.json(재현 가능 등급만)에 쓰고,
 * 이번에 돌린 (도구, fixture) 만 교체한다.
 */
async function runDeterminism(fixtureArg: string | undefined, only: Set<string> | undefined, repeat: number): Promise<void> {
  const wanted = fixtureArg ? new Set(fixtureArg.split(",").map((s) => s.trim()).filter(Boolean)) : undefined;
  const expecteds = (await loadExpected()).filter((e) => !wanted || wanted.has(e.fixture));
  if (expecteds.length === 0) {
    logger.error(`정답 데이터가 없습니다(expected/${fixtureArg ?? "*"}.json).`);
    process.exit(1);
  }
  const allAdapters = await loadAdapters();
  const privTools = new Set(allAdapters.filter((a) => a.private).map((a) => a.tool));
  const adapters = allAdapters.filter((a) => !only || only.has(a.tool));
  const records: DeterminismRecord[] = [];
  for (const exp of expecteds) {
    let input: FixtureInput;
    try {
      input = await inputOf(exp);
    } catch (e) {
      logger.error(`  ✗ ${exp.fixture}: 입력을 준비하지 못했다(${(e as Error).message})`);
      continue;
    }
    for (const ad of adapters) {
      if (!ad.supports(input.kind)) continue;
      if (exp.tools && !exp.tools.includes(ad.tool)) continue;
      if (ad.optIn && !exp.tools?.includes(ad.tool)) continue;
      if (!(await ad.available())) {
        logger.info(`  - ${exp.fixture} / ${ad.tool}: 미설치(건너뜀)`);
        continue;
      }
      const outs: ToolOutput[] = [];
      for (let i = 1; i <= repeat; i++) {
        const rawDir = path.join(PRIVATE_DIR, "determinism-raw", `run-${i}`);
        await mkdir(rawDir, { recursive: true });
        outs.push(await ad.run(input, { rawDir }));
      }
      const rec = compareRuns(outs);
      records.push(rec);
      const summary = rec.comparisons.map((c) => `run ${c.run}: ${(["components", "licenses", "vulnerabilities"] as const).map((a) => `${a} ${c[a].identical ? "=" : `-${c[a].onlyFirstCount}/+${c[a].onlyThisCount}`}`).join(", ")}`).join("; ");
      const verdict = rec.identical === null ? "오류" : rec.identical ? "같음" : "다름";
      logger.info(`  ${rec.identical ? "✓" : "✗"} ${exp.fixture} / ${ad.tool}: ${verdict} (${summary})${rec.errors ? ` ${rec.errors.map(stripAnsi).join(" ")}` : ""}`);
    }
  }
  const generatedAt = new Date().toISOString();
  const write = async (dir: string, rows: DeterminismRecord[]): Promise<void> => {
    const file = path.join(dir, "determinism.json");
    let prev: DeterminismRecord[] = [];
    try {
      prev = (JSON.parse(await readFile(file, "utf8")) as { records?: DeterminismRecord[] }).records ?? [];
    } catch {
      /* 처음 실행 */
    }
    const ran = new Set(rows.map((r) => `${r.tool}|${r.fixture}`));
    const merged = [...prev.filter((r) => !ran.has(`${r.tool}|${r.fixture}`)), ...rows];
    await mkdir(dir, { recursive: true });
    await writeFile(file, JSON.stringify({ generatedAt, profile: PROFILE, repeat, records: merged }, null, 2));
  };
  await write(PRIVATE_DIR, records);
  await write(PUBLIC_DIR, records.filter((r) => isPub(r.grade, r.tool, privTools)));
  const diff = records.filter((r) => r.identical === false).length;
  const err = records.filter((r) => r.identical === null).length;
  logger.info(`\n결정성 검사: ${records.length}건, 다름 ${diff}건, 오류 ${err}건 (${path.relative(ROOT, path.join(PRIVATE_DIR, "determinism.json"))}, 공개분 ${path.relative(ROOT, path.join(PUBLIC_DIR, "determinism.json"))})`);
}

/**
 * 도구를 재실행하지 않고 보존된 raw 출력만으로 재채점한다(채점 로직 변경 반영용).
 * results/{public,private}/raw 의 *.rawbom.json 을 순회해 어댑터의 parseRaw 로 ToolOutput 을 복원하고,
 * expected 와 대조해 점수와 리더보드를 갱신한다. 무거운 도구 실행(서버 처리가 긴 도구 등)을 피한다.
 */
async function scoreFromRaw(fixture?: string, holdout = false, strict = false, compare?: { base: string; only?: Set<string> }): Promise<void> {
  const expecteds = await loadExpected(undefined, holdout ? HOLDOUT_EXPECTED_DIR : EXPECTED_DIR);
  // 본 채점은 비공개 검증 fixture(holdout) 의 raw 를 조용히 건너뛰고, holdout 채점은 그것만 본다.
  const holdoutSet = holdout ? new Set<string>() : await holdoutNames();
  const adapters = await loadAdapters();
  const privTools = new Set(adapters.filter((a) => a.private).map((a) => a.tool));
  // 이전 결과에서 toolVersion 과 durationMs, 그리고 raw 로 복원 불가능한 평가 항목의 점수를 가져온다.
  const prev = holdout ? await loadPrevResults("holdout-scores.json", "holdout-outputs.json") : await loadPrevResults();

  // 비공개 검증 raw 는 전부 private 에 있다(공개 raw 디렉토리는 볼 필요 없음).
  const rawDirs = holdout ? [path.join(PRIVATE_DIR, "raw")] : [path.join(PUBLIC_DIR, "raw"), path.join(PRIVATE_DIR, "raw")];
  // 재채점 본체는 rescoreRawDirs(runner/rescore.ts) — 테스트(골든 재채점)와 같은 코드 경로.
  const { scores: allScores, outputs: allOutputs, rescored, zeroDrops } = await rescoreRawDirs(rawDirs, expecteds, adapters, {
    fixture,
    skipFixtures: holdoutSet,
    prevScores: prev.scores,
    prevOutputs: prev.outputs,
    quiet: compare !== undefined,
  });
  // --strict(운영 재채점용): 0 하락(구형 raw 회귀 신호)이 있으면 결과를 쓰지 않고 실패한다.
  if (strict && zeroDrops > 0) {
    logger.error(`--strict: 재채점 0 하락 ${zeroDrops}건 — raw 복원 회귀 의심. 결과를 쓰지 않고 중단한다.`);
    process.exit(1);
  }

  // 재채점한 (도구, fixture) 만 교체하고 나머지 기존 결과는 보존한다(fixture 한정 재채점에서 다른 fixture 보존).
  const ran = new Set(allOutputs.map((o) => `${o.tool}|${o.fixture}`));
  let mergedScores = [...dropToolLimited(prev.scores.filter((s) => !ran.has(`${s.tool}|${s.fixture}`)), expecteds), ...allScores];
  let mergedOutputs = [...dropToolLimited(prev.outputs.filter((o) => !ran.has(`${o.tool}|${o.fixture}`)), expecteds), ...allOutputs];

  if (holdout) {
    await mkdir(PRIVATE_DIR, { recursive: true });
    await writeFile(path.join(PRIVATE_DIR, "holdout-scores.json"), JSON.stringify(sortScores(mergedScores), null, 2));
    await writeFile(path.join(PRIVATE_DIR, "holdout-outputs.json"), JSON.stringify(withoutDiagnostics(sortOutputs(mergedOutputs)), null, 2));
    await writeDiagnostics(path.join(PRIVATE_DIR, "holdout-diagnostics.json"), mergedOutputs, "private");
    logger.info(`\n비공개 검증 재채점: raw ${rescored}건 · ${mergedScores.length}건(비공개)`);
    return;
  }

  // 자체 보고 제출(grade 3)도 보관된 raw 에서 다시 채점한다(채점 로직이 바뀌면 같이 반영되게).
  const subs = await scoreStoredSubmissions({ publicDir: PUBLIC_DIR, privateDir: PRIVATE_DIR }, roundExpecteds(expecteds.filter((e) => !holdoutSet.has(e.fixture)), mergedOutputs));
  mergedScores = replaceSubmissionRows(mergedScores, subs.scores);
  mergedOutputs = replaceSubmissionRows(mergedOutputs, subs.outputs);
  const pub2 = (grade: number, tool: string): boolean => isPub(grade, tool, privTools, subs.publicKeys);
  const pubScores = mergedScores.filter((s) => pub2(s.grade, s.tool));
  const pubOutputs = mergedOutputs.filter((o) => pub2(o.grade, o.tool));
  if (compare) {
    // --compare: 아무것도 쓰지 않고 방금 계산한 공개 점수를 기준과 대조한다.
    const picked = <T extends { fixture: string; tool: string }>(rows: T[]): T[] =>
      rows.filter((r) => (!fixture || r.fixture === fixture) && (!compare.only || compare.only.has(r.tool)));
    const base = await loadBaseline(ROOT, compare.base, path.relative(ROOT, PUBLIC_DIR)).catch((e: Error) => {
      logger.error(e.message);
      process.exit(1);
    });
    const onDisk = await loadResults(PUBLIC_DIR);
    const raw = new Set(allScores.map((s) => `${s.fixture}|${s.tool}|${s.axis}`));
    const result = compareScores(picked(base.scores), picked(pubScores));
    const before = new Map(base.outputs.map((o) => [`${o.fixture}|${o.tool}`, o.durationMs]));
    reportCompare(result, {
      base: compare.base,
      fromRaw: picked(pubScores).filter((s) => raw.has(`${s.fixture}|${s.tool}|${s.axis}`)).length,
      // 실행 시간은 다시 측정할 때마다 달라진다. 값이 같은 행은 이 사본에서 다시 재지 않은 것으로 본다.
      remeasured: base.outputs.length ? picked(onDisk.outputs).filter((o) => before.get(`${o.fixture}|${o.tool}`) !== o.durationMs).length : undefined,
    });
    if (result.different.length || result.same === 0) process.exitCode = 1;
    return;
  }
  await writeResults(PRIVATE_DIR, mergedScores, mergedOutputs);
  await writeResults(PUBLIC_DIR, pubScores, pubOutputs);
  await refreshQuality();
  const pub = pubScores.length;
  logger.info(`\n재채점: raw ${rescored}건 · 공개 ${pub}건 · 전체 ${mergedScores.length}건`);
}

/**
 * 네 취약점 도구(grype, trivy, osv-scanner, dependency-check)의 DB 캐시를 한 번에 받아
 * 동결 루트($SCAB_VULN_DB_DIR 또는 인자 경로) 아래 도구별 디렉토리에 적재하고, 동결 날짜와
 * 각 도구의 적재 결과를 snapshot.json 에 기록한다. "과거 날짜 재구성"은 불가하므로, 이 명령으로
 * "같은 날 함께 동결"한다. 각 도구 적재 실패는 개별로 로그하고 계속 진행한다(전부 실패해도 크래시하지 않는다).
 *
 * 주의: 대용량 다운로드를 수행하므로 의도적으로 실행할 때만 쓴다(CI 정기 동결 등). run/score 의 일부가 아니다.
 */
async function refreshVulnDb(targetArg?: string): Promise<void> {
  const root = targetArg ? path.resolve(targetArg) : vulnDbRoot();
  if (!root) {
    logger.error("동결 루트가 없습니다. SCAB_VULN_DB_DIR 을 설정하거나 경로를 인자로 주세요: scab vuln-db refresh <dir>");
    process.exit(1);
  }
  const grypeDir = path.join(root, "grype");
  const trivyDir = path.join(root, "trivy");
  const osvDir = path.join(root, "osv");
  const dcDir = path.join(root, "dc");
  for (const d of [grypeDir, trivyDir, osvDir, dcDir]) await mkdir(d, { recursive: true });

  const date = vulnDbDate() ?? new Date().toISOString().slice(0, 10);
  // osv-scanner 의 오프라인 DB 다운로드는 스캔 대상의 생태계에 한정된다. fixtures 전체를 대상으로 삼아
  // 벤치마크에 등장하는 생태계를 최대한 덮는다(한계: 대상에 없는 생태계 DB 는 받지 않는다).
  const osvTarget = path.join(ROOT, "fixtures");

  interface ToolMeta { loaded: boolean; error?: string; meta?: unknown; oci?: unknown; files?: Record<string, string> }
  const tools: Record<string, ToolMeta> = {};

  // grype: 동결 캐시에 DB 를 받고(db update), db status 로 빌드 시각을 읽는다.
  if (await which("grype")) {
    try {
      await run("grype", ["db", "update"], { env: { ...process.env, GRYPE_DB_CACHE_DIR: grypeDir } });
      let meta: unknown;
      try {
        const s = await run("grype", ["db", "status"], { env: { ...process.env, GRYPE_DB_CACHE_DIR: grypeDir } });
        meta = (s.stdout + s.stderr).trim().split("\n").map((l) => l.trim()).filter(Boolean);
      } catch { /* status 실패는 무시(적재는 성공) */ }
      tools.grype = { loaded: true, meta };
      logger.info(`  ✓ grype DB 적재 → ${grypeDir}`);
    } catch (e) {
      tools.grype = { loaded: false, error: stripAnsi((e as Error).message).slice(0, 300) };
      logger.warn(`  ✗ grype DB 적재 실패: ${tools.grype.error}`);
    }
  } else {
    tools.grype = { loaded: false, error: "미설치" };
    logger.info("  - grype 미설치(건너뜀)");
  }

  // trivy: 동결 캐시로 DB 만 받는다(--download-db-only). 빈 임시 디렉토리를 대상으로 둔다.
  // 적재 후 cache/db/metadata.json 의 UpdatedAt 을 빌드 시각 메타로 읽는다.
  if (await which("trivy")) {
    const tmp = await mkdtempSafe();
    const oci: Record<string, unknown> = {};
    try {
      // OCI 해시를 먼저 알아내 그 해시로 받는다. 나중에 같은 판을 다시 받는 데 쓴다(docs/methodology.md).
      oci.db = await downloadTrivyDb("db", trivyDir, (ref) => run("trivy", ["fs", "--download-db-only", "--cache-dir", trivyDir, ...ref, tmp]));
      // 이미지 안 jar(예: log4j-core) 를 매칭하려면 java-db 도 필요하다(image-log4shell fixture).
      // vuln DB 와 함께 동결해, 스캔 시 --skip-java-db-update 로도 재현되게 한다.
      oci.javaDb = await downloadTrivyDb("javaDb", trivyDir, (ref) => run("trivy", ["image", "--download-java-db-only", "--cache-dir", trivyDir, ...ref]));
      let meta: unknown;
      try {
        meta = JSON.parse(await readFile(path.join(trivyDir, "db", "metadata.json"), "utf8"));
      } catch { /* 메타 없음/형식 변경 — 무시 */ }
      tools.trivy = { loaded: true, meta, oci };
      logger.info(`  ✓ trivy DB 적재 → ${trivyDir}`);
    } catch (e) {
      tools.trivy = { loaded: false, error: stripAnsi((e as Error).message).slice(0, 300) };
      logger.warn(`  ✗ trivy DB 적재 실패: ${tools.trivy.error}`);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  } else {
    tools.trivy = { loaded: false, error: "미설치" };
    logger.info("  - trivy 미설치(건너뜀)");
  }

  // go-vulndb: BomLens 의 Go 취약점 매칭이 같은 날의 DB 를 쓰도록 vuln.go.dev 의 vulndb.zip 을 받아 둔다.
  {
    const goDir = path.join(root, "go-vulndb");
    try {
      await mkdir(goDir, { recursive: true });
      const res = await fetch(process.env.SCAB_GO_VULNDB_URL ?? "https://vuln.go.dev/vulndb.zip");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await writeFile(path.join(goDir, "vulndb.zip"), Buffer.from(await res.arrayBuffer()));
      tools["go-vulndb"] = { loaded: true, meta: { dataDate: date } };
      logger.info(`  ✓ Go 취약점 DB 적재 → ${goDir}`);
    } catch (e) {
      tools["go-vulndb"] = { loaded: false, error: stripAnsi((e as Error).message).slice(0, 300) };
      logger.warn(`  ✗ Go 취약점 DB 적재 실패: ${tools["go-vulndb"].error}`);
    }
  }

  // osv-scanner: 오프라인 DB 를 동결 캐시에 내려받는다. 스캔이 닿은 생태계만 받으므로,
  // 소스 fixture 전체(-r fixtures)에 더해 image fixture 들도 훑어 OS 패키지 생태계
  // (Debian, Alpine 등)까지 적재한다 — 1회차 동결에 Debian 이 빠져 image-debian-backport 에서
  // osv-scanner 가 측정 불능이 됐던 문제의 재발 방지.
  if (await which("osv-scanner")) {
    try {
      // 다운로드만이 목적이라 발견(exit 1)도 정상으로 본다 — runTolerant.
      const osvEnv = { ...process.env, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: osvDir };
      // 종료 코드 1(발견)과 128(패키지 없음) 밖의 실패와 인증서 오류는 적재 실패다. 종료 코드만으로는 가려지지 않는다.
      const download = async (args: string[]): Promise<boolean> => {
        const r = await runTolerant("osv-scanner", args, { env: osvEnv });
        if (isCertificateError(r.stderr)) throw new Error(`인증서 오류로 DB 를 받지 못했다: ${r.stderr.trim().split("\n").slice(-2).join(" ")}`);
        return r.exitCode === 0 || r.exitCode === 1 || r.exitCode === 128;
      };
      if (!(await download(["scan", "source", "--offline-vulnerabilities", "--download-offline-databases", "-r", osvTarget]))) throw new Error("소스 생태계 DB 다운로드가 실패했다");
      const failed: string[] = [];
      const imageRefs = (await loadExpected()).filter((e) => e.input.kind === "image").map((e) => e.input.ref);
      // 원격 소스 fixture 는 fixtures/ 아래에 코드가 없으므로 받은 사본도 훑어 그 생태계 DB 를 적재한다.
      for (const e of (await loadExpected()).filter((x) => x.input.git)) {
        const src = await ensureGitSource(e.fixture, e.input.git!).catch(() => undefined);
        if (src && !(await download(["scan", "source", "--offline-vulnerabilities", "--download-offline-databases", "-r", src]))) failed.push(e.fixture);
      }
      for (const ref of imageRefs) {
        // 이미지를 받지 못하는 환경이 있어 이미지별 실패는 기록만 한다.
        if (!(await download(["scan", "image", "--offline-vulnerabilities", "--download-offline-databases", ref]))) {
          failed.push(ref);
          logger.warn(`  · osv-scanner 생태계 적재 실패(계속): ${ref}`);
        }
      }
      // 다운로드 실패(네트워크, 프록시)가 정상 종료로 보일 수 있어, 소스 생태계 DB 가 실제로 있는지 확인한다.
      const { readdir } = await import("node:fs/promises");
      const ecos = await readdir(path.join(osvDir, "osv-scalibr")).catch(() => [] as string[]);
      const missing = ["npm", "PyPI", "Maven", "Go"].filter((e) => !ecos.includes(e));
      if (missing.length) throw new Error(`소스 생태계 DB 가 없다(${missing.join(", ")}). 네트워크나 프록시를 확인한다`);
      tools.osv = { loaded: true, meta: { imageRefs, ecosystems: ecos, ...(failed.length ? { failed } : {}) } };
      logger.info(`  ✓ osv-scanner DB 적재(이미지 생태계 ${imageRefs.length}건 포함) → ${osvDir}`);
    } catch (e) {
      tools.osv = { loaded: false, error: stripAnsi((e as Error).message).slice(0, 300) };
      logger.warn(`  ✗ osv-scanner DB 적재 실패: ${tools.osv.error}`);
    }
  } else {
    tools.osv = { loaded: false, error: "미설치" };
    logger.info("  - osv-scanner 미설치(건너뜀)");
  }

  // dependency-check: NVD 데이터만 갱신한다(--updateonly). NVD API 키(SCAB 환경)가 있으면 빠르다.
  // 키가 없으면 갱신이 몇 시간 걸리거나 실패하므로, SCAB_VULN_DB_REUSE_DC 로 이전 스냅샷의 dc 데이터를
  // 그대로 복사해 쓸 수 있다. 이 경우 dependency-check 만 이전 날짜 데이터라는 사실을 snapshot.json 에 남긴다.
  const reuseDc = process.env.SCAB_VULN_DB_REUSE_DC?.trim();
  if (reuseDc) {
    try {
      const { cp } = await import("node:fs/promises");
      await cp(path.resolve(reuseDc), dcDir, { recursive: true });
      // 실제 데이터 날짜는 원본 스냅샷의 dataDate(없으면 그 스냅샷 날짜)를 이어받는다. 리더보드가 이 날짜를 표시한다.
      let dataDate: string | undefined;
      try {
        const src = JSON.parse(await readFile(path.join(path.dirname(path.resolve(reuseDc)), "snapshot.json"), "utf8")) as { date?: string; tools?: { dc?: { meta?: { dataDate?: string } } } };
        dataDate = src.tools?.dc?.meta?.dataDate ?? src.date;
      } catch {
        /* 원본 스냅샷 기록 없음 — 날짜 미상 */
      }
      tools.dc = { loaded: true, meta: { reusedFrom: path.resolve(reuseDc), dataDate, note: "NVD 갱신 없이 이전 스냅샷 데이터 재사용" } };
      logger.info(`  ✓ dependency-check 데이터 재사용(${reuseDc}) → ${dcDir}`);
    } catch (e) {
      tools.dc = { loaded: false, error: stripAnsi((e as Error).message).slice(0, 300) };
      logger.warn(`  ✗ dependency-check 데이터 재사용 실패: ${tools.dc.error}`);
    }
  } else if (await which("dependency-check")) {
    // NVD_API_KEY 가 있으면 권한 600 의 임시 설정 파일로 넘긴다(명령줄 인자는 프로세스 목록에 보인다).
    const nvdKey = process.env.NVD_API_KEY?.trim();
    let propDir: string | undefined;
    try {
      const args = ["--updateonly", "--data", dcDir];
      if (nvdKey) {
        propDir = await mkdtempSafe();
        const propFile = path.join(propDir, "dc.properties");
        await writeFile(propFile, `nvd.api.key=${nvdKey}\n`, { mode: 0o600 });
        args.push("--propertyfile", propFile);
      } else {
        logger.warn("  · NVD_API_KEY 없음: dependency-check 갱신이 몇 시간 걸리거나 실패할 수 있다");
      }
      const update = await runTolerant("dependency-check", args, { timeoutMs: 60 * 60 * 1000 });
      if (update.exitCode !== 0 || isCertificateError(`${update.stdout}\n${update.stderr}`)) {
        throw new Error(`NVD 갱신이 실패했다(${update.timedOut ? "시간 초과" : `종료 코드 ${update.exitCode ?? update.signal}`}). NVD 접속, 인증서, API 키를 확인한다`);
      }
      // 갱신이 실패해도(NVD 접속 불가, 인증서 오류 등) 빈 DB 파일이 남고 종료 코드를 무시하므로, 크기로 확인한다.
      // NVD 전체를 담은 DB 는 수백 MB 이고, 빈 DB 는 수십 KB 다.
      const { stat } = await import("node:fs/promises");
      const dbSize = await stat(path.join(dcDir, "odc.mv.db")).then((s) => s.size).catch(() => 0);
      if (dbSize < 50 * 1024 * 1024) throw new Error(`NVD 데이터가 비어 있다(odc.mv.db ${Math.round(dbSize / 1024)}KB). NVD 접속, 인증서, API 키를 확인한다`);
      tools.dc = { loaded: true, meta: { dataDate: date } };
      logger.info(`  ✓ dependency-check 데이터 적재 → ${dcDir}`);
    } catch (e) {
      tools.dc = { loaded: false, error: stripAnsi((e as Error).message).slice(0, 300) };
      logger.warn(`  ✗ dependency-check 데이터 적재 실패: ${tools.dc.error}`);
    } finally {
      if (propDir) await (await import("node:fs/promises")).rm(propDir, { recursive: true, force: true });
    }
  } else {
    tools.dc = { loaded: false, error: "미설치" };
    logger.info("  - dependency-check 미설치(건너뜀)");
  }

  // cve-bin-tool: HOME 을 동결 디렉토리로 돌려 $HOME/.cache/cve-bin-tool/cve.db 를 만든다(어댑터가 같은 HOME 으로 읽는다).
  // 기본으로 NVD(API 2.0)와 Red Hat 데이터만 쓴다. OSV 소스는 gsutil 을 요구하고, curl 소스는 curl 제품 전용이며,
  // GitLab 권고와 PURL2CPE 는 큰 압축 파일을 받다가 프록시 환경에서 끊긴다(SCAB_CBT_DISABLE 로 바꿀 수 있다).
  if (await which("cve-bin-tool")) {
    const cbtHome = path.join(root, "cve-bin-tool", "home");
    const empty = await mkdtempSafe();
    try {
      await mkdir(cbtHome, { recursive: true });
      const disable = process.env.SCAB_CBT_DISABLE?.trim() || "OSV,CURL,EPSS,GAD,PURL2CPE";
      // NVD 1.1 JSON 피드가 폐기돼 미러(json-mirror)가 비어 있다. NVD API 2.0 을 쓰고, 키(NVD_API_KEY 환경변수)가 있으면 빨라진다.
      const update = await runTolerant("cve-bin-tool", ["-u", "now", "-n", "api2", "-d", disable, "--disable-version-check", empty], {
        env: { ...process.env, HOME: cbtHome },
        timeoutMs: 2 * 60 * 60 * 1000,
      });
      if (update.exitCode !== 0 || isCertificateError(`${update.stdout}\n${update.stderr}`)) {
        throw new Error(`DB 갱신이 실패했다(${update.timedOut ? "시간 초과" : `종료 코드 ${update.exitCode ?? update.signal}`}). 접속과 인증서를 확인한다`);
      }
      const { stat } = await import("node:fs/promises");
      const dbSize = await stat(path.join(cbtHome, ".cache", "cve-bin-tool", "cve.db")).then((s) => s.size).catch(() => 0);
      // Red Hat 데이터만 들어가도 70MB 남짓이라, NVD 까지 들어갔는지 보려면 기준을 높게 둔다.
      if (dbSize < 200 * 1024 * 1024) throw new Error(`cve.db 에 NVD 데이터가 없다(${Math.round(dbSize / 1024)}KB). 접속과 인증서를 확인한다`);
      tools["cve-bin-tool"] = { loaded: true, meta: { dataDate: date, disabledSources: disable } };
      logger.info(`  ✓ cve-bin-tool DB 적재 → ${cbtHome}`);
    } catch (e) {
      tools["cve-bin-tool"] = { loaded: false, error: stripAnsi((e as Error).message).slice(0, 300) };
      logger.warn(`  ✗ cve-bin-tool DB 적재 실패: ${tools["cve-bin-tool"].error}`);
    } finally {
      await rm(empty, { recursive: true, force: true });
    }
  }

  // 도구별 DB 파일의 해시. 복원한 DB 가 같은 것인지 대조하는 데 쓴다.
  await recordFileHashes(root, tools);

  const snapshot = { date, generatedAt: new Date().toISOString(), root, tools };
  await writeFile(path.join(root, "snapshot.json"), JSON.stringify(snapshot, null, 2));
  const ok = Object.values(tools).filter((t) => t.loaded).length;
  const failures = vulnDbFailures(tools);
  if (failures.length) {
    // snapshot.json 은 남기되 명령은 실패로 끝낸다. 일부 DB 가 빠진 채 측정이 이어지지 않게 한다.
    logger.error(`\n동결 실패: ${date} · 적재하지 못한 DB ${failures.join(", ")} · ${path.join(root, "snapshot.json")}`);
    process.exitCode = 1;
    return;
  }
  logger.info(`\n동결 완료: ${date} · 적재 성공 ${ok}/${Object.keys(tools).length} · ${path.join(root, "snapshot.json")}`);
  logger.info("스캔 시 같은 SCAB_VULN_DB_DIR 을 설정하면 네 도구가 이 스냅샷을 쓴다.");
}

/** 공개 목록(reports/vuln-db-archive.json)에 따라 한 회차의 취약점 DB 를 복원한다. */
async function restoreVulnDb(args: string[]): Promise<void> {
  const fromAt = args.indexOf("--from");
  const from = fromAt >= 0 ? args[fromAt + 1] : undefined;
  const [round, dir] = args.filter((a, i) => !a.startsWith("--") && (fromAt < 0 || i !== fromAt + 1));
  if (!round || (fromAt >= 0 && !from)) {
    logger.error("usage: scab vuln-db restore <YYYY-MM> [dir] [--from <dir>]");
    process.exit(1);
  }
  try {
    const list = await loadArchiveList(path.join(ROOT, "reports", "vuln-db-archive.json"));
    const target = path.resolve(dir ?? path.join(ROOT, `.vuln-db-${list[round]?.dbSnapshot ?? round}`));
    const report = await restoreRound(list, round, target, { from: from ? path.resolve(from) : undefined });
    logger.info(`\nRestored into: ${target}`);
    for (const r of report.restored) logger.info(`  ✓ restored: ${r.db} (used by ${r.tools.join(", ")})`);
    const note = (m: { db: string; reason: string; tools: string[] }): string => `${m.db}: ${m.reason}. Cannot be measured again with the round's database: ${m.tools.join(", ")}`;
    const excluded = report.missing.filter((m) => m.excluded);
    const skipped = report.missing.filter((m) => !m.excluded);
    for (const m of excluded) logger.info(`  - not distributed (expected): ${note(m)}`);
    for (const m of skipped) logger.warn(`  ! skipped: ${note(m)}`);
    for (const f of report.failed) logger.error(`  ✗ failed: ${f.db}: ${f.reason}`);
    if (report.failed.length) process.exitCode = 1;
    const status = report.failed.length ? `FAILED (${report.failed.length} database(s) failed)` : skipped.length ? `INCOMPLETE (${skipped.length} database(s) skipped)` : "OK";
    logger.info(`Result: ${status}. ${report.restored.length} restored, ${excluded.length} not distributed by design.`);
    logger.info(`To measure, set SCAB_VULN_DB_DIR=${target} SCAB_VULN_DB_DATE=${list[round]!.dbSnapshot}`);
  } catch (e) {
    logger.error((e as Error).message);
    process.exitCode = 1;
  }
}

/** 임시 빈 디렉토리를 만든다(trivy --download-db-only 의 대상용). */
async function mkdtempSafe(): Promise<string> {
  const { mkdtemp } = await import("node:fs/promises");
  return mkdtemp(path.join(os.tmpdir(), "scab-vulndb-"));
}

/** 회차 이름과 결과 게시일(reports/highlights.json), 그 회차의 취약점 DB 동결일(results/public/run-info.json). */
async function roundMeta(): Promise<{ round?: string; dbSnapshot?: string; published?: string; submissionsClosed?: string }> {
  const j = async (f: string): Promise<Record<string, unknown>> => JSON.parse(await readFile(f, "utf8").catch(() => "{}")) as Record<string, unknown>;
  const hl = await j(path.join(ROOT, "reports", "highlights.json"));
  const ri = await j(path.join(PUBLIC_DIR, "run-info.json"));
  return { round: typeof hl.round === "string" ? hl.round : undefined, dbSnapshot: typeof ri.dbSnapshot === "string" ? ri.dbSnapshot : undefined, published: typeof hl.published === "string" ? hl.published : undefined, submissionsClosed: typeof hl.submissionsClosed === "string" ? hl.submissionsClosed : undefined };
}

/**
 * 자체 보고(grade 3) 제출 명령. docs/vendor-submission.md 참조.
 *   submission inputs [--out <file>]          회차의 공개 fixture 입력 목록(JSON)
 *   submission prepare <dir> [--only a,b]     모든 입력을 <dir> 에 준비(원격 소스는 받아 해시 대조)
 *   submission hash <dir>                     raw 의 sha256 을 매니페스트에 채운다(없으면 틀을 만든다)
 *   submission check <dir> [--round R]        매니페스트와 raw 를 검사하고 점수 미리보기(아무것도 쓰지 않는다)
 *   submission import <dir> [--private] [--results <dir>] [--allow-late]   운영자: 결과에 넣고 리더보드를 다시 만든다
 *   submission list [--results <dir>]         보관된 제출(도구마다 현재 쓰는 것)
 */
async function submissionCommand(args: string[]): Promise<void> {
  const sub = args[0];
  const arg = (flag: string): string | undefined => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
  const flagVals = new Set(["--out", "--only", "--round", "--results"].map((f) => arg(f)).filter((x): x is string => !!x));
  const target = args.slice(1).find((a) => !a.startsWith("--") && !flagVals.has(a));
  // 제출 대상은 이번 회차에 측정한 공개 fixture 다(공개 결과의 도구 행 기준).
  const pubOutputs = JSON.parse(await readFile(path.join(PUBLIC_DIR, "outputs.json"), "utf8").catch(() => "[]")) as OutRow[];
  const expecteds = roundExpecteds(await loadExpected(), pubOutputs);
  const meta = await roundMeta();
  const resultsRoot = arg("--results") ? path.resolve(arg("--results")!) : undefined;
  const pubDir = resultsRoot ? path.join(resultsRoot, "public") : PUBLIC_DIR;
  const privDir = resultsRoot ? path.join(resultsRoot, "private") : PRIVATE_DIR;
  const need = (what: string): string => {
    if (!target) { logger.error(`usage: scab submission ${sub} <${what}>`); process.exit(1); }
    return path.resolve(target);
  };
  if (sub === "inputs") {
    const m = await fixtureInputs(ROOT, expecteds, meta);
    const text = JSON.stringify(m, null, 2) + "\n";
    const out = arg("--out");
    if (out) {
      await writeFile(path.resolve(out), text);
      logger.info(`${m.fixtures.length} fixture inputs for round ${m.round ?? "?"} written to ${out}`);
    } else process.stdout.write(text);
  } else if (sub === "prepare") {
    const dir = need("output dir");
    const only = arg("--only") ? new Set(arg("--only")!.split(",").map((s) => s.trim())) : undefined;
    const m = await fixtureInputs(ROOT, expecteds, meta);
    const r = await prepareInputs(ROOT, dir, m, expecteds, { only });
    for (const f of r.failed) logger.error(`  x ${f.fixture}: ${f.error}`);
    logger.info(`prepared ${r.prepared.length} inputs in ${dir} (inputs.json lists kind, build target and sha256 of each)${r.failed.length ? `, ${r.failed.length} failed` : ""}`);
    if (r.failed.length) process.exit(1);
  } else if (sub === "hash") {
    const dir = need("submission dir");
    const r = await hashSubmission(dir);
    logger.info(`${r.created ? "created" : "updated"} ${path.join(dir, MANIFEST_FILE)} with sha256 of ${(r.manifest.raws as unknown[]).length} raw files. Fill in the remaining fields, then run: submission check ${target}`);
  } else if (sub === "check") {
    const dir = need("submission dir");
    const loaded = await loadSubmission(dir, { expecteds, round: arg("--round") ?? meta.round, dbSnapshot: meta.dbSnapshot, submissionsClosed: meta.submissionsClosed });
    const ok = !loaded.problems.some((p) => p.level === "error");
    reportCheck(loaded, loaded.parsed.size ? scoreSubmission(loaded, expecteds) : undefined);
    if (!ok) process.exit(1);
  } else if (sub === "import") {
    const dir = need("submission dir");
    const isPrivate = args.includes("--private");
    const into = isPrivate ? privDir : pubDir;
    const { dest } = await importSubmission(dir, { expecteds, round: meta.round, dbSnapshot: meta.dbSnapshot, submissionsClosed: meta.submissionsClosed, allowLate: args.includes("--allow-late") }, { resultsDir: into }).catch((e: Error) => {
      logger.error(e.message);
      process.exit(1);
    });
    const privTools = new Set((await loadAdapters()).filter((a) => a.private).map((a) => a.tool));
    const r = await refreshSubmissionResults({ publicDir: pubDir, privateDir: privDir }, expecteds, privTools);
    logger.info(`imported into ${path.relative(ROOT, dest) || dest} (${isPrivate ? "private" : "public"}); results: public ${r.pub}, all ${r.total}; active submissions: ${r.submissions.map((s) => `${s.key} ${s.manifest.round}${s.public ? "" : " (private)"}`).join(", ")}`);
    if (resultsRoot) await buildSite(isPrivate, path.join(into, "site"), undefined, { publicDir: pubDir, privateDir: privDir });
    else await buildSite(isPrivate);
  } else if (sub === "list") {
    for (const [label, d] of [["public", pubDir], ["private", privDir]] as const) {
      for (const a of await activeSubmissions(d)) logger.info(`${label}  ${a.tool}  round ${a.round}  ${path.relative(d, a.dir)}  (${a.history} submission${a.history > 1 ? "s" : ""} in this round)`);
    }
  } else {
    logger.error("usage: scab submission <inputs [--out file]|prepare <dir> [--only a,b]|hash <dir>|check <dir> [--round YYYY-MM]|import <dir> [--private] [--results dir] [--allow-late]|list [--results dir]>");
    process.exit(1);
  }
}

/**
 * 게시 전 점검(runner/gate.ts). 공개 결과에서 의심 칸을 찾아 gate-decisions.json 의 판정을 붙이고
 * gate-report.json 을 쓴다. 판정하지 않은 칸이 있으면 종료 코드 1(site --deploy 도 막힌다).
 * 기준 결과는 --baseline-ref <git ref>(그 시점의 공개 outputs.json) 또는 --baseline <파일>로 준다.
 */
async function gateCommand(args: string[]): Promise<void> {
  const { findSuspects, applyDecisions } = await import("./gate.js");
  const { execFileSync } = await import("node:child_process");
  const arg = (flag: string): string | undefined => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
  const outputsPath = path.join(PUBLIC_DIR, "outputs.json");
  const outputsText = await readFile(outputsPath, "utf8");
  let baseline: OutRow[] | undefined;
  let baselineLabel: string | null = null;
  const ref = arg("--baseline-ref");
  const file = arg("--baseline");
  if (ref) {
    const rel = path.relative(ROOT, outputsPath);
    baseline = JSON.parse(execFileSync("git", ["show", `${ref}:${rel}`], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })) as OutRow[];
    baselineLabel = `git:${ref}`;
  } else if (file) {
    baseline = JSON.parse(await readFile(file, "utf8")) as OutRow[];
    baselineLabel = path.basename(file);
  }
  const decisionsPath = path.join(PUBLIC_DIR, "gate-decisions.json");
  let decisions: import("./gate.js").GateDecision[] = [];
  try { decisions = JSON.parse(await readFile(decisionsPath, "utf8")); } catch { /* 판정 파일이 아직 없다 */ }
  const report = applyDecisions(findSuspects(await loadExpected(), JSON.parse(outputsText) as OutRow[], baseline), decisions, outputsText, baselineLabel);
  await writeFile(path.join(PUBLIC_DIR, "gate-report.json"), JSON.stringify(report, null, 2) + "\n");
  for (const s of report.suspects) {
    const d = "decision" in s && s.decision ? `판정 ${s.decision.verdict}: ${s.decision.note}` : "판정 없음";
    logger.info(`  ${s.reason.padEnd(10)} ${s.fixture} / ${s.tool} ${s.toolVersion}: ${s.detail} (${d})`);
  }
  logger.info(`gate: 의심 칸 ${report.suspects.length}, 판정 없음 ${report.undecided} (기준 ${baselineLabel ?? "없음"})`);
  if (report.undecided > 0) process.exit(1);
}

/**
 * 비공개 검증 fixture 해시 목록.
 * holdout-hashes [--out <file>] [--round YYYY-MM]: 공개 목록(fixture 이름, 파일 수, 묶음 해시)을 --out(기본 results/public/holdout-hashes.json)에,
 *   파일별 상세 목록을 results/private/holdout-hashes-files.json 에 쓴다.
 * holdout-hashes verify <holdout-fixture> <public-fixture> [--list <file>]: 공개 fixture 로 옮긴 뒤의 파일이 목록과 같은지 확인한다.
 *   --list 는 공개 목록이나 상세 목록(기본은 상세 목록이 있으면 그것, 없으면 공개 목록). 다르면 종료 코드 1.
 */
async function holdoutHashesCommand(args: string[]): Promise<void> {
  const arg = (flag: string): string | undefined => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
  const detailPath = path.join(PRIVATE_DIR, HOLDOUT_HASH_DETAIL_FILE);
  if (args[0] === "verify") {
    const [holdoutName, publicName] = args.slice(1).filter((a, i, all) => !a.startsWith("--") && all[i - 1] !== "--list");
    if (!holdoutName || !publicName) {
      logger.error("usage: scab holdout-hashes verify <holdout-fixture> <public-fixture> [--list file]");
      process.exit(1);
    }
    const listFile = arg("--list") ?? (await readFile(detailPath).then(() => detailPath, () => path.join(PUBLIC_DIR, HOLDOUT_HASHES_FILE)));
    const list = JSON.parse(await readFile(listFile, "utf8")) as PublicList;
    const res = await verifyTransition(list, holdoutName, ROOT, path.join(EXPECTED_DIR, `${publicName}.json`)).catch((e: Error) => {
      logger.error(e.message);
      process.exit(1);
    });
    if (res.ok) {
      logger.info(`${holdoutName} -> ${publicName}: 일치(파일 ${res.actual.files}개, 묶음 해시 ${res.actual.bundle})`);
    } else {
      logger.error(`${holdoutName} -> ${publicName}: 불일치. 목록 파일 ${res.expected.files}개 ${res.expected.bundle}, 현재 파일 ${res.actual.files}개 ${res.actual.bundle}`);
      for (const p of res.changed ?? []) logger.error(`  달라진 경로: ${p}`);
      process.exit(1);
    }
    return;
  }
  const out = path.resolve(arg("--out") ?? path.join(PUBLIC_DIR, HOLDOUT_HASHES_FILE));
  const { pub, detail } = await buildHoldoutHashes(ROOT, HOLDOUT_EXPECTED_DIR, arg("--round")).catch((e: Error) => {
    logger.error(e.message);
    process.exit(1);
  });
  if (!pub.fixtures.length) {
    logger.error("비공개 검증 정답이 없습니다(expected/holdout/*.json, 보유자만 생성 가능).");
    process.exit(1);
  }
  await mkdir(path.dirname(out), { recursive: true });
  await writeFile(out, JSON.stringify(pub, null, 2) + "\n");
  await mkdir(PRIVATE_DIR, { recursive: true });
  await writeFile(detailPath, JSON.stringify(detail, null, 2) + "\n");
  const digest = createHash("sha256").update(await readFile(out)).digest("hex");
  logger.info(`비공개 검증 fixture ${pub.fixtures.length}개: 공개 목록 ${path.relative(ROOT, out) || out}(sha256 ${digest}), 상세 목록 ${path.relative(ROOT, detailPath)}`);
}

const cmd = process.argv[2];
const rest = process.argv.slice(3);
const usePrivate = rest.includes("--private");
const onlyIdx = rest.indexOf("--only");
const onlyVal = onlyIdx >= 0 ? rest[onlyIdx + 1] : undefined;
const only = onlyVal ? new Set(onlyVal.split(",").map((s) => s.trim())) : undefined;
const holdoutFlag = rest.includes("--holdout");
const nextFlag = rest.includes("--next");
const compareIdx = rest.indexOf("--compare");
const compareVal = compareIdx >= 0 ? rest[compareIdx + 1] : undefined;
const fixture = rest.find((a, i) => !a.startsWith("--") && rest[i - 1] !== "--only" && rest[i - 1] !== "--compare");
// 부분 실행(fixture 지정 또는 --only)은 병합이 기본이다 — 아니면 scores.json 이 그 실행분만으로
// 덮여 다른 fixture·도구 점수가 조용히 사라진다(score 명령은 원래 항상 병합이라 이제 대칭).
// 전체 실행은 기존대로 전체 교체. --no-merge 로 부분 실행에서도 교체를 강제할 수 있다.
const merge = rest.includes("--merge") || ((fixture !== undefined || only !== undefined) && !rest.includes("--no-merge"));

// --next 를 모르는 명령에 주면 조용히 본 fixture 를 처리하게 되므로 막는다.
if (nextFlag && (!["run", "truth-check"].includes(cmd ?? "") || holdoutFlag)) {
  logger.error("--next 는 run 과 truth-check 에서만 쓰고 --holdout 과 함께 쓰지 않습니다");
  process.exit(1);
}

/** truth-check 가 보는 정답 디렉토리. 기본은 본 fixture 와 다음 회차 fixture 둘 다다. */
const truthDirs = holdoutFlag ? [HOLDOUT_EXPECTED_DIR]
  : nextFlag ? [NEXT_EXPECTED_DIR]
  : [EXPECTED_DIR, ...(existsSync(NEXT_EXPECTED_DIR) ? [NEXT_EXPECTED_DIR] : [])];

if (cmd === "run") {
  await runAll(fixture, only, merge, holdoutFlag ? "holdout" : nextFlag ? "next" : "main");
  if (!holdoutFlag && !nextFlag) await buildSite(usePrivate);
} else if (cmd === "next" && rest[0] === "list") {
  for (const n of nextFixtureNames(ROOT)) logger.info(n);
} else if (cmd === "next" && rest[0] === "promote") {
  let moved;
  try {
    moved = promoteNext(ROOT, rest.slice(1).filter((a) => !a.startsWith("--")));
  } catch (e) {
    logger.error((e as Error).message);
    process.exit(1);
  }
  for (const p of moved) {
    logger.info(`${p.fixture}: ${p.moved.join(", ")} (경로를 고친 파일 ${p.rewritten.length}개)`);
    for (const f of p.leftover) logger.warn(`  ${f} 에 next/ 경로가 남아 있다. 확인한다`);
  }
  logger.info("옮긴 것은 색인에만 있다(커밋하지 않음). 이어서 runner/site.ts 의 FIXTURE_ECO, docs/fixtures.md 와 docs/fixtures.ko.md 표, `npx tsx scripts/audit-fixtures.ts` 를 고치고 npm run check 로 확인한다.");
} else if (cmd === "determinism") {
  const repIdx = rest.indexOf("--repeat");
  const repeat = repIdx >= 0 ? Number(rest[repIdx + 1]) : 2;
  if (!Number.isInteger(repeat) || repeat < 2) { logger.error("--repeat 는 2 이상의 정수여야 합니다"); process.exit(1); }
  const fx = rest.find((a, i) => !a.startsWith("--") && rest[i - 1] !== "--only" && rest[i - 1] !== "--repeat");
  await runDeterminism(fx, only, repeat);
} else if (cmd === "score" && compareIdx >= 0) {
  if (!compareVal || compareVal.startsWith("--") || holdoutFlag) {
    logger.error("usage: scab score [fixture] [--only tool,tool] --compare <folder|git ref> (not with --holdout)");
    process.exit(1);
  }
  await scoreFromRaw(fixture, false, false, { base: compareVal, only });
} else if (cmd === "score") {
  await scoreFromRaw(fixture, holdoutFlag, rest.includes("--strict"));
  if (!holdoutFlag) await buildSite(usePrivate);
} else if (cmd === "quality") {
  await refreshQuality();
  await buildSite(usePrivate);
} else if (cmd === "site" && rest.includes("--deploy")) {
  // 공개 리더보드를 외부 정적 사이트용 묶음으로 만든다. 영어판은 <dir>/, 한국어판은 <dir>/ko/ 에 둔다.
  // 인자: --deploy <출력 디렉터리> [--home <url>] [--home-label <이름>] [--home-ko <url>] [--home-label-ko <이름>]
  // 한국어판 홈 링크는 --home-ko 가 없으면 --home 을, 이름은 --home-label-ko 가 없으면 --home-label(둘 다 없으면 "홈")을 쓴다.
  const arg = (flag: string): string | undefined => { const i = rest.indexOf(flag); return i >= 0 ? rest[i + 1] : undefined; };
  const out = arg("--deploy");
  if (!out) { logger.error("usage: scab site --deploy <dir> [--home <url>] [--home-label <name>] [--home-ko <url>] [--home-label-ko <name>]"); process.exit(1); }
  const home = arg("--home") ?? "/";
  const homeLabel = arg("--home-label");
  await deploySite(path.resolve(out), {
    home,
    homeLabel: homeLabel ?? "Home",
    homeKo: arg("--home-ko") ?? home,
    homeLabelKo: arg("--home-label-ko") ?? homeLabel ?? "홈",
  });
} else if (cmd === "site") {
  await buildSite(usePrivate);
} else if (cmd === "gate") {
  await gateCommand(rest);
} else if (cmd === "truth-check" && rest.includes("--vulns")) {
  // 취약점 정답 재검증: 정답 컴포넌트를 동결 OSV DB 로 전수 조회해 정답의 CVE 목록과 비교한다.
  // DB 는 --db <동결 루트> 또는 SCAB_VULN_DB_DIR. --json <파일> 이면 결과 전체를 JSON 으로 쓴다. 차이가 있거나 조회하지 못한 컴포넌트가 있으면 종료 코드 1.
  const valueOf = (flag: string) => { const i = rest.indexOf(flag); return i >= 0 ? rest[i + 1] : undefined; };
  const target = rest.find((a, i) => !a.startsWith("--") && rest[i - 1] !== "--db" && rest[i - 1] !== "--json");
  const dbRoot = valueOf("--db") ?? vulnDbRoot();
  if (!dbRoot) { logger.error("동결 DB 루트가 없습니다. --db <dir> 또는 SCAB_VULN_DB_DIR 을 주세요."); process.exit(1); }
  const { vulnRecheck, hasDiff } = await import("./vuln-truth.js");
  const res = (await Promise.all(truthDirs.map((d) => vulnRecheck(ROOT, d, path.resolve(dbRoot), target)))).flat();
  const jsonOut = valueOf("--json");
  if (jsonOut) await writeFile(jsonOut, JSON.stringify(res, null, 2) + "\n");
  const diff = res.filter(hasDiff);
  const failed = res.filter((r) => r.skipped.length);
  logger.info(`truth-check --vulns: fixture ${res.length}, 차이 있음 ${diff.length}(vulnComplete ${diff.filter((r) => r.vulnComplete).length}), 조회 못한 컴포넌트가 있음 ${failed.length}(vulnComplete ${failed.filter((r) => r.vulnComplete).length})`);
  if (diff.length || failed.length) process.exit(1);
} else if (cmd === "truth-check") {
  // 정답 재도출 대조. 불일치나 스크립트 실패가 하나라도 있으면 종료 코드 1.
  const { truthCheck } = await import("./truth.js");
  const res = [];
  for (const d of truthDirs) res.push(...await truthCheck(ROOT, d, fixture));
  if (fixture && res.length === 0) { logger.error(`정답 데이터가 없습니다(${fixture}.json).`); process.exit(1); }
  const bad = res.filter((r) => r.status === "mismatch" || r.status === "script-failed");
  const none = res.filter((r) => r.status === "no-script").length;
  logger.info(`truth-check: 일치 ${res.length - bad.length - none}, 불일치 또는 실패 ${bad.length}, 스크립트 없음 ${none}`);
  if (bad.length) process.exit(1);
} else if (cmd === "fixture-path" && fixture) {
  // fixture 의 입력 경로를 표준 출력에 한 줄로 낸다. 원격 소스 fixture 는 받아서 해시를 대조한 새 사본의 경로다.
  // 정답 재도출 스크립트(truth/<fixture>/derive.sh)가 이 경로를 복사해 빌드한다.
  // 다음 회차 fixture 의 재도출 스크립트도 이 명령으로 입력 경로를 얻는다.
  const [exp] = [...await loadExpected(fixture), ...await loadExpected(fixture, NEXT_EXPECTED_DIR)];
  if (!exp) { logger.error(`정답 데이터가 없습니다(expected/${fixture}.json).`); process.exit(1); }
  try {
    process.stdout.write(`${await inputPath(exp)}\n`);
  } catch (e) {
    logger.error((e as Error).message);
    process.exit(1);
  }
} else if (cmd === "holdout-hashes") {
  await holdoutHashesCommand(rest);
} else if (cmd === "submission") {
  await submissionCommand(rest);
} else if (cmd === "vuln-db" && rest[0] === "refresh") {
  // 동결 대상 디렉토리는 'refresh' 뒤의 첫 비플래그 인자(없으면 SCAB_VULN_DB_DIR).
  const target = rest.slice(1).find((a) => !a.startsWith("--"));
  await refreshVulnDb(target);
} else if (cmd === "vuln-db" && rest[0] === "restore") {
  await restoreVulnDb(rest.slice(1));
} else {
  logger.error("usage: scab <run [fixture] [--private] [--only tool,tool] [--no-merge] [--holdout|--next]|next <list|promote [name...]>|score [fixture] [--private] [--holdout] [--strict] [--only tool,tool --compare <folder|ref>]|quality [--private]|site [--private]|determinism [fixture,fixture] [--only tool,tool] [--repeat N]|gate [--baseline-ref <ref>|--baseline <file>]|truth-check [fixture] [--next]|fixture-path <fixture>|submission <check|hash|import|inputs|prepare|list> ...|holdout-hashes [--out file] [--round YYYY-MM]|holdout-hashes verify <holdout-fixture> <public-fixture> [--list file]|vuln-db refresh [dir]|vuln-db restore <YYYY-MM> [dir] [--from <dir>]> (부분 실행은 기본 병합, --no-merge 로 전체 교체 / --strict 는 재채점 0 하락 시 실패)");
  process.exit(1);
}
