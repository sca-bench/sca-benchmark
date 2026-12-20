// 공식 측정 워크플로(.github/workflows/measure.yml)의 결과 합치기.
// 도구마다 따로 돈 작업은 커밋된 결과에 자기 도구 행만 바꾼 results/public 을 결과물로 올린다.
// 이 스크립트는 그 결과물들에서 각 도구의 scores, outputs 행과 raw 파일만 가져와 기준 디렉터리에 합친다.
// 점수는 측정 때 계산한 것을 그대로 쓰고, 합친 결과가 raw 재채점과 같은지는 `npm run check` 의 골든 재채점이 확인한다.
// (`score` 명령은 이전 결과를 results/private 에서 읽는데 CI 에는 그것이 없어 도구 버전 등이 빠지므로 쓰지 않는다.)
//
// 사용: npx tsx scripts/merge-tool-results.ts <결과물 루트> [기준 디렉터리=results/public]
//   결과물 루트 아래 results-<tool>/ 디렉터리마다 scores.json, outputs.json, run-info.json, raw/ 가 있어야 한다.
import { existsSync } from "node:fs";
import { copyFile, readdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Score } from "../core/schema.js";
import { countTransientErrors, readDiagnostics, writeDiagnostics, type OutRow } from "../runner/rescore.js";
import { logger } from "../core/log.js";

const PREFIX = "results-";

/** raw 파일 이름이 이 도구의 것인지. 이름 규칙은 <fixture>__<tool>.<확장자> 이다. */
export function isToolRaw(file: string, tool: string): boolean {
  return file.includes(`__${tool}.`);
}

export interface MergeSummary {
  tools: string[];
  rows: Record<string, number>;
  scores: Record<string, number>;
  rawFiles: Record<string, number>;
}

export async function mergeToolResults(artifactsRoot: string, baseDir: string): Promise<MergeSummary> {
  const dirs = (await readdir(artifactsRoot, { withFileTypes: true }))
    .filter((d) => d.isDirectory() && d.name.startsWith(PREFIX))
    .map((d) => d.name)
    .sort();
  if (!dirs.length) throw new Error(`${artifactsRoot} 에 ${PREFIX}<tool> 결과물이 없습니다`);

  const baseRaw = path.join(baseDir, "raw");
  let outputs = JSON.parse(await readFile(path.join(baseDir, "outputs.json"), "utf8")) as OutRow[];
  let scores = JSON.parse(await readFile(path.join(baseDir, "scores.json"), "utf8")) as Score[];
  let diagnostics = await readDiagnostics(path.join(baseDir, "diagnostics.json"));
  const summary: MergeSummary = { tools: [], rows: {}, scores: {}, rawFiles: {} };

  for (const d of dirs) {
    const tool = d.slice(PREFIX.length);
    const dir = path.join(artifactsRoot, d);
    const theirs = JSON.parse(await readFile(path.join(dir, "outputs.json"), "utf8")) as OutRow[];
    const rows = theirs.filter((r) => r.tool === tool);
    if (!rows.length) throw new Error(`${d}: ${tool} 행이 없습니다(측정이 돌지 않았을 수 있음)`);
    outputs = outputs.filter((r) => r.tool !== tool).concat(rows);
    const theirScores = (JSON.parse(await readFile(path.join(dir, "scores.json"), "utf8")) as Score[]).filter((s) => s.tool === tool);
    scores = scores.filter((s) => s.tool !== tool).concat(theirScores);
    const theirDiagnostics = (await readDiagnostics(path.join(dir, "diagnostics.json"))).filter((x) => x.tool === tool);
    diagnostics = diagnostics.filter((x) => x.tool !== tool).concat(theirDiagnostics);

    // 이 도구의 옛 raw 와 오류 기록을 지우고 새것으로 바꾼다(이번에 없는 fixture 의 옛 파일이 남지 않게).
    for (const f of existsSync(baseRaw) ? await readdir(baseRaw) : []) {
      if (isToolRaw(f, tool)) await rm(path.join(baseRaw, f));
    }
    // 결과물의 raw 디렉터리에는 체크아웃 때 있던 커밋된 raw 도 들어 있다. 이번 실행이 오류로 끝난 fixture 는
    // 옛 raw 가 덮이지 않고 남으므로, 오류 없이 끝난 fixture 의 raw 와 이번 실행의 오류 기록만 가져온다.
    const okFixtures = new Set(rows.filter((r) => !r.error).map((r) => r.fixture));
    const errFixtures = new Set(rows.filter((r) => r.error).map((r) => r.fixture));
    const theirRaw = path.join(dir, "raw");
    let n = 0;
    for (const f of existsSync(theirRaw) ? await readdir(theirRaw) : []) {
      if (!isToolRaw(f, tool)) continue;
      const fixture = f.slice(0, f.indexOf(`__${tool}.`));
      const keep = f.endsWith(".error.log") ? errFixtures.has(fixture) : okFixtures.has(fixture);
      if (!keep) continue;
      await copyFile(path.join(theirRaw, f), path.join(baseRaw, f));
      n++;
    }
    summary.tools.push(tool);
    summary.rows[tool] = rows.length;
    summary.scores[tool] = theirScores.length;
    summary.rawFiles[tool] = n;
  }

  outputs.sort((a, b) => a.fixture.localeCompare(b.fixture) || a.tool.localeCompare(b.tool));
  await writeFile(path.join(baseDir, "outputs.json"), JSON.stringify(outputs, null, 2));
  await writeDiagnostics(path.join(baseDir, "diagnostics.json"), diagnostics);
  scores.sort((a, b) => a.fixture.localeCompare(b.fixture) || a.tool.localeCompare(b.tool) || a.axis.localeCompare(b.axis));
  await writeFile(path.join(baseDir, "scores.json"), JSON.stringify(scores, null, 2));
  // 실행 기록은 모든 작업이 같은 tools.lock 과 스냅샷을 쓰므로 첫 결과물의 것을 쓰되,
  // 오류 셀 수는 그 작업 하나의 것이므로 합친 결과로 다시 센다.
  const info = JSON.parse(await readFile(path.join(artifactsRoot, dirs[0]!, "run-info.json"), "utf8")) as Record<string, unknown>;
  info.transientErrors = countTransientErrors(scores, outputs);
  // BomLens, ScanCode 작업은 tools.lock 의 실행 파일을 설치하지 않아 toolsLock 이 null 이다. 기록이 있는 작업의 값을 쓴다.
  for (const d of dirs) {
    if (info.toolsLock) break;
    info.toolsLock = (JSON.parse(await readFile(path.join(artifactsRoot, d, "run-info.json"), "utf8")) as { toolsLock?: unknown }).toolsLock ?? null;
  }
  // 호스트 도구 판은 작업마다 다르므로 각 결과물에서 자기 도구 것만 모은다.
  const hostTools: Record<string, unknown> = {};
  for (const d of dirs) {
    const tool = d.slice(PREFIX.length);
    const theirs = JSON.parse(await readFile(path.join(artifactsRoot, d, "run-info.json"), "utf8")) as { hostTools?: Record<string, unknown> };
    if (theirs.hostTools?.[tool]) hostTools[tool] = theirs.hostTools[tool];
  }
  if (Object.keys(hostTools).length) info.hostTools = hostTools;
  else delete info.hostTools;
  await writeFile(path.join(baseDir, "run-info.json"), JSON.stringify(info, null, 2));
  return summary;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [root, base = "results/public"] = process.argv.slice(2);
  if (!root) {
    logger.error("사용: npx tsx scripts/merge-tool-results.ts <결과물 루트> [기준 디렉터리]");
    process.exit(1);
  }
  const s = await mergeToolResults(path.resolve(root), path.resolve(base));
  for (const t of s.tools) logger.info(`  ✓ ${t}: 실행 행 ${s.rows[t]}, 점수 행 ${s.scores[t]}, raw ${s.rawFiles[t]}`);
}
