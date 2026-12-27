// score --compare: 점수 칸(fixture, 도구, 평가 항목)을 기준 결과와 대조한다. 아무것도 쓰지 않는다.
// 다시 측정한 사람이 읽는 출력이라 메시지는 영어다.
import { execFileSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import type { Score } from "../core/schema.js";
import { logger } from "../core/log.js";
import type { OutRow } from "./rescore.js";

export interface CellDiff { key: string; what: string }
export interface CompareResult { same: number; different: CellDiff[] }

const keyOf = (s: Score): string => `${s.fixture} / ${s.tool} [${s.axis}]`;

/** 세부 목록은 도구가 낸 순서에 좌우되지 않게 정렬해 비교한다. */
function detailText(detail: Score["detail"]): string {
  return JSON.stringify(Object.entries(detail ?? {})
    .sort(([a], [b]) => a.localeCompare(b, "en"))
    .map(([k, v]) => [k, Array.isArray(v) ? v.map((x) => JSON.stringify(x)).sort() : v]));
}

export function compareScores(base: Score[], current: Score[]): CompareResult {
  const before = new Map(base.map((s) => [keyOf(s), s]));
  const after = new Map(current.map((s) => [keyOf(s), s]));
  const result: CompareResult = { same: 0, different: [] };
  for (const key of [...new Set([...before.keys(), ...after.keys()])].sort()) {
    const b = before.get(key);
    const a = after.get(key);
    if (!a || !b) {
      result.different.push({ key, what: a ? "only in this result" : "only in the baseline" });
      continue;
    }
    const metrics = [...new Set([...Object.keys(b.metrics), ...Object.keys(a.metrics)])]
      .filter((m) => (b.metrics as Record<string, number>)[m] !== (a.metrics as Record<string, number>)[m])
      .map((m) => `${m} ${(b.metrics as Record<string, number>)[m] ?? "-"} -> ${(a.metrics as Record<string, number>)[m] ?? "-"}`);
    if (metrics.length) result.different.push({ key, what: metrics.join(", ") });
    else if (b.grade !== a.grade) result.different.push({ key, what: `grade ${b.grade} -> ${a.grade}` });
    else if (detailText(b.detail) !== detailText(a.detail)) result.different.push({ key, what: "same metrics, different detail lists" });
    else result.same++;
  }
  return result;
}

/** 기준 결과를 읽는다. 폴더(scores.json 이 든 곳이나 저장소 사본)가 아니면 git ref 로 본다. */
export async function loadBaseline(root: string, arg: string, resultsRel: string): Promise<{ scores: Score[]; outputs: OutRow[] }> {
  let read: (name: string) => Promise<string | undefined>;
  if (existsSync(arg) && statSync(arg).isDirectory()) {
    const dir = [path.resolve(arg), path.resolve(arg, resultsRel)].find((d) => existsSync(path.join(d, "scores.json")));
    if (!dir) throw new Error(`no scores.json in ${arg} or ${path.join(arg, resultsRel)}`);
    read = (name) => readFile(path.join(dir, name), "utf8").catch(() => undefined);
  } else {
    read = async (name) => {
      try {
        return execFileSync("git", ["show", `${arg}:${resultsRel.split(path.sep).join("/")}/${name}`], { cwd: root, encoding: "utf8", maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
      } catch {
        return undefined;
      }
    };
  }
  const scores = await read("scores.json");
  if (!scores) throw new Error(`cannot read the baseline: ${arg} is neither a folder nor a git ref that has ${resultsRel}/scores.json`);
  const outputs = await read("outputs.json");
  return { scores: JSON.parse(scores) as Score[], outputs: outputs ? (JSON.parse(outputs) as OutRow[]) : [] };
}

export function reportCompare(r: CompareResult, info: { base: string; fromRaw: number; remeasured: number | undefined }): void {
  for (const d of r.different) logger.info(`  ! ${d.key}: ${d.what}`);
  logger.info(`Compared ${r.same + r.different.length} score cells with ${info.base}: ${r.same} same, ${r.different.length} different.`);
  logger.info(`${info.fromRaw} cells were recomputed from raw outputs; the others have no raw output (for example run errors) and were taken from the results on disk.`);
  if (info.remeasured !== undefined) {
    logger.info(`Tool runs measured again in this copy (run time differs from the baseline): ${info.remeasured}.${info.remeasured === 0 ? " A match then only confirms rescoring." : ""}`);
  }
  if (r.same + r.different.length === 0) logger.error("No score cell to compare. Check the fixture and tool names.");
}
