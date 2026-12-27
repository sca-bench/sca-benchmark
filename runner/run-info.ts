// 실행 기록(results/<...>/run-info.json). 전체 실행은 기록을 새로 쓰고, 부분 실행(병합)은 앞의 전체 기록을 두고
// 다시 잰 행만 partialRuns 에 적는다. 덮어쓰면 다시 재지 않은 행까지 새 환경에서 잰 것처럼 읽힌다.
import type { HostTools } from "./host-tools.js";

export interface RunRecord {
  generatedAt: string;
  profile: string;
  dbSnapshot: string | null;
  platform: string;
  nodeVersion: string;
  toolsLock: Record<string, string> | null;
  hostTools: Record<string, HostTools> | undefined;
  toolDataDates: Record<string, string>;
  transientErrors: number;
  holdoutHashes: { file: string; sha256: string } | null;
}

export type PartialRun = Omit<RunRecord, "transientErrors" | "holdoutHashes"> & {
  /** 이 실행에서 다시 잰 행(<fixture>|<tool>) */
  rows: string[];
};

export type RunInfo = RunRecord & { partialRuns?: PartialRun[] };

export function mergeRunInfo(prev: RunInfo | undefined, current: RunRecord, rows: string[], merge: boolean): RunInfo {
  if (!merge || !prev?.generatedAt) return current;
  const kept: RunInfo = { ...prev, transientErrors: current.transientErrors };
  if (!rows.length) return kept;
  const ran = new Set(rows);
  const { transientErrors: _t, holdoutHashes: _h, ...environment } = current;
  const earlier = (prev.partialRuns ?? [])
    .map((p) => ({ ...p, rows: p.rows.filter((r) => !ran.has(r)) }))
    .filter((p) => p.rows.length);
  return { ...kept, partialRuns: [...earlier, { ...environment, rows: [...ran].sort() }] };
}
