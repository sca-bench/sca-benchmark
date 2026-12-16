/**
 * 게시 전 점검(gate): 측정 환경 때문에 조용히 빈 결과가 나온 칸을 찾아, 사람이 판정을 기록하기 전에는
 * 리더보드 배포(site --deploy)를 막는다. 2026-12 회차에서 사내 TLS 가로채기로 여러 도구가 오류 없이
 * 컴포넌트 0개를 낸 일이 계기다.
 *
 * 의심 칸의 종류:
 * - regressed: 기준 결과(직전 회차)에서 컴포넌트가 있었는데 이번에 0개이거나 절반 아래로 줄었다.
 * - empty-new: 기준 결과에 없는 칸인데 정답 컴포넌트가 있는 fixture 에서 0개를 냈다.
 * - network: 오류 문구가 인증서, TLS, 네트워크 실패를 가리킨다.
 * - transient: 입력 미지원이 아닌 오류인데 재실행 기록이 없다(점수 없이 평균에서 빠지는 칸).
 *
 * 기준 결과에서도 0개였던 칸은 도구의 일관된 동작(예: lockfile 없는 소스를 읽지 않는 도구)이라 의심하지 않는다.
 * 판정은 results/<public>/gate-decisions.json 에 (도구, fixture, 종류, 도구 버전) 단위로 남긴다.
 * 도구 버전이 바뀌면 다시 판정한다.
 */
import { createHash } from "node:crypto";
import type { Expected } from "../core/schema.js";
import { isUnsupportedInputError, type OutRow } from "./rescore.js";

export type SuspectReason = "regressed" | "empty-new" | "network" | "transient";

export interface Suspect {
  tool: string;
  fixture: string;
  toolVersion: string;
  reason: SuspectReason;
  detail: string;
}

export interface GateDecision {
  tool: string;
  fixture: string;
  reason: SuspectReason;
  toolVersion: string;
  /** accepted: 결과가 실제 도구 동작이다. rerun-failed: 재실행해도 같아 그대로 게시한다. */
  verdict: "accepted" | "rerun-failed";
  note: string;
  date: string;
}

export interface GateReport {
  generatedAt: string;
  /** 점검한 outputs.json 의 sha256. 점검 뒤 결과가 바뀌면 배포가 다시 점검을 요구한다. */
  outputsSha256: string;
  baseline: string | null;
  suspects: (Suspect & { decision?: Pick<GateDecision, "verdict" | "note" | "date"> })[];
  undecided: number;
}

const NETWORK_RE = /x509|certificate|PKIX|\bTLS\b|\bSSL\b|unable to get local issuer|self[- ]signed|ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|network failure|could not resolve host|connection refused|handshake/i;

/** 기준 결과 대비 이만큼 아래로 줄면 의심한다(기준이 이 개수 이상일 때만). */
const DROP_RATIO = 0.5;
const DROP_MIN_BASE = 4;

const key = (tool: string, fixture: string): string => `${tool}|${fixture}`;

export function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/** 의심 칸을 찾는다. baseline 이 없으면 regressed 는 찾지 않고, 0개 칸은 모두 empty-new 가 된다. */
export function findSuspects(expecteds: Expected[], outputs: OutRow[], baseline?: OutRow[]): Suspect[] {
  const truthCount = new Map(expecteds.map((e) => [e.fixture, e.components?.length ?? 0]));
  const base = baseline ? new Map(baseline.map((o) => [key(o.tool, o.fixture), o])) : undefined;
  const out: Suspect[] = [];
  for (const o of outputs) {
    if (!truthCount.has(o.fixture)) continue;
    const s = (reason: SuspectReason, detail: string): void => { out.push({ tool: o.tool, fixture: o.fixture, toolVersion: o.toolVersion, reason, detail }); };
    if (o.error) {
      if (isUnsupportedInputError(o.error)) continue;
      if (NETWORK_RE.test(o.error)) s("network", o.error.slice(0, 200));
      if (!o.errorPersistent) s("transient", o.error.slice(0, 200));
      continue;
    }
    const n = o.components ?? 0;
    const b = base?.get(key(o.tool, o.fixture));
    if (b && !b.error) {
      const bn = b.components ?? 0;
      if (bn > 0 && n === 0) s("regressed", `기준 ${bn}개에서 0개`);
      else if (bn >= DROP_MIN_BASE && n < bn * DROP_RATIO) s("regressed", `기준 ${bn}개에서 ${n}개`);
      continue;
    }
    if (n === 0 && (truthCount.get(o.fixture) ?? 0) > 0) s("empty-new", `정답 ${truthCount.get(o.fixture)}개, 결과 0개`);
  }
  return out;
}

/** 의심 칸에 판정을 붙인다. 도구 버전까지 같아야 판정이 이어진다. */
export function applyDecisions(suspects: Suspect[], decisions: GateDecision[], outputsText: string, baseline: string | null): GateReport {
  const dk = (d: { tool: string; fixture: string; reason: string; toolVersion: string }): string => `${d.tool}|${d.fixture}|${d.reason}|${d.toolVersion}`;
  const byKey = new Map(decisions.map((d) => [dk(d), d]));
  const rows = suspects.map((s) => {
    const d = byKey.get(dk(s));
    return d ? { ...s, decision: { verdict: d.verdict, note: d.note, date: d.date } } : s;
  });
  return {
    generatedAt: new Date().toISOString(),
    outputsSha256: sha256(outputsText),
    baseline,
    suspects: rows,
    undecided: rows.filter((r) => !("decision" in r)).length,
  };
}

/** 배포 전에 점검 보고서가 지금 결과와 맞고 모든 의심 칸이 판정됐는지 확인한다. 문제가 있으면 이유를 돌려준다. */
export function gateBlockReason(report: GateReport | null, outputsText: string): string | null {
  if (!report) return "게시 전 점검 보고서(gate-report.json)가 없다. scab gate 를 먼저 실행한다";
  if (report.outputsSha256 !== sha256(outputsText)) return "점검 뒤 outputs.json 이 바뀌었다. scab gate 를 다시 실행한다";
  if (report.undecided > 0) return `판정하지 않은 의심 칸이 ${report.undecided}개 있다. gate-decisions.json 에 판정을 기록한다`;
  return null;
}
