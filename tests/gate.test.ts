// 게시 전 점검(runner/gate.ts)과 실행 오류 규칙. 조용히 빈 결과, 재실행하지 않은 오류가 판정 없이
// 게시되지 않는지, 재실행에서도 오류가 난 칸이 평균에서 빠지지 않고 0 으로 들어가는지 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Expected, Score } from "../core/schema.js";
import { findSuspects, applyDecisions, gateBlockReason, type GateDecision } from "../runner/gate.js";
import { countTransientErrors, type OutRow } from "../runner/rescore.js";
import { overviewCell, COL_COMP } from "../runner/site.js";

const exp = (fixture: string, n: number): Expected => ({
  fixture,
  input: { kind: "source", path: `fixtures/${fixture}` },
  components: Array.from({ length: n }, (_, i) => ({ purl: `pkg:npm/p${i}@1.0.0`, licenses: [] })),
  vulnerabilities: [],
} as unknown as Expected);
const row = (tool: string, fixture: string, extra: Partial<OutRow> = {}): OutRow => ({ tool, toolVersion: "1.0", fixture, grade: 1, durationMs: 1, components: 3, ...extra });

test("기준 결과 대비 0개로 떨어지거나 절반 아래로 준 칸을 regressed 로 잡는다", () => {
  const e = [exp("a", 3), exp("b", 10)];
  const base = [row("t", "a", { components: 3 }), row("t", "b", { components: 10 })];
  const cur = [row("t", "a", { components: 0 }), row("t", "b", { components: 4 })];
  const s = findSuspects(e, cur, base);
  assert.deepEqual(s.map((x) => `${x.fixture}:${x.reason}`), ["a:regressed", "b:regressed"]);
});

test("기준 결과에서도 0개였던 칸은 도구의 일관된 동작이라 잡지 않는다", () => {
  const e = [exp("a", 3)];
  assert.equal(findSuspects(e, [row("t", "a", { components: 0 })], [row("t", "a", { components: 0 })]).length, 0);
});

test("기준 결과에 없는 칸이 정답이 있는데 0개면 empty-new, 정답이 없으면 잡지 않는다", () => {
  const s = findSuspects([exp("a", 3), exp("z", 0)], [row("t", "a", { components: 0 }), row("t", "z", { components: 0 })], []);
  assert.deepEqual(s.map((x) => `${x.fixture}:${x.reason}`), ["a:empty-new"]);
});

test("TLS 오류는 network, 재실행 기록이 없는 오류는 transient, 입력 미지원은 잡지 않는다", () => {
  const e = [exp("a", 3), exp("b", 3), exp("c", 3)];
  const cur = [
    row("t", "a", { error: "x509: certificate signed by unknown authority" }),
    row("t", "b", { error: "analyzer network failure", errorPersistent: true }),
    row("t", "c", { error: "No package sources found" }),
  ];
  const s = findSuspects(e, cur);
  assert.deepEqual(s.map((x) => `${x.fixture}:${x.reason}`), ["a:network", "a:transient", "b:network"]);
});

test("판정은 도구 버전까지 같아야 이어지고, 판정이 없거나 결과가 바뀌면 배포를 막는다", () => {
  const suspects = findSuspects([exp("a", 3)], [row("t", "a", { components: 0 })]);
  const d = (toolVersion: string): GateDecision => ({ tool: "t", fixture: "a", reason: "empty-new", toolVersion, verdict: "accepted", note: "lockfile 없는 소스를 읽지 않는다", date: "2026-12-15" });
  const text = "[]";
  assert.equal(applyDecisions(suspects, [d("0.9")], text, null).undecided, 1);
  const ok = applyDecisions(suspects, [d("1.0")], text, null);
  assert.equal(ok.undecided, 0);
  assert.equal(gateBlockReason(ok, text), null);
  assert.match(gateBlockReason(ok, "[1]") ?? "", /바뀌었다/);
  assert.match(gateBlockReason(null, text) ?? "", /없다/);
});

test("재실행에서도 오류가 난 칸은 일시 오류로 세지 않고, 0 점수가 평균에 들어간다", () => {
  const outputs = [row("t", "a", { error: "network failure", errorPersistent: true, components: 0 }), row("t", "b", { error: "network failure", components: 0 })];
  const scores = [{ tool: "t", fixture: "a", axis: "component", grade: 1, metrics: { recall: 0, f1: 0 } }] as unknown as Score[];
  assert.equal(countTransientErrors(scores, outputs), 1);
  const e = exp("a", 3);
  assert.equal(overviewCell("t", e, COL_COMP, { scores, outputs }), 0);
});
