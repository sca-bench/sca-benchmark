// 골든 재채점 회귀 — 커밋된 공개 raw 를 현재 채점 코드로 재채점한 결과가 커밋된
// results/public/scores.json 과 일치해야 한다. 채점 로직·정규화·parseRaw 의 회귀와
// stale 점수(코드는 바뀌었는데 scores.json 재생성을 빠뜨림), 유령 raw(점수와 모순되는
// 옛 raw)를 도구 재실행 없이 잡는다.
// 규약: 채점 로직이나 expected 를 의도적으로 바꾸면 같은 PR 에서 `npm run score` 로
// scores.json 을 재생성해 커밋한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import type { Diagnostics, Score } from "../core/schema.js";
import { rescoreRawDirs, countTransientErrors, mergePrevResults, diagnosticsRows, readDiagnostics, type OutRow } from "../runner/rescore.js";
import { loadPublicAdapters } from "../runner/registry.js";
import { validateExpected } from "../core/validate.js";
import { EXPECTED_DIR, PUBLIC_RESULTS_DIR } from "./helpers.js";
import { isSubmissionKey, scoreStoredSubmissions, roundExpecteds } from "../runner/submission.js";

const RAW_DIR = path.join(PUBLIC_RESULTS_DIR, "raw");
const key = (s: { tool: string; fixture: string; axis: string }): string => `${s.tool}|${s.fixture}|${s.axis}`;

function loadCommitted(): { scores: Score[]; outputs: OutRow[] } {
  return {
    scores: JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "scores.json"), "utf8")) as Score[],
    outputs: JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "outputs.json"), "utf8")) as OutRow[],
  };
}

function loadAllExpected() {
  return readdirSync(EXPECTED_DIR)
    .filter((f) => f.endsWith(".json"))
    .map((f) => validateExpected(JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")), path.join(EXPECTED_DIR, f)));
}

test("골든 재채점: 공개 raw 재채점 결과가 커밋된 scores.json 과 일치한다", async () => {
  const committed = loadCommitted();
  const byKey = new Map(committed.scores.map((s) => [key(s), s]));
  const { scores } = await rescoreRawDirs([RAW_DIR], loadAllExpected(), await loadPublicAdapters(), { quiet: true });
  assert.ok(scores.length > 0, "공개 raw 재채점 결과가 비어 있으면 안 된다");

  for (const s of scores) {
    const c = byKey.get(key(s));
    assert.ok(c, `${key(s)}: raw 재채점에는 있는데 scores.json 에 없다 — 유령 raw(옛 실행 잔재)이거나 scores.json 재생성 누락`);
    // toolVersion/durationMs 는 raw 에 없어 비교에서 제외한다.
    assert.deepEqual(
      { metrics: s.metrics, detail: s.detail, grade: s.grade },
      { metrics: c.metrics, detail: c.detail, grade: c.grade },
      `${key(s)}: raw 재채점과 scores.json 이 다르다 — 채점 코드가 바뀌었으면 npm run score 로 재생성해 같이 커밋해야 한다`,
    );
  }
});

test("dropToolLimited: tools 한정 fixture 의 비대상 도구 점수(유령)를 병합에서 걸러낸다", async () => {
  const { dropToolLimited } = await import("../runner/rescore.js");
  const { mkExpected } = await import("./helpers.js");
  const rows = [
    { tool: "scancode", fixture: "src-licenses" },
    { tool: "syft", fixture: "src-licenses" }, // tools 한정 밖 — 과거 실행의 유령
    { tool: "syft", fixture: "node-lock" }, // 한정 없는 fixture — 보존
    { tool: "syft", fixture: "other" }, // expecteds 에 없는 fixture — 보존
  ];
  const expecteds = [
    mkExpected({ fixture: "src-licenses", tools: ["scancode"] }),
    mkExpected({ fixture: "node-lock" }),
  ];
  assert.deepEqual(dropToolLimited(rows, expecteds), [
    { tool: "scancode", fixture: "src-licenses" },
    { tool: "syft", fixture: "node-lock" },
    { tool: "syft", fixture: "other" },
  ]);
});

test("골든 재채점(역방향): scores.json 의 모든 행은 raw 로 재현되거나 실행 오류로 설명돼야 한다", async () => {
  const committed = loadCommitted();
  const { scores } = await rescoreRawDirs([RAW_DIR], loadAllExpected(), await loadPublicAdapters(), { quiet: true });
  const reproduced = new Set(scores.map(key));
  const errored = new Set(committed.outputs.filter((o) => o.error).map((o) => `${o.tool}|${o.fixture}`));

  for (const c of committed.scores) {
    if (isSubmissionKey(c.tool)) continue; // 자체 보고 제출 행은 아래 제출 골든 테스트가 본다
    const ok = reproduced.has(key(c)) || errored.has(`${c.tool}|${c.fixture}`);
    assert.ok(ok, `${key(c)}: 출처 불명 점수 — 공개 raw 로 재현되지 않고 outputs.json 에 오류 기록도 없다`);
  }
});

test("countTransientErrors: 점수 행이 없는 오류 셀만 센다", () => {
  const scores = [{ tool: "a", fixture: "f1" }];
  const outputs = [
    { tool: "a", fixture: "f1", error: "unsupported input" }, // 미지원: 0점 행이 있으므로 세지 않는다
    { tool: "b", fixture: "f1", error: "ECONNRESET" },
    { tool: "b", fixture: "f1", error: "ECONNRESET" }, // 같은 셀은 한 번만
    { tool: "c", fixture: "f2" },
  ];
  assert.equal(countTransientErrors(scores, outputs), 1);
});

test("run-info.json 의 transientErrors 가 공개 결과의 오류 셀 수와 같다", () => {
  const { scores, outputs } = loadCommitted();
  const runInfo = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "run-info.json"), "utf8")) as { transientErrors?: number };
  assert.equal(runInfo.transientErrors, countTransientErrors(scores, outputs), "부분 실행 값이 남았다 — 공개 결과 기준으로 맞춘다");
});

test("골든 재채점(자체 보고): 공개 쪽에 보관된 제출을 다시 채점한 결과가 scores.json 의 제출 행과 같다", async () => {
  const committed = loadCommitted().scores.filter((s) => isSubmissionKey(s.tool));
  const { scores } = await scoreStoredSubmissions({ publicDir: PUBLIC_RESULTS_DIR }, roundExpecteds(loadAllExpected(), loadCommitted().outputs));
  assert.deepEqual(
    scores.map((s) => ({ k: key(s), metrics: s.metrics, detail: s.detail, grade: s.grade })).sort((a, b) => a.k.localeCompare(b.k)),
    committed.map((s) => ({ k: key(s), metrics: s.metrics, detail: s.detail, grade: s.grade })).sort((a, b) => a.k.localeCompare(b.k)),
    "보관된 제출의 재채점과 scores.json 이 다르다. npm run score 로 재생성해 같이 커밋한다",
  );
});

test("골든 재채점(진단): 공개 raw 에서 읽은 진단이 diagnostics.json 에 있고, 진단 파일의 원시 출력 항목은 raw 로 재현된다", async () => {
  const committed = await readDiagnostics(path.join(PUBLIC_RESULTS_DIR, "diagnostics.json"));
  const { outputs } = await rescoreRawDirs([RAW_DIR], loadAllExpected(), await loadPublicAdapters(), { quiet: true });
  const fromRaw = (rows: { tool: string; fixture: string; diagnostics?: Diagnostics }[]) => rows
    .flatMap((r) => (r.diagnostics?.toolIssues ?? []).filter((i) => i.fromRaw).map((i) => `${r.tool}|${r.fixture}|${i.severity}|${i.source}|${i.message}`))
    .sort();
  // 커밋된 파일은 공개 진단이다. raw 에서 다시 뽑은 것도 같은 함수(항목 선별, 정리 규칙, 길이 제한)를 거쳐 비교한다.
  const regenerated = fromRaw(diagnosticsRows(outputs, "public"));
  assert.ok(regenerated.length > 0, "공개 raw 에 진단이 있는 항목이 하나는 있어야 비교가 의미 있다");
  assert.deepEqual(fromRaw(committed), regenerated, "npm run score 로 diagnostics.json 을 다시 만들어 커밋한다");
  assert.ok(loadCommitted().outputs.every((o) => !("diagnostics" in o)), "outputs.json 에는 진단을 섞지 않는다");
});

test("scores.json 의 toolVersion 이 outputs.json 과 같다", () => {
  const { scores, outputs } = loadCommitted();
  const version = new Map(outputs.map((o) => [`${o.tool}|${o.fixture}`, o.toolVersion]));
  const diff = scores.filter((s) => s.toolVersion !== version.get(`${s.tool}|${s.fixture}`)).map((s) => `${key(s)}: ${s.toolVersion}`);
  assert.deepEqual(diff, [], "재채점이 다른 실행의 버전을 적었다. outputs.json 의 버전이 기준이다");
});

test("mergePrevResults: 공개 도구는 공개 결과를, 비공개 도구는 비공개 결과를 기준으로 삼는다", async () => {
  const out = (tool: string, fixture: string, toolVersion: string, extra: Partial<OutRow> = {}): OutRow =>
    ({ tool, toolVersion, fixture, grade: 1, durationMs: 1, components: 1, direct: 0, transitive: 0, unknownScope: 1, vulnerabilities: 0, ...extra });
  const score = (tool: string, fixture: string, toolVersion: string): Score =>
    ({ tool, toolVersion, fixture, axis: "component", grade: 1, metrics: { f1: 1 }, detail: { truePositives: [], falsePositives: [], falseNegatives: [] } });
  const pub = { scores: [score("syft", "node-lock", "2")], outputs: [out("syft", "node-lock", "2"), out("syft", "go-mod", "2")] };
  const priv = {
    // node-lock 은 지난 회차 행이고 go-mod 는 같은 실행의 행이다. old 는 공개 결과에서 없어진 행이다.
    scores: [score("syft", "node-lock", "1"), score("syft", "old", "1"), score("priv-tool", "node-lock", "9")],
    outputs: [
      out("syft", "node-lock", "1", { diagnostics: { exitCode: 3 } }), out("syft", "go-mod", "2", { diagnostics: { exitCode: 4 } }),
      out("syft", "old", "1"), out("priv-tool", "node-lock", "9"),
    ],
  };
  const m = mergePrevResults(pub, priv);
  assert.deepEqual(m.outputs.map((o) => `${o.tool}|${o.fixture}|${o.toolVersion}`), ["priv-tool|node-lock|9", "syft|node-lock|2", "syft|go-mod|2"]);
  assert.deepEqual(m.outputs.map((o) => o.diagnostics?.exitCode), [undefined, undefined, 4]);
  assert.deepEqual(m.scores.map((s) => `${s.tool}|${s.fixture}|${s.toolVersion}`), ["priv-tool|node-lock|9", "syft|node-lock|2"]);
  // 재채점한 점수에도 공개 결과의 버전이 적힌다.
  const { scores } = await rescoreRawDirs([RAW_DIR], loadAllExpected().filter((e) => e.fixture === "node-lock"), await loadPublicAdapters(),
    { quiet: true, fixture: "node-lock", prevOutputs: m.outputs });
  assert.equal(scores.find((s) => s.tool === "syft")?.toolVersion, "2");
  assert.equal(mergePrevResults(pub, { scores: [], outputs: [] }).outputs.length, 2, "비공개 결과가 없으면 공개 결과만 남는다");
});
