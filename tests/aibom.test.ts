// AI 모델 파일(aibom 평가 항목) — 도구별 속성 이름의 정규화와 세 지표를 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Expected, ToolOutput } from "../core/schema.js";
import { parseCycloneDX, normalizeModelFormat } from "../core/cyclonedx.js";
import { scoreAibom, expectedAxes } from "../core/score.js";

const exp: Expected = {
  fixture: "m", input: { kind: "source", ref: "x" }, components: [], vulnerabilities: [],
  models: [
    { file: "a.gguf", names: ["a"], format: "gguf", dangerous: false },
    { file: "b.pkl", names: ["b"], format: "pickle", dangerous: true },
    { file: "c.pkl", names: ["c"], format: "pickle", dangerous: false },
  ],
};
const out = (models: ToolOutput["models"]): ToolOutput => ({
  tool: "t", toolVersion: "1", fixture: "m", axis: "aibom", grade: 1, components: [], vulnerabilities: [], models, durationMs: 0,
});

test("cdxgen 과 BomLens 의 모델 속성을 같은 형식으로 읽는다", () => {
  const p = parseCycloneDX({ components: [
    { type: "machine-learning-model", name: "a", properties: [{ name: "cdx:ai:artifactFormat", value: "gguf" }] },
    { type: "machine-learning-model", name: "b", properties: [{ name: "bomlens:modelfile:format", value: "pickle" }, { name: "bomlens:localscan:status", value: "unsafe" }] },
    { type: "machine-learning-model", name: "d", properties: [{ name: "cdx:ai:artifactFormat", value: "pytorch" }, { name: "cdx:ai:unsafeDeserialization", value: "true" }] },
    { type: "file", name: "a.gguf" },
  ] });
  assert.deepEqual(p.models, [
    { name: "a", format: "gguf", dangerous: false },
    { name: "b", format: "pickle", dangerous: true },
    { name: "d", format: "pytorch", dangerous: true },
  ]);
  assert.equal(normalizeModelFormat("pytorch-zip"), "pytorch");
  // cdxgen 13.10.0 의 cdx:ai:artifactFormat 표기
  assert.equal(normalizeModelFormat("python-pickle"), "pickle");
  assert.equal(normalizeModelFormat("pytorch-pickle"), "pytorch");
});

test("모두 맞히면 네 지표가 100%", () => {
  const s = scoreAibom(exp, out([{ name: "A", format: "gguf" }, { name: "b", format: "pickle", dangerous: true }, { name: "c", format: "pickle" }]));
  assert.deepEqual(s.metrics, { modelRecall: 1, formatAccuracy: 1, dangerousRecall: 1, dangerousPrecision: 1 });
});

test("못 찾은 모델은 형식과 위험 탐지에서도 놓친 것으로 센다, 표시가 없으면 정밀은 매기지 않는다", () => {
  const s = scoreAibom(exp, out([{ name: "a", format: "gguf" }]));
  assert.equal(s.metrics.modelRecall, 0.333);
  assert.equal(s.metrics.formatAccuracy, 0.333);
  assert.equal(s.metrics.dangerousRecall, 0);
  assert.equal(s.metrics.dangerousPrecision, undefined);
});

test("위험하지 않은 pickle 을 위험으로 표시하면 정밀이 떨어지고 과탐에 남는다", () => {
  const s = scoreAibom(exp, out([{ name: "b", format: "pickle", dangerous: true }, { name: "c", format: "pickle", dangerous: true }]));
  assert.equal(s.metrics.dangerousPrecision, 0.5);
  assert.equal(s.detail.falsePositives.length, 1);
});

test("정답에 models 가 있으면 aibom 평가 항목이 생긴다", () => {
  assert.ok(expectedAxes(exp).includes("aibom"));
});
