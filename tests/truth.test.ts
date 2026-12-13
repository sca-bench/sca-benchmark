// 정답 재도출 대조(runner/truth.ts)의 비교 규칙을 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { compareTruth } from "../runner/truth.js";
import { mkExpected } from "./helpers.js";

const exp = mkExpected({
  components: [
    { purl: "pkg:npm/debug", version: "4.3.4", licenses: [], scope: "direct" },
    { purl: "pkg:npm/ms", version: "", licenses: [], scope: "transitive" },
    { purl: "pkg:npm/left-pad", version: "1.3.0", licenses: [], scope: "direct" },
  ],
});

test("compareTruth: 일치하면 세 목록이 모두 빈다", () => {
  const d = compareTruth(exp, ["pkg:npm/debug@4.3.4", "pkg:npm/ms@2.1.3", "pkg:npm/left-pad@1.3.0"]);
  assert.deepEqual(d, { onlyExpected: [], onlyDerived: [], versionDiff: [] });
});

test("compareTruth: 빠진 것, 남는 것, 버전 차이를 나눠 보고한다", () => {
  const d = compareTruth(exp, ["pkg:npm/debug@4.3.5", "pkg:npm/ms@2.1.3", "pkg:npm/is-number@7.0.0"]);
  assert.deepEqual(d.onlyExpected, ["pkg:npm/left-pad@1.3.0"]);
  assert.deepEqual(d.onlyDerived, ["pkg:npm/is-number@7.0.0"]);
  assert.deepEqual(d.versionDiff, [{ name: "pkg:npm/debug", expected: "4.3.4", derived: "4.3.5" }]);
});

test("compareTruth: 정답 버전이 비어 있으면 이름만 본다", () => {
  const d = compareTruth(exp, ["pkg:npm/debug@4.3.4", "pkg:npm/ms@9.9.9", "pkg:npm/left-pad@1.3.0"]);
  assert.deepEqual(d.versionDiff, []);
});
