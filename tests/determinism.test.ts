// 결정성 검사(runner/determinism.ts)의 비교 규칙을 고정한다. 도구는 실행하지 않는다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { compareRuns, normalizedSets } from "../runner/determinism.js";
import { mkOut, comp } from "./helpers.js";

test("결정성: 순서와 실행 시간만 다른 두 실행은 같다고 본다", () => {
  const a = mkOut({ durationMs: 10, components: [comp("pkg:npm/a@1.0.0", { licenses: ["MIT"] }), comp("pkg:npm/b@2.0.0")] });
  const b = mkOut({ durationMs: 99, components: [comp("pkg:npm/b@2.0.0"), comp("pkg:npm/a@1.0.0", { licenses: ["MIT"] })] });
  const r = compareRuns([a, b]);
  assert.equal(r.identical, true);
  assert.deepEqual(r.durationsMs, [10, 99]);
  assert.equal(r.comparisons.length, 1);
});

test("결정성: 컴포넌트, 라이선스, 취약점 차이를 평가 항목별로 센다", () => {
  const a = mkOut({
    components: [comp("pkg:npm/a@1.0.0", { licenses: ["MIT"] }), comp("pkg:npm/b@2.0.0")],
    vulnerabilities: [{ cve: "CVE-2024-0001", affectedPurl: "pkg:npm/a@1.0.0" }],
  });
  const b = mkOut({
    components: [comp("pkg:npm/a@1.0.0", { licenses: ["Apache-2.0"] }), comp("pkg:npm/c@3.0.0")],
    vulnerabilities: [],
  });
  const r = compareRuns([a, b]);
  assert.equal(r.identical, false);
  const c = r.comparisons[0]!;
  assert.equal(c.run, 2);
  assert.deepEqual(c.components.onlyFirst, ["npm/b@2.0.0"]);
  assert.deepEqual(c.components.onlyThis, ["npm/c@3.0.0"]);
  assert.equal(c.licenses.identical, false);
  assert.equal(c.vulnerabilities.onlyFirstCount, 1);
  assert.deepEqual(c.vulnerabilities.counts, [1, 0]);
});

test("결정성: 오류가 섞이면 같다, 다르다를 판단하지 않는다(null)", () => {
  const r = compareRuns([mkOut(), mkOut({ error: "timeout" })]);
  assert.equal(r.identical, null);
  assert.deepEqual(r.errors, ["run 2: timeout"]);
});

test("결정성: 세 번 이상이면 두 번째부터 각각 첫 실행과 비교한다", () => {
  const a = mkOut({ components: [comp("pkg:npm/a@1.0.0")] });
  const r = compareRuns([a, a, mkOut({ components: [] })]);
  assert.deepEqual(r.comparisons.map((c) => [c.run, c.components.identical]), [[2, true], [3, false]]);
  assert.equal(r.identical, false);
});

test("결정성: purl 은 정규화한 키로 비교한다(표기 차이는 차이가 아니다)", () => {
  const s = normalizedSets(mkOut({ components: [comp("pkg:npm/%40scope/x@1.0.0")] }));
  const t = normalizedSets(mkOut({ components: [comp("pkg:npm/@scope/x@1.0.0")] }));
  assert.deepEqual([...s.components], [...t.components]);
});
