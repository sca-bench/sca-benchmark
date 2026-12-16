// 정의된 음성(negatives)과 Youden 지수, 원격 소스 fixture 의 SWHID 기록을 고정한다.
// 음성 지표는 기존 지표(precision, recall, f1)를 바꾸지 않고 키만 덧붙여야 한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { scoreComponents } from "../core/score.js";
import { componentKey } from "../core/normalize.js";
import { validateExpected } from "../core/validate.js";
import type { Expected } from "../core/schema.js";
import { EXPECTED_DIR, mkExpected, mkOut, comp } from "./helpers.js";

const base = (over: Partial<Expected> = {}): Expected => mkExpected({
  componentsComplete: true,
  components: [
    { purl: "pkg:maven/com.example/app-lib", version: "1.0.0", licenses: [], scope: "direct" },
    { purl: "pkg:maven/com.example/util", version: "2.0.0", licenses: [], scope: "transitive" },
  ],
  negatives: ["pkg:maven/junit/junit", "pkg:maven/org.hamcrest/hamcrest-core", "pkg:maven/org.projectlombok/lombok@1.18.30"],
  ...over,
});

test("Youden: TPR 은 재현율, FPR 은 낸 음성 / 전체 음성, J = TPR - FPR", () => {
  const out = mkOut({ components: [comp("pkg:maven/com.example/app-lib@1.0.0"), comp("pkg:maven/junit/junit@4.13.2")] });
  const s = scoreComponents(base(), out);
  assert.equal(s.metrics.recall, 0.5);
  assert.equal(s.metrics.negatives, 3);
  assert.equal(s.metrics.negativesReported, 1);
  assert.equal(s.metrics.fpr, 0.333);
  assert.equal(s.metrics.youden, 0.167);
});

test("Youden: 음성은 이름 단위로 매칭한다(정답의 버전과 달라도 낸 것으로 센다)", () => {
  const out = mkOut({ components: [comp("pkg:maven/org.projectlombok/lombok@1.18.34")] });
  assert.equal(scoreComponents(base(), out).metrics.negativesReported, 1);
});

test("Youden: 전부 내면 0, 배포물만 내면 1, 음성만 내면 음수", () => {
  const all = mkOut({ components: [
    comp("pkg:maven/com.example/app-lib@1.0.0"), comp("pkg:maven/com.example/util@2.0.0"),
    comp("pkg:maven/junit/junit@4.13.2"), comp("pkg:maven/org.hamcrest/hamcrest-core@1.3"), comp("pkg:maven/org.projectlombok/lombok@1.18.30"),
  ] });
  assert.equal(scoreComponents(base(), all).metrics.youden, 0);
  const exact = mkOut({ components: [comp("pkg:maven/com.example/app-lib@1.0.0"), comp("pkg:maven/com.example/util@2.0.0")] });
  assert.equal(scoreComponents(base(), exact).metrics.youden, 1);
  const negOnly = mkOut({ components: [comp("pkg:maven/junit/junit@4.13.2")] });
  assert.equal(scoreComponents(base(), negOnly).metrics.youden, -0.333);
});

test("Youden: 음성이 없으면 키를 붙이지 않고, 있어도 precision, recall, f1 은 같다", () => {
  const out = mkOut({ components: [comp("pkg:maven/com.example/app-lib@1.0.0"), comp("pkg:maven/junit/junit@4.13.2")] });
  const withNeg = scoreComponents(base(), out);
  const without = scoreComponents(base({ negatives: undefined }), out);
  assert.deepEqual(Object.keys(without.metrics), ["precision", "recall", "f1"]);
  for (const k of ["precision", "recall", "f1"]) assert.equal(withNeg.metrics[k], without.metrics[k]);
  assert.deepEqual(withNeg.detail, without.detail);
  // 기존 키 순서 뒤에 덧붙인다(scores.json 의 기존 값 위치를 바꾸지 않는다).
  assert.deepEqual(Object.keys(withNeg.metrics), ["precision", "recall", "f1", "negatives", "negativesReported", "fpr", "youden"]);
});

test("Youden: 재현율만 채점하는 fixture(componentsComplete 아님)에서도 음성 지표를 낸다", () => {
  const out = mkOut({ components: [comp("pkg:maven/com.example/app-lib@1.0.0"), comp("pkg:maven/junit/junit@4.13.2")] });
  const s = scoreComponents(base({ componentsComplete: false }), out);
  assert.equal(s.metrics.precision, undefined);
  assert.equal(s.metrics.youden, 0.167);
});

test("Youden: 펌웨어(이름@버전 매칭)에는 붙이지 않는다", () => {
  const out = mkOut({ components: [comp("pkg:maven/junit/junit@4.13.2")] });
  assert.equal(scoreComponents(base({ category: "firmware" }), out).metrics.youden, undefined);
});

test("validateExpected: 음성이 정답 컴포넌트와 이름이 겹치거나 중복이거나 purl 이 아니면 거부한다", () => {
  assert.throws(() => validateExpected(base({ negatives: ["pkg:maven/com.example/util@1.0.0"] }), "test-fixture.json"), /negatives\[0\].*겹칩니다/);
  assert.throws(() => validateExpected(base({ negatives: ["pkg:maven/junit/junit", "pkg:maven/junit/junit@4.13.2"] }), "test-fixture.json"), /negatives\[1\].*중복/);
  assert.throws(() => validateExpected(base({ negatives: ["junit"] }), "test-fixture.json"), /negatives\[0\].*purl/);
  assert.equal(validateExpected(base(), "test-fixture.json").negatives?.length, 3);
});

// 음성은 fpReasons 에서 도출한다(docs/methodology.md). 근거 없는 음성이 생기지 않게, 모든 음성이 같은 이름의
// 컴포넌트 평가 항목 fpReasons 항목을 가져야 한다.
test("expected/*.json: 모든 음성은 컴포넌트 평가 항목 fpReasons 에 근거가 있다", () => {
  for (const f of readdirSync(EXPECTED_DIR).filter((x) => x.endsWith(".json"))) {
    const e = JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")) as Expected;
    if (!e.negatives) continue;
    const name = (p: string): string | null => componentKey(p, { ignoreVersion: true });
    const reasons = new Set((e.fpReasons ?? []).filter((r) => !r.axis || r.axis === "component").map((r) => name(r.id)));
    for (const n of e.negatives) assert.ok(reasons.has(name(n)), `${f}: 음성 ${n} 의 fpReasons 근거가 없다`);
    assert.notEqual(e.category, "image", `${f}: 이미지 fixture 의 제외 항목은 이름 표기 차이라 음성으로 쓰지 않는다`);
  }
});

test("SWHID: 원격 소스 fixture 는 커밋과 같은 swh:1:rev 를 기록한다", () => {
  let n = 0;
  for (const f of readdirSync(EXPECTED_DIR).filter((x) => x.endsWith(".json"))) {
    const e = JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")) as Expected;
    const g = e.input.git;
    if (!g) continue;
    n++;
    assert.ok(g.swh, `${f}: input.git.swh 가 없다`);
    assert.equal(g.swh.rev, `swh:1:rev:${g.commit}`);
  }
  assert.ok(n > 0);
});

test("validateExpected: swh.rev 가 커밋과 다르거나 dir 형식이 틀리면 거부한다", () => {
  const commit = "0".repeat(40);
  const git = { url: "https://github.com/o/r", commit, archiveSha256: "a".repeat(64) };
  const mk = (swh: unknown): Expected => mkExpected({ input: { kind: "source", ref: "fixtures/test-fixture", git: { ...git, swh } as never } });
  assert.throws(() => validateExpected(mk({ rev: `swh:1:rev:${"1".repeat(40)}`, dir: `swh:1:dir:${"2".repeat(40)}`, archived: true, checked: "2026-12-14" }), "test-fixture.json"), /swh\.rev/);
  assert.throws(() => validateExpected(mk({ rev: `swh:1:rev:${commit}`, dir: "swh:1:dir:xyz", archived: true, checked: "2026-12-14" }), "test-fixture.json"), /swh\.dir/);
  assert.equal(validateExpected(mk({ rev: `swh:1:rev:${commit}`, dir: `swh:1:dir:${"2".repeat(40)}`, archived: false, checked: "2026-12-14" }), "test-fixture.json").fixture, "test-fixture");
});
