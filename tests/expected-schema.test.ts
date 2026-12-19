// expected/*.json 전수 스키마 검증 — 정답 데이터가 깨진 채 채점에 들어가는 것을 막는다.
// 검증기 자체의 동작(무엇을 거부하는가)도 여기서 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { validateExpected } from "../core/validate.js";
import { rootKeyOf, rootKeys } from "../core/score.js";
import type { Expected } from "../core/schema.js";
import { EXPECTED_DIR, mkExpected } from "./helpers.js";

test("expected/*.json 전수가 스키마 검증을 통과한다", () => {
  const files = readdirSync(EXPECTED_DIR).filter((f) => f.endsWith(".json"));
  assert.ok(files.length > 0, "expected 디렉토리가 비어 있으면 안 된다");
  for (const f of files) {
    const p = path.join(EXPECTED_DIR, f);
    // 실패 시 파일·필드 경로가 담긴 에러가 그대로 테스트 실패 메시지가 된다.
    validateExpected(JSON.parse(readFileSync(p, "utf8")), p);
  }
});

test("validateExpected: 유효한 최소 정답을 통과시킨다", () => {
  const e = mkExpected({
    components: [{ purl: "pkg:npm/lodash", version: "4.17.21", licenses: ["MIT"], scope: "direct" }],
    vulnerabilities: [{ cve: "CVE-2021-0001", affectedPurl: "pkg:npm/lodash", aliases: ["GHSA-aaaa-bbbb-cccc"] }],
  });
  assert.equal(validateExpected(e, "test-fixture.json").fixture, "test-fixture");
});

test("validateExpected: fixture 와 파일명 불일치를 거부한다", () => {
  assert.throws(() => validateExpected(mkExpected(), "expected/other-name.json"), /fixture.*파일명/);
});

test("validateExpected: 깨진 purl 을 파일·필드 경로와 함께 거부한다", () => {
  const e = mkExpected({
    components: [{ purl: "lodash@4.17.21", version: "4.17.21", licenses: [], scope: "direct" }],
  });
  assert.throws(() => validateExpected(e, "expected/test-fixture.json"), (err: Error) => {
    assert.match(err.message, /test-fixture\.json/);
    assert.match(err.message, /components\[0\]\.purl/);
    return true;
  });
});

test("validateExpected: 중복 purl 을 거부한다(채점 분모 부풀림 차단)", () => {
  const e = mkExpected({
    components: [
      { purl: "pkg:npm/lodash", version: "4.17.21", licenses: [], scope: "direct" },
      { purl: "pkg:npm/lodash", version: "4.17.21", licenses: [], scope: "direct" },
    ],
  });
  assert.throws(() => validateExpected(e, "test-fixture.json"), /중복/);
});

test("validateExpected: 같은 패키지의 다른 버전은 중복이 아니다", () => {
  const e = mkExpected({
    components: [
      { purl: "pkg:npm/lodash", version: "4.17.21", licenses: [], scope: "transitive" },
      { purl: "pkg:npm/lodash", version: "3.10.1", licenses: [], scope: "transitive" },
    ],
  });
  validateExpected(e, "test-fixture.json");
});

test("validateExpected: 잘못된 enum 값(kind, scope, axes)을 거부한다", () => {
  assert.throws(
    () => validateExpected(mkExpected({ input: { kind: "tarball" as never, ref: "x" } }), "test-fixture.json"),
    /input\.kind/,
  );
  assert.throws(
    () => validateExpected(mkExpected({ components: [{ purl: "pkg:npm/a", version: "", licenses: [], scope: "runtime" as never }] }), "test-fixture.json"),
    /scope/,
  );
  assert.throws(
    () => validateExpected(mkExpected({ axes: ["licence" as never] }), "test-fixture.json"),
    /axes\[0\]/,
  );
});

test("validateExpected: 취약점 식별자 형식을 강제한다", () => {
  assert.throws(
    () => validateExpected(mkExpected({ vulnerabilities: [{ cve: "44228", affectedPurl: "pkg:npm/a" }] }), "test-fixture.json"),
    /vulnerabilities\[0\]\.cve/,
  );
});

test("validateExpected: vulnComplete=true 인데 취약점이 비면 모순으로 거부한다", () => {
  assert.throws(
    () => validateExpected(mkExpected({ vulnComplete: true }), "test-fixture.json"),
    /vulnComplete/,
  );
});

test("validateExpected: 여러 오류를 한 번에 모아 보고한다", () => {
  const e = mkExpected({
    components: [{ purl: "bad", version: "", licenses: [], scope: "direct" }],
    vulnerabilities: [{ cve: "bad", affectedPurl: "pkg:npm/a" }],
  });
  assert.throws(() => validateExpected(e, "test-fixture.json"), (err: Error) => {
    assert.match(err.message, /components\[0\]\.purl/);
    assert.match(err.message, /vulnerabilities\[0\]\.cve/);
    return true;
  });
});

test("validateExpected: 수용 기준 기록(purpose, lockfile, derivation, review)의 형식을 강제한다", () => {
  const ok = mkExpected({
    purpose: "lockfile 없이 해석형 도구와 파서가 갈린다",
    lockfile: "absent",
    derivation: { method: "컨테이너에서 실제 빌드", script: "truth/test-fixture/derive.sh", date: "2026-12-13" },
    review: { method: "independent-agent", by: "독립 에이전트 재도출", date: "2026-12-13" },
  });
  validateExpected(ok, "test-fixture.json");
  assert.throws(() => validateExpected(mkExpected({ lockfile: "maybe" as never }), "test-fixture.json"), /lockfile/);
  assert.throws(() => validateExpected(mkExpected({ derivation: { method: "x", date: "13/12/2026" } }), "test-fixture.json"), /derivation\.date/);
  assert.throws(() => validateExpected(mkExpected({ review: { method: "robot" as never, by: "x", date: "2026-12-13" } }), "test-fixture.json"), /review\.method/);
});

test("정답 컴포넌트와 negatives 는 프로젝트 자신(타입을 뺀 루트 키)과 겹치지 않는다", () => {
  // 채점은 프로젝트 자신을 purl 타입과 상관없이 도구 출력에서 거른다(core/score.ts rootKeyOf). 정답 항목이 그 키와
  // 겹치면 맞게 찾은 것이 조용히 지워져 미탐이 되므로, 그런 정답은 만들지 않는다.
  for (const f of readdirSync(EXPECTED_DIR).filter((x) => x.endsWith(".json"))) {
    const exp = JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")) as Expected;
    const roots = rootKeys(exp);
    const negatives = (exp.negatives ?? []).map((n) => (typeof n === "string" ? n : (n as { purl: string }).purl));
    for (const purl of [...exp.components.map((c) => c.purl), ...negatives]) {
      const k = rootKeyOf(purl);
      assert.ok(!(k && roots.has(k)), `${f}: ${purl} 가 프로젝트 자신의 키(${k})와 겹친다`);
    }
  }
});
