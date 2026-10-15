// 공개/비공개 분리 invariant — 공개 산출물(results/public)에 상용·private 도구의 흔적이
// 없어야 한다. denylist(상용 도구명 나열)는 그 이름 자체가 공개 테스트 코드에 남아 누수가
// 되므로, 공개 레지스트리를 allowlist 로 쓴다: 공개 산출물의 모든 도구는 공개 어댑터
// (OSS + 커뮤니티 manifest)에 속해야 하고, 등급은 재현 가능(grade 1)이어야 한다.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import path from "node:path";
import type { Score } from "../core/schema.js";
import type { OutRow } from "../runner/rescore.js";
import { isPub } from "../runner/rescore.js";
import { loadPublicAdapters } from "../runner/registry.js";
import { EXPECTED_DIR, PUBLIC_RESULTS_DIR } from "./helpers.js";

let allow: Set<string>;
before(async () => {
  allow = new Set((await loadPublicAdapters()).map((a) => a.tool));
});

const scores = (): Score[] => JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "scores.json"), "utf8"));
const outputs = (): OutRow[] => JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "outputs.json"), "utf8"));

test("공개 scores.json: 전 행이 grade 1 이고 공개 어댑터 도구다", () => {
  for (const s of scores()) {
    assert.equal(s.grade, 1, `${s.tool}/${s.fixture}: 공개 결과에 grade ${s.grade} 행이 있다`);
    assert.ok(allow.has(s.tool), `${s.tool}: 공개 레지스트리에 없는 도구가 공개 점수에 있다(비공개 오버레이 누수 의심)`);
  }
});

test("공개 outputs.json: 전 행이 grade 1 이고 공개 어댑터 도구다", () => {
  for (const o of outputs()) {
    assert.equal(o.grade, 1, `${o.tool}/${o.fixture}: 공개 결과에 grade ${o.grade} 행이 있다`);
    assert.ok(allow.has(o.tool), `${o.tool}: 공개 레지스트리에 없는 도구가 공개 outputs 에 있다`);
  }
});

test("공개 raw 파일명의 도구도 공개 어댑터여야 한다", () => {
  const rawDir = path.join(PUBLIC_RESULTS_DIR, "raw");
  if (!existsSync(rawDir)) return;
  for (const f of readdirSync(rawDir).filter((f) => f.endsWith(".rawbom.json"))) {
    const stem = f.slice(0, -".rawbom.json".length);
    const sep = stem.indexOf("__");
    assert.ok(sep > 0, `${f}: raw 파일명이 <fixture>__<tool>.rawbom.json 규약이 아니다`);
    const tool = stem.slice(sep + 2);
    assert.ok(allow.has(tool), `${f}: 공개 레지스트리에 없는 도구의 raw 가 공개 디렉토리에 있다`);
  }
});

test("공개 결과의 모든 fixture 는 공개 정답(expected/*.json)에 있어야 한다(holdout 섞임 감지)", () => {
  const publicFixtures = new Set(
    readdirSync(EXPECTED_DIR).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -".json".length)),
  );
  for (const s of scores()) {
    assert.ok(publicFixtures.has(s.fixture), `${s.fixture}: 공개 정답에 없는 fixture 가 공개 점수에 있다(비공개 검증 fixture 누수 의심)`);
  }
  const rawDir = path.join(PUBLIC_RESULTS_DIR, "raw");
  if (!existsSync(rawDir)) return;
  for (const f of readdirSync(rawDir).filter((f) => f.endsWith(".rawbom.json"))) {
    const fx = f.slice(0, f.indexOf("__"));
    assert.ok(publicFixtures.has(fx), `${f}: 공개 정답에 없는 fixture 의 raw 가 공개 디렉토리에 있다`);
  }
});

test("isPub: 공개 필터는 grade 1 이면서 private 도구가 아닌 것만 통과시킨다", () => {
  const priv = new Set(["secret-tool"]);
  assert.equal(isPub(1, "syft", priv), true);
  assert.equal(isPub(2, "syft", priv), false); // 상용 등급
  assert.equal(isPub(3, "syft", priv), false); // 자체 보고 등급
  assert.equal(isPub(1, "secret-tool", priv), false); // 재현 가능해도 결과 비공개 트랙
});
