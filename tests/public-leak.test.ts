// 공개/비공개 분리 invariant — 공개 산출물(results/public)에 상용·private 도구의 흔적이
// 없어야 한다. denylist(상용 도구명 나열)는 그 이름 자체가 공개 테스트 코드에 남아 누수가
// 되므로, 공개 레지스트리를 allowlist 로 쓴다: 공개 산출물의 모든 도구는 공개 어댑터
// (OSS + 커뮤니티 manifest)에 속해야 하고, 등급은 재현 가능(grade 1)이어야 한다.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import type { Score } from "../core/schema.js";
import type { OutRow } from "../runner/rescore.js";
import { isPub, redactHome, toOutRow } from "../runner/rescore.js";
import { loadPublicAdapters } from "../runner/registry.js";
import { publicSubmissionKeys } from "../runner/submission.js";
import { EXPECTED_DIR, PUBLIC_RESULTS_DIR, ROOT } from "./helpers.js";

let allow: Set<string>;
// 공개 쪽에 보관된 자체 보고 제출(grade 3)의 도구 키(<tool>@self-reported). 이 키의 행만 grade 3 으로 공개될 수 있다.
let submitted: Set<string>;
before(async () => {
  allow = new Set((await loadPublicAdapters()).map((a) => a.tool));
  submitted = await publicSubmissionKeys(PUBLIC_RESULTS_DIR);
});

const scores = (): Score[] => JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "scores.json"), "utf8"));
const outputs = (): OutRow[] => JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "outputs.json"), "utf8"));

test("공개 scores.json: 전 행이 grade 1 공개 어댑터 도구이거나, 공개 쪽에 보관된 자체 보고 제출이다", () => {
  for (const s of scores()) {
    if (s.grade === 3 && submitted.has(s.tool)) continue;
    assert.equal(s.grade, 1, `${s.tool}/${s.fixture}: 공개 결과에 grade ${s.grade} 행이 있다`);
    assert.ok(allow.has(s.tool), `${s.tool}: 공개 레지스트리에 없는 도구가 공개 점수에 있다(비공개 오버레이 누수 의심)`);
  }
});

test("공개 outputs.json: 전 행이 grade 1 공개 어댑터 도구이거나, 공개 쪽에 보관된 자체 보고 제출이다", () => {
  for (const o of outputs()) {
    if (o.grade === 3 && submitted.has(o.tool)) continue;
    assert.equal(o.grade, 1, `${o.tool}/${o.fixture}: 공개 결과에 grade ${o.grade} 행이 있다`);
    assert.ok(allow.has(o.tool), `${o.tool}: 공개 레지스트리에 없는 도구가 공개 outputs 에 있다`);
  }
});

test("공개 raw 파일명의 도구도 공개 어댑터여야 한다", () => {
  const rawDir = path.join(PUBLIC_RESULTS_DIR, "raw");
  if (!existsSync(rawDir)) return;
  // 원시 출력과 오류 전문(<fixture>__<tool>.error.log) 모두 공개 도구 것만 있어야 한다.
  for (const f of readdirSync(rawDir).filter((f) => f.endsWith(".rawbom.json") || f.endsWith(".error.log"))) {
    const stem = f.endsWith(".error.log") ? f.slice(0, -".error.log".length) : f.slice(0, -".rawbom.json".length);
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

test("공개 비공개 검증 fixture 해시 목록(holdout-hashes.json)은 fixture 이름, 파일 수, 묶음 해시만 담는다", () => {
  // 파일 경로나 파일별 해시는 비공개 fixture 의 내용을 드러낼 수 있어 results/private 의 상세 목록에만 둔다.
  const f = path.join(PUBLIC_RESULTS_DIR, "holdout-hashes.json");
  if (!existsSync(f)) return;
  const list = JSON.parse(readFileSync(f, "utf8")) as Record<string, unknown> & { fixtures: Record<string, unknown>[] };
  assert.deepEqual(Object.keys(list).filter((k) => !["schema", "algorithm", "round", "bundleRule", "fixtures"].includes(k)), [], "공개 목록에 예상하지 않은 최상위 키가 있다");
  for (const e of list.fixtures) {
    assert.deepEqual(Object.keys(e).sort(), ["bundle", "files", "fixture"], `${String(e.fixture)}: 공개 목록 항목에 이름, 파일 수, 묶음 해시 외의 값이 있다`);
    assert.match(String(e.bundle), /^[0-9a-f]{64}$/);
  }
});

test("isPub: 공개 필터는 grade 1 이면서 private 도구가 아닌 것만 통과시킨다", () => {
  const priv = new Set(["secret-tool"]);
  assert.equal(isPub(1, "syft", priv), true);
  assert.equal(isPub(2, "syft", priv), false); // 상용 등급
  assert.equal(isPub(3, "syft", priv), false); // 자체 보고 등급
  assert.equal(isPub(1, "secret-tool", priv), false); // 재현 가능해도 결과 비공개 트랙
  // 자체 보고 제출은 공개 쪽에 보관된 것만 공개한다(비공개 쪽 시험 가져오기는 공개되지 않는다).
  const subs = new Set(["vendor-tool@self-reported"]);
  assert.equal(isPub(3, "vendor-tool@self-reported", priv, subs), true);
  assert.equal(isPub(3, "other-tool@self-reported", priv, subs), false);
  assert.equal(isPub(1, "vendor-tool@self-reported", priv, subs), false);
});

test("원격 소스 fixture(input.git)는 받은 코드를 저장소에 싣지 않고 출처 README 만 둔다", () => {
  // 받은 코드가 fixtures/<name>/ 에 복사돼 커밋되면 공개 저장소가 제3자 소스를 다시 배포하게 되고,
  // 스캔 입력이 고정 커밋인지 저장소 사본인지도 흐려진다. 추적 파일과 추적되지 않은 파일을 모두 본다.
  for (const f of readdirSync(EXPECTED_DIR).filter((n) => n.endsWith(".json"))) {
    const e = JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")) as { fixture: string; input: { git?: unknown } };
    if (!e.input.git) continue;
    const rel = `fixtures/${e.fixture}`;
    const ls = (extra: string[]) => execFileSync("git", ["ls-files", ...extra, "--", rel], { cwd: ROOT, encoding: "utf8" }).split("\n").filter(Boolean);
    assert.deepEqual([...ls([]), ...ls(["--others", "--exclude-standard"])].sort(), [`${rel}/README.md`], `${e.fixture}: ${rel}/ 에는 README.md 만 둔다`);
  }
});

test("toOutRow: 오류 메시지의 홈 경로를 ~ 로 바꾼다(공개 outputs.json 에 계정 이름이 남지 않게)", () => {
  assert.equal(redactHome("Command failed: /home/alice/.local/bin/ort analyze", "/home/alice"), "Command failed: ~/.local/bin/ort analyze");
  const row = toOutRow({ tool: "t", toolVersion: "1", fixture: "f", axis: "component", grade: 1, components: [], vulnerabilities: [], durationMs: 0, error: `failed ${os.homedir()}/x` });
  assert.equal(row.error, "failed ~/x");
});
