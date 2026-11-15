// 리더보드 산출물 invariant — 공개 사이트를 임시 디렉토리에 실제로 빌드해 깨짐(죽은 앵커,
// 비공개 등급 배지, colspan 어긋남)을 잡는다. 축 게이팅(measured)과 채점(scoreAll)의 일치도
// 속성 테스트로 고정한다(둘이 어긋나면 표가 조용히 깨진다).
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, mkdtempSync } from "node:fs";
import path from "node:path";
import os from "node:os";
import type { Axis } from "../core/schema.js";
import { scoreAll } from "../core/score.js";
import { buildSite, measured, overviewCell, inputUnsupported, ecoOf, COL_REACH_KEPT, COL_REACH_FILTER, type OutputRow } from "../runner/site.js";
import { isUnsupportedInputError } from "../runner/rescore.js";
import type { Score, Expected } from "../core/schema.js";
import { validateExpected } from "../core/validate.js";
import { EXPECTED_DIR, PUBLIC_RESULTS_DIR, mkOut } from "./helpers.js";

let outDir: string;
let index: string;
let analysis: string;

before(async () => {
  outDir = mkdtempSync(path.join(os.tmpdir(), "scab-site-test-"));
  await buildSite(false, outDir); // 스모크 — throw 없이 생성돼야 한다.
  index = readFileSync(path.join(outDir, "index.html"), "utf8");
  analysis = readFileSync(path.join(outDir, "analysis.html"), "utf8");
});

test("사이트 스모크: index/analysis 가 생성되고 비어 있지 않다", () => {
  assert.ok(index.length > 1000);
  assert.ok(analysis.length > 1000);
});

test("드릴다운 앵커 무결성: 참조하는 #dd-*, #fx-* 가 전부 존재한다(죽은 앵커 금지)", () => {
  for (const html of [index, analysis]) {
    const ids = new Set([...html.matchAll(/ id="((?:dd|fx)-[^"]+)"/g)].map((m) => m[1]));
    for (const m of html.matchAll(/href="#((?:dd|fx)-[^"]+)"/g)) {
      assert.ok(ids.has(m[1]!), `죽은 앵커: #${m[1]} 를 참조하지만 id 가 없다`);
    }
  }
});

test("공개 뷰 누수: grade 2/3(상용, 자체 보고) 배지가 없다", () => {
  for (const html of [index, analysis]) {
    assert.ok(!html.includes('badge g2'), "공개 뷰에 상용 등급 배지가 있다");
    assert.ok(!html.includes('badge g3'), "공개 뷰에 자체 보고 등급 배지가 있다");
  }
});

test("드릴다운 행 colspan 이 fixture 표의 열 수와 일치한다", () => {
  const thead = index.match(/<table class="fxtbl"><thead><tr>(.*?)<\/tr>/);
  assert.ok(thead, "fxtbl thead 를 찾지 못했다");
  const cols = (thead![1]!.match(/<th[ >]/g) ?? []).length;
  const spans = [...index.matchAll(/<tr class="dd-row" hidden><td colspan="(\d+)"/g)].map((m) => Number(m[1]));
  assert.ok(spans.length > 0, "dd-row 를 찾지 못했다");
  for (const s of spans) assert.equal(s, cols, `dd-row colspan=${s} 이 열 수 ${cols} 와 다르다`);
});

test("실행 오류 셀: 점수 없는 오류는 0% 가 아니라 ⚠ 로 렌더된다", () => {
  // 범례는 항상 있어야 한다("표 읽는 법"의 색과 기호 묶음 한 항목).
  assert.ok(/<span class="sym warn">⚠<\/span><\/dt><dd>실행 오류/.test(index), "오류 셀 범례가 없다");
  // 오류 행은 fixture 표 안에 도구별로 나온다(카테고리 순위 표에는 오류가 평균에서 빠져 안 보인다).
  // 점수 행 없이 오류만 있는 (도구, fixture)가 데이터에 있으면 ⚠ 셀이 실제로 나와야 한다.
  const scores = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "scores.json"), "utf8")) as { tool: string; fixture: string }[];
  const outputs = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "outputs.json"), "utf8")) as { tool: string; fixture: string; error?: string }[];
  const scored = new Set(scores.map((s) => `${s.tool}|${s.fixture}`));
  const errOnly = outputs.filter((o) => o.error && !scored.has(`${o.tool}|${o.fixture}`));
  if (errOnly.length > 0) {
    assert.ok(index.includes('class="na err"'), "점수 없는 오류가 있는데 ⚠ 셀이 렌더되지 않았다");
  }
});

test("입력 미지원: 0 은 평균에 남고, 표시는 탐지 실패와 구분된다", () => {
  const outputs = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "outputs.json"), "utf8")) as OutputRow[];
  // 실행되지 않은 (도구, fixture)와 입력 미지원 오류는 입력 미지원, 정상 실행은 아니다.
  assert.equal(inputUnsupported("no-such-tool", "no-such-fixture", outputs), true);
  const ok = outputs.find((o) => !o.error);
  if (ok) assert.equal(inputUnsupported(ok.tool, ok.fixture, outputs), false);
  // 입력 미지원 오류가 있으면 검증 대상 표에 그 수만큼 태그가 나온다.
  const n = outputs.filter((o) => o.error && isUnsupportedInputError(o.error)).length;
  assert.equal((index.match(/class="tag noin"/g) ?? []).length, n, "입력 미지원 태그 수가 오류 수와 다르다");
  assert.ok(index.includes("입력 미지원 n: 도구가 받지 않는 입력이라 0 으로 평균에 넣은"), "입력 미지원 범례가 없다");
});

test("데이터 날짜: run-info 의 toolDataDates 가 머리말과 취약점 칸에 나온다", () => {
  const ri = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "run-info.json"), "utf8")) as { toolDataDates?: Record<string, string> };
  for (const [tool, date] of Object.entries(ri.toolDataDates ?? {})) {
    assert.ok(index.includes(`${tool} 는 ${date} 데이터`), `${tool} 데이터 날짜가 머리말에 없다`);
    assert.ok(index.includes(`>데이터 ${date}</span>`), `${tool} 데이터 날짜가 취약점 칸에 없다`);
  }
});

test("속성: measured(site)와 scoreAll(채점)의 축 게이팅이 모든 expected 에서 일치한다", () => {
  const axes: Axis[] = ["component", "license", "vulnerability"];
  const allProduces: Axis[] = ["component", "license", "vulnerability", "binary-firmware"];
  for (const f of readdirSync(EXPECTED_DIR).filter((f) => f.endsWith(".json"))) {
    const e = validateExpected(JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")), path.join(EXPECTED_DIR, f));
    // 전 축을 내는 가상 도구가 채점되는 축(exp.axes 한정 포함 — cli/rescore 와 같은 필터).
    const scoredAxes = new Set(
      scoreAll(e, mkOut({ fixture: e.fixture }), allProduces)
        .map((s) => s.axis)
        .filter((a) => !e.axes || e.axes.includes(a)),
    );
    for (const a of axes) {
      assert.equal(measured(e, a), scoredAxes.has(a), `${e.fixture}: 축 ${a} 에서 measured 와 scoreAll 이 어긋난다`);
    }
  }
});

test("개요 값: 실행 대상이 아니거나 정답이 없는 칸은 평균에서 빠지고, 남은 값은 fixture 점수의 평균과 같다", () => {
  const scores = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "scores.json"), "utf8")) as Score[];
  const outputs = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "outputs.json"), "utf8")) as OutputRow[];
  const exps = readdirSync(EXPECTED_DIR).filter((f) => f.endsWith(".json"))
    .map((f) => validateExpected(JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")), f) as Expected);
  const reach = exps.filter((e) => e.category === "reachability");
  if (reach.length === 0) return;
  for (const col of [COL_REACH_KEPT, COL_REACH_FILTER]) {
    for (const tool of new Set(scores.filter((s) => s.axis === "reachability").map((s) => s.tool))) {
      const vals = reach.map((e) => overviewCell(tool, e, col, { scores, outputs })).filter((v): v is number => typeof v === "number");
      // 개요는 분류별로 묶는다. 다른 분류의 fixture 가 도달성 축을 함께 재도(예: go-vuln-subpackage) 그 점수는 이 평균에 들지 않는다.
      const reachNames = new Set(reach.map((e) => e.fixture));
      const direct = scores.filter((s) => s.tool === tool && s.axis === "reachability" && reachNames.has(s.fixture)).map((s) => col.get(s.metrics)).filter((v): v is number => v !== undefined);
      assert.equal(vals.length, direct.length, `${tool} ${col.h}: 평균에 든 칸 수가 정답이 있는 fixture 수와 다르다`);
      if (vals.length) {
        const avg = (xs: number[]): number => xs.reduce((a, b) => a + b, 0) / xs.length;
        assert.ok(Math.abs(avg(vals) - avg(direct)) < 1e-9, `${tool} ${col.h}: 개요 ${avg(vals)} 와 fixture 평균 ${avg(direct)} 이 다르다`);
      }
    }
  }
  // 실행 대상이 아닌 도구(fixture tools 밖)는 미지원이다.
  const notListed = reach.find((e) => e.tools && !e.tools.includes("cdxgen") && e.vulnerabilities.some((v) => v.reachability === "affected"));
  if (notListed) assert.equal(overviewCell("cdxgen", notListed, COL_REACH_KEPT, { scores, outputs }), "unsupported");
});

test("생태계 분류: 의존성 fixture 는 모두 생태계 표에 들어 있다(빠지면 리더보드에서 기타로 묶인다)", () => {
  for (const f of readdirSync(EXPECTED_DIR).filter((f) => f.endsWith(".json"))) {
    const e = validateExpected(JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")), f);
    if (e.category === "dependency") assert.notEqual(ecoOf(e.fixture), "기타", `${e.fixture} 가 FIXTURE_ECO 에 없다`);
  }
});
