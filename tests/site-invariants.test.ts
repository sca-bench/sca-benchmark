// 리더보드 산출물 invariant — 공개 사이트를 임시 디렉토리에 실제로 빌드해 깨짐(죽은 앵커,
// 비공개 등급 배지, colspan 어긋남)을 잡는다. 축 게이팅(measured)과 채점(scoreAll)의 일치도
// 속성 테스트로 고정한다(둘이 어긋나면 표가 조용히 깨진다).
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, mkdtempSync, existsSync } from "node:fs";
import path from "node:path";
import os from "node:os";
import type { Axis } from "../core/schema.js";
import { scoreAll } from "../core/score.js";
import { buildSite, measured, overviewCell, inputUnsupported, ecoOf, OTHER_ECO, COL_REACH_KEPT, COL_REACH_FILTER, COL_COMP, COL_LIC, COL_VULN, microAverage, bootstrapInterval, columnStats, intervalsOverlap, type OutputRow } from "../runner/site.js";
import { isUnsupportedInputError } from "../runner/rescore.js";
import { publicSubmissionKeys } from "../runner/submission.js";
import type { Score, Expected } from "../core/schema.js";
import { validateExpected } from "../core/validate.js";
import { EXPECTED_DIR, PUBLIC_RESULTS_DIR, mkOut } from "./helpers.js";

let outDir: string;
let index: string;
let analysis: string;
let indexKo: string;
let analysisKo: string;

before(async () => {
  outDir = mkdtempSync(path.join(os.tmpdir(), "scab-site-test-"));
  await buildSite(false, outDir); // 스모크 — throw 없이 생성돼야 한다.
  index = readFileSync(path.join(outDir, "index.html"), "utf8");
  analysis = readFileSync(path.join(outDir, "analysis.html"), "utf8");
  indexKo = readFileSync(path.join(outDir, "ko", "index.html"), "utf8");
  analysisKo = readFileSync(path.join(outDir, "ko", "analysis.html"), "utf8");
});

test("사이트 스모크: 영어판(index/analysis)과 한국어판(ko/)이 생성되고 비어 있지 않다", () => {
  for (const html of [index, analysis, indexKo, analysisKo]) assert.ok(html.length > 1000);
  assert.ok(index.includes('<html lang="en">'), "영어판이 기본이어야 한다");
  assert.ok(indexKo.includes('<html lang="ko">'), "ko/ 는 한국어판이어야 한다");
  assert.ok(index.includes("<h1>Leaderboard"), "영어판 제목이 없다");
  assert.ok(indexKo.includes("<h1>리더보드"), "한국어판 제목이 없다");
});

test("언어 전환 링크: 영어판은 ko/ 같은 페이지로, 한국어판은 ../ 같은 페이지로 간다", () => {
  assert.ok(index.includes('class="lang" href="ko/index.html"'), "영어 index 의 한국어 링크가 없다");
  assert.ok(analysis.includes('class="lang" href="ko/analysis.html"'), "영어 analysis 의 한국어 링크가 없다");
  assert.ok(indexKo.includes('class="lang" href="../index.html"'), "한국어 index 의 영어 링크가 없다");
  assert.ok(analysisKo.includes('class="lang" href="../analysis.html"'), "한국어 analysis 의 영어 링크가 없다");
});

test("영어판 표시 문구에 한글이 남지 않는다(언어 전환 링크와 정답 파일의 근거 문구 제외)", () => {
  for (const [name, html] of [["index.html", index], ["analysis.html", analysis]] as const) {
    // 정답 파일의 과탐, 미탐 근거(rsn)는 번역표에 없으면 원문을 보이므로 뺀다.
    const text = html.replace(/<script>[\s\S]*?<\/script>/g, "").replace(/<a class="lang"[^>]*>[^<]*<\/a>/, "").replace(/<span class="rsn">[^<]*<\/span>/g, "");
    const m = text.match(/[^<>"]*[가-힣][^<>"]*/);
    assert.equal(m, null, `${name} 에 한글 문구가 있다: ${m?.[0]}`);
  }
});

test("배포 묶음이 아닐 때 공개 저장소 링크는 sca-bench/sca-benchmark 를 가리킨다", () => {
  assert.ok(index.includes("https://github.com/sca-bench/sca-benchmark"), "새 저장소 주소가 없다");
  // 옛 주소와 옛 주관 단체 이름은 조립해서 쓴다(이 파일 자체가 공개 동기화의 옛 문구 점검에 걸리지 않게).
  const oldRepo = ["haksungjang", "sca-benchmark"].join("/") + '"';
  const oldOrg = ["OpenChain", "Korea", "Work", "Group"].join(" ");
  for (const html of [index, analysis, indexKo, analysisKo]) {
    assert.ok(!html.includes(oldRepo) && !html.includes(oldRepo.replace('"', "/")), "옛 저장소 주소가 남아 있다");
    assert.ok(!html.includes(oldOrg), "옛 주관 단체 문구가 남아 있다");
  }
  assert.ok(analysisKo.includes("docs/methodology.ko.md"), "한국어판 방법론 링크는 한국어 문서로 가야 한다");
  assert.ok(existsSync(path.join(outDir, "ko")));
});

test("드릴다운 앵커 무결성: 참조하는 #dd-*, #fx-* 가 전부 존재한다(죽은 앵커 금지)", () => {
  for (const html of [index, analysis, indexKo, analysisKo]) {
    const ids = new Set([...html.matchAll(/ id="((?:dd|fx)-[^"]+)"/g)].map((m) => m[1]));
    for (const m of html.matchAll(/href="#((?:dd|fx)-[^"]+)"/g)) {
      assert.ok(ids.has(m[1]!), `죽은 앵커: #${m[1]} 를 참조하지만 id 가 없다`);
    }
  }
});

test("공개 뷰 누수: grade 2 배지가 없고, grade 3 배지는 공개 쪽에 보관된 자체 보고 제출이 있을 때만 있다", async () => {
  const hasPublicSubmission = (await publicSubmissionKeys(PUBLIC_RESULTS_DIR)).size > 0;
  for (const html of [index, analysis, indexKo, analysisKo]) {
    assert.ok(!html.includes('badge g2'), "공개 뷰에 상용 등급 배지가 있다");
    if (!hasPublicSubmission) assert.ok(!html.includes('badge g3'), "공개 제출이 없는데 공개 뷰에 자체 보고 배지가 있다");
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
  assert.ok(/<span class="sym warn">⚠<\/span><\/dt><dd>Run error/.test(index), "오류 셀 범례가 없다");
  assert.ok(/<span class="sym warn">⚠<\/span><\/dt><dd>실행 오류/.test(indexKo), "한국어판 오류 셀 범례가 없다");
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
  assert.equal((indexKo.match(/class="tag noin"/g) ?? []).length, n, "한국어판 입력 미지원 태그 수가 오류 수와 다르다");
  assert.ok(index.includes("input unsupported n: fixtures counted as 0 in the average"), "입력 미지원 범례가 없다");
  assert.ok(indexKo.includes("입력 미지원 n: 도구가 받지 않는 입력이라 0 으로 평균에 넣은"), "한국어판 입력 미지원 범례가 없다");
});

test("데이터 날짜: run-info 의 toolDataDates 가 머리말과 취약점 칸에 나온다", () => {
  const ri = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "run-info.json"), "utf8")) as { toolDataDates?: Record<string, string> };
  for (const [tool, date] of Object.entries(ri.toolDataDates ?? {})) {
    assert.ok(index.includes(`${tool} uses ${date} data`), `${tool} 데이터 날짜가 머리말에 없다`);
    assert.ok(index.includes(`>data ${date}</span>`), `${tool} 데이터 날짜가 취약점 칸에 없다`);
    assert.ok(indexKo.includes(`${tool} 는 ${date} 데이터`), `${tool} 데이터 날짜가 한국어판 머리말에 없다`);
    assert.ok(indexKo.includes(`>데이터 ${date}</span>`), `${tool} 데이터 날짜가 한국어판 취약점 칸에 없다`);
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
    if (e.category === "dependency") assert.notEqual(ecoOf(e.fixture), OTHER_ECO, `${e.fixture} 가 FIXTURE_ECO 에 없다`);
  }
});

// ── 마이크로 평균과 부트스트랩 구간 ─────────────────────────────
const statsTables = (html: string): string[] => [...html.matchAll(/<table class="stats">[\s\S]*?<\/table>/g)].map((m) => m[0]);
const loadPublic = (): { scores: Score[]; outputs: OutputRow[]; deps: Expected[] } => {
  const scores = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "scores.json"), "utf8")) as Score[];
  const outputs = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "outputs.json"), "utf8")) as OutputRow[];
  const exps = readdirSync(EXPECTED_DIR).filter((f) => f.endsWith(".json"))
    .map((f) => validateExpected(JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")), f) as Expected);
  // 의존성 카테고리(categoryOf 의 기본값): category 가 없거나 dependency 이고, 이미지와 바이너리가 아니다.
  const deps = exps.filter((e) => (e.category ?? "dependency") === "dependency" && e.input.kind !== "image" && e.input.kind !== "firmware" && e.input.kind !== "binary"
    && !(e.axes?.length === 1 && e.axes[0] === "license" && (e.tools ?? []).includes("scancode")));
  return { scores, outputs, deps };
};

test("마이크로와 구간 표: 개요 표마다 하나씩 있고, 값이 형식에 맞으며 구간이 평균을 담는다", () => {
  for (const html of [index, indexKo]) {
    const glances = html.match(/<table class="glance">/g)?.length ?? 0;
    const tables = statsTables(html);
    assert.ok(glances > 0 && tables.length === glances, `개요 표 ${glances}개에 구간 표가 ${tables.length}개다`);
    let micro = 0;
    for (const t of tables) {
      const rows = [...t.matchAll(/<tr data-tool="[^"]+">([\s\S]*?)<\/tr>/g)].map((m) => m[1]!);
      assert.ok(rows.length > 0, "구간 표에 도구 행이 없다");
      for (const r of rows) {
        const macros = [...r.matchAll(/<td class="macro" data-macro="([^"]+)">(\d+)%<\/td>/g)];
        const cis = [...r.matchAll(/<td class="ci" data-lo="([^"]+)" data-hi="([^"]+)" data-n="(\d+)">(\d+)-(\d+)%/g)];
        assert.equal(macros.length, cis.length, "평균 칸과 구간 칸 수가 다르다");
        macros.forEach((m, i) => {
          const v = Number(m[1]);
          const [lo, hi] = [Number(cis[i]![1]), Number(cis[i]![2])];
          assert.ok([v, lo, hi].every((x) => Number.isFinite(x) && x >= 0 && x <= 1), `범위를 벗어난 값: ${m[0]} ${cis[i]![0]}`);
          assert.ok(lo <= v + 1e-4 && v <= hi + 1e-4, `구간 [${lo}, ${hi}] 이 평균 ${v} 를 담지 않는다`);
          assert.equal(Number(m[2]), Math.round(v * 100), "평균 표시가 값과 다르다");
          assert.ok(Number(cis[i]![4]) <= Number(cis[i]![5]), "구간 하한이 상한보다 크다");
          assert.ok(Number(cis[i]![3]) >= 1, "구간의 fixture 수가 0 이다");
        });
        for (const mm of r.matchAll(/<td class="micro" data-micro="([^"]+)">(\d+)%/g)) {
          const v = Number(mm[1]);
          assert.ok(Number.isFinite(v) && v >= 0 && v <= 1, `마이크로 값이 범위를 벗어났다: ${mm[0]}`);
          assert.equal(Number(mm[2]), Math.round(v * 100), "마이크로 표시가 값과 다르다");
          micro++;
        }
      }
    }
    assert.ok(micro > 0, "마이크로 값이 하나도 없다");
  }
  assert.ok(index.includes("Micro average and 95% interval") && indexKo.includes("마이크로 평균과 95% 구간"), "구간 표 제목이 없다");
  assert.ok(index.includes("<dt>95% interval</dt>") && indexKo.includes("<dt>95% 구간</dt>"), "표 읽는 법에 구간 설명이 없다");
});

test("마이크로와 구간 표: 두 번 생성해도 같다(고정 시드)", async () => {
  const again = mkdtempSync(path.join(os.tmpdir(), "scab-site-test-"));
  await buildSite(false, again);
  for (const f of ["index.html", path.join("ko", "index.html")]) {
    const a = statsTables(readFileSync(path.join(outDir, f), "utf8"));
    const b = statsTables(readFileSync(path.join(again, f), "utf8"));
    assert.deepEqual(a, b, `${f} 의 구간 표가 생성마다 다르다`);
  }
});

test("부트스트랩 구간: 결정적이고, 값이 하나면 그 값, 평균을 담는다", () => {
  const xs = [0, 0.5, 1, 1, 0.25, 0.75, 1, 0];
  assert.deepEqual(bootstrapInterval(xs), bootstrapInterval(xs));
  assert.deepEqual(bootstrapInterval([0.4]), { lo: 0.4, hi: 0.4 });
  assert.equal(bootstrapInterval([]), null);
  const ci = bootstrapInterval(xs)!;
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  assert.ok(ci.lo < mean && mean < ci.hi && ci.lo >= 0 && ci.hi <= 1);
  assert.ok(intervalsOverlap({ lo: 0, hi: 0.5 }, { lo: 0.5, hi: 1 }) && !intervalsOverlap({ lo: 0, hi: 0.4 }, { lo: 0.5, hi: 1 }));
});

test("마이크로 평균: 매크로와 같은 fixture 를 쓰고, 합산 개수가 fixture 점수의 개수와 맞는다", () => {
  const { scores, outputs, deps } = loadPublic();
  const ctx = { scores, outputs };
  // fixture 점수의 검출, 미탐 목록이 지표와 맞아야 합산이 의미가 있다.
  for (const s of scores) {
    const tp = s.detail.truePositives.length;
    if (s.axis === "component" || s.axis === "vulnerability") {
      if (s.metrics.recall !== undefined && tp + s.detail.falseNegatives.length > 0)
        assert.ok(Math.abs(tp / (tp + s.detail.falseNegatives.length) - s.metrics.recall) < 1e-3, `${s.tool}/${s.fixture}/${s.axis}: 목록과 재현율이 다르다`);
    } else if (s.axis === "license" && s.metrics.licenseMatchRate !== undefined && s.metrics.evaluated) {
      assert.ok(Math.abs(tp / s.metrics.evaluated - s.metrics.licenseMatchRate) < 1e-3, `${s.tool}/${s.fixture}: 일치 목록과 일치율이 다르다`);
    }
  }
  for (const col of [COL_COMP, COL_LIC, COL_VULN]) {
    for (const tool of new Set(scores.map((s) => s.tool))) {
      const st = columnStats(tool, deps, col, ctx);
      const vals = deps.map((e) => overviewCell(tool, e, col, ctx)).filter((v): v is number => typeof v === "number");
      if (!st) { assert.equal(vals.length, 0); continue; }
      assert.equal(st.n, vals.length);
      assert.ok(Math.abs(st.macro - vals.reduce((a, b) => a + b, 0) / vals.length) < 1e-12, `${tool} ${col.axis}: 평균이 개요 값과 다르다`);
      const m = microAverage(tool, deps, col, ctx)!;
      assert.equal(m.n, st.n, `${tool} ${col.axis}: 마이크로와 매크로의 fixture 수가 다르다`);
      assert.ok(m.value >= 0 && m.value <= 1 && m.tp >= 0 && m.fn >= 0 && m.fp >= 0);
      if (col === COL_COMP) {
        // 컴포넌트는 미탐이 정답 전체에서 검출을 뺀 수다(점수가 없는 0 칸은 정답 전체가 미탐).
        const used = deps.filter((e) => typeof overviewCell(tool, e, col, ctx) === "number");
        assert.equal(m.tp + m.fn, used.reduce((a, e) => a + e.components.length, 0), `${tool}: 합산 정답 수가 다르다`);
      }
      if (st.interval.lo === st.interval.hi) assert.equal(st.interval.lo, st.macro);
    }
  }
});
