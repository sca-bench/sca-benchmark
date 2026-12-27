// 공개 문서와 리더보드 문구가 현재 결과와 어긋나지 않는지 검사한다. 판정 함수와 예외 규칙은 runner/doc-check.ts 에 있다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { applyExceptions, collectClaims, expected, highlightFixtureCount, highlightTotals, highlightValues, invalidExceptions, isPastObservation, links, parity, type Claim, type DocException } from "../runner/doc-check.js";
import { summaryValues } from "../runner/doc-summary.js";
import { FIXTURE_DESC, GUIDE } from "../runner/site.js";
import { FIXTURE_DESC_EN, GUIDE_EN } from "../runner/site-en.js";
import type { Score } from "../core/schema.js";
import { ROOT } from "./helpers.js";

const read = <T>(file: string): T => JSON.parse(readFileSync(path.join(ROOT, file), "utf8")) as T;

test("회차 요약의 평균은 results/public 에서 다시 계산한 값과 같다(소수 둘째 자리, 차이 0.005 이하)", () => {
  const values = highlightValues();
  assert.deepEqual(values.filter((v) => !v.ok).map((v) => `${v.lang} ${v.tool} ${v.column}: 문서 ${v.claim}, 계산 ${v.actual.toFixed(3)}`), []);
  const keys = (lang: string): string[] => values.filter((v) => v.lang === lang).map((v) => `${v.tool} ${v.column} ${v.claim}`).sort();
  assert.deepEqual(keys("ko"), keys("en"), "한국어와 영어 요약이 같은 평균을 적어야 한다");
  // 문장 형식이 바뀌어 대조에서 빠지는 평균이 없게, 요약의 소수 둘째 자리 숫자는 모두 읽혀야 한다.
  const highlights = read<{ items: string[]; itemsEn: string[] }>("reports/highlights.json");
  for (const [lang, items] of [["ko", highlights.items], ["en", highlights.itemsEn]] as const) {
    const written = items.join(" ").match(/(?<![\d.])[01]\.\d\d(?![\d.])/g) ?? [];
    assert.equal(keys(lang).length, written.length, `${lang} 요약에서 대조하지 못한 평균이 있다`);
  }
  const counts = [...`${highlights.items.join(" ")} ${highlights.itemsEn.join(" ")}`.matchAll(/소스 fixture (\d+)종|(\d+) source fixtures/g)].map((m) => Number(m[1] ?? m[2]));
  assert.deepEqual(counts.filter((n) => n !== highlightFixtureCount()), [], "평균의 모집단 fixture 수가 다르다");
  const totals = highlightTotals();
  assert.equal(totals.length, 2, "영한 요약의 공개 fixture 개수 문장을 읽지 못했다");
  assert.deepEqual(totals.filter((n) => n !== expected.length), [], "공개 fixture 개수가 다르다");
});

test("영어 리더보드에 번역 없는 과탐, 미탐 근거가 없다", () => {
  const translated = read<Record<string, string>>("runner/site-reasons-en.json");
  const reasons = (expected as unknown as { fpReasons?: { reason: string }[]; fnReasons?: { reason: string }[] }[])
    .flatMap((e) => [...(e.fpReasons ?? []), ...(e.fnReasons ?? [])].map((r) => r.reason));
  assert.ok(reasons.length > 0);
  assert.deepEqual([...new Set(reasons)].filter((r) => !translated[r]), []);
});

test("리더보드의 fixture 설명과 입력 유형별 참조에 모든 fixture 가 있다", () => {
  const names = expected.map((e) => e.fixture);
  const guided = new Set(GUIDE.flatMap((g) => g.fixtures));
  assert.deepEqual(names.filter((n) => !FIXTURE_DESC[n]), [], "FIXTURE_DESC 에 없다");
  assert.deepEqual(names.filter((n) => !FIXTURE_DESC_EN[n]), [], "FIXTURE_DESC_EN 에 없다");
  assert.deepEqual(names.filter((n) => !guided.has(n)), [], "GUIDE 에 없다");
  assert.deepEqual([...guided].filter((n) => !names.includes(n)), [], "GUIDE 가 없는 fixture 를 가리킨다");
  assert.equal(GUIDE_EN.length, GUIDE.length, "GUIDE_EN 의 행 수가 GUIDE 와 다르다");
});

test("지난 회차는 수치와 같은 절, 콜론 제목, 표의 회차 칸에 적혔을 때만 과거 관찰이다", () => {
  const past = (sentence: string, claim: string): boolean => isPastObservation(sentence, sentence.indexOf(claim), "2026-12");
  assert.ok(past("cdxgen scored 0.5 in the 2026-07 round", "0.5"));
  assert.ok(past("2026-07 회차에는 6/15 였다", "6/15"));
  assert.ok(past("Results (2026-07 round): component F1 syft 0.5, trivy 0.6", "0.6"));
  assert.ok(past("| bomlens | 2026-07 round | 0.5 |", "0.5"));
  assert.ok(!past("Compared with the 2026-11 round, bomlens now has F1 0.75.", "0.75"));
  assert.ok(!past("2026-11 회차와 비교하면, bomlens 의 F1 은 0.75 다.", "0.75"));
  assert.ok(!past("Results (2026-12 round): 0.5", "0.5"));
  assert.ok(!past("2026-07 회차와 2026-12 회차에 0.6", "0.6"));
  assert.ok(!past("measured on 2026-07-03 as 0.5", "0.5"));
});

const exceptions = read<DocException[]>("tests/doc-number-exceptions.json");
const describe = (c: Claim): string => `${c.file}:${c.line} [${c.kind}] "${c.claim}" 실제: ${c.actual}`;
const ADVICE = "문서를 고치거나, 지난 관찰이면 수치와 같은 절에 YYYY-MM 회차(round)를 적는다. 회차가 바뀌었으면 예외 목록(tests/doc-number-exceptions.json)을 정리한다";

test("문서와 리더보드 문구의 점수, 도구 판, 개수가 현재 결과와 같다(예외는 tests/doc-number-exceptions.json)", (t) => {
  assert.deepEqual(invalidExceptions(exceptions), [], "예외에는 reason, contains 와 claim, expectActual(인용한 연구의 판은 cited, claims)을 적는다");
  const claims = collectClaims();
  const count = (verdict: Claim["verdict"], kind?: string): number => claims.filter((c) => c.verdict === verdict && (!kind || c.kind === kind)).length;
  t.diagnostic(`수치 주장 ${claims.length}, 기계 대조 밖 ${count("manual")}`);
  // 점검기가 아무것도 읽지 못해 통과하는 일이 없게 한다. 대조하는 종류마다 일치가 하나는 있어야 하고,
  // 전체 일치 하한 150 은 2026-12-20 의 199 건에서 문서 개편 여유 4분의 1을 뺀 값이다.
  for (const kind of ["score", "tool-version", "tool-version-link", "fixture-count", "tool-count", "fixture-size"]) assert.ok(count("ok", kind) > 0, `${kind} 를 하나도 대조하지 못했다`);
  assert.ok(count("ok") >= 150);
  const { open, unused } = applyExceptions(claims, exceptions);
  assert.deepEqual(open.map(describe), [], ADVICE);
  assert.deepEqual(unused, [], `더는 필요 없는 예외는 지운다. ${ADVICE}`);
});

test("영어의 '수치 for 도구' 표기와 영어 수사 도구 개수도 대조한다", () => {
  const rows = read<Score[]>("results/public/scores.json").map((r) => (r.tool === "cdxgen" && r.fixture === "app-bat" && r.axis === "license" ? { ...r, metrics: { ...r.metrics, licenseMatchRate: 0.5 } } : r));
  const { open } = applyExceptions(collectClaims(["docs/fixtures.md"], rows), exceptions);
  assert.ok(open.some((c) => c.claim === "1.0" && c.actual!.startsWith("cdxgen@app-bat")), "뒤에 적은 도구의 값을 대조해야 한다");
});

test("결과가 바뀌면 예외가 덮지 못한다", () => {
  const scores = read<Score[]>("results/public/scores.json");
  const changed = (tool: string, fixture: string, metric: string, value: number): string[] => {
    const rows = scores.map((r) => (r.tool === tool && r.fixture === fixture && metric in r.metrics ? { ...r, metrics: { ...r.metrics, [metric]: value } } : r));
    return applyExceptions(collectClaims(undefined, rows), exceptions).open.map((c) => `${c.file} ${c.claim}`);
  };
  const java = changed("syft", "java-maven", "recall", 0.45);
  for (const file of ["docs/related-work.md", "docs/related-work.ko.md"]) assert.ok(java.includes(`${file} 0.31`), `${file} 의 0.31 이 걸려야 한다`);
  const caddy = changed("dependency-check", "app-caddy", "f1", 0.3);
  for (const file of ["docs/fixtures.md", "docs/fixtures.ko.md"]) assert.ok(caddy.includes(`${file} 0.414`), `${file} 의 0.414 가 걸려야 한다`);
  // 실제값이 바뀐 주장과 문장이 바뀐 주장은 같은 예외로 덮이지 않는다.
  const claims = collectClaims();
  const moved = claims.map((c) => (c.verdict === "mismatch" ? { ...c, actual: "9.9.9", claim: `${c.claim}0` } : c));
  assert.equal(applyExceptions(moved, exceptions).open.length, moved.filter((c) => c.verdict === "mismatch").length);
});

test("영어판과 한국어판 문서 쌍의 헤딩 순서, 표 행 수, 코드 블록 수가 같다", () => {
  assert.deepEqual(parity().map((d) => `${d.pair} [${d.item}] en=${d.en} ko=${d.ko}`), []);
});

test("내부 상대 링크와 앵커가 깨지지 않았다", () => {
  const report = links();
  // 2026-12-20 에 1784건이다. 대부분은 리더보드 4쪽의 내부 링크라, 1000 미만이면 링크를 읽지 못한 것으로 본다.
  assert.ok(report.checked > 1000);
  assert.deepEqual(report.broken, []);
});

const wrong = (text?: string): string[] => summaryValues(text).filter((v) => !v.ok).map((v) => `${v.where}: 문서 ${v.claim}, 계산 ${v.actual}`);

test("reports/SUMMARY.md 의 표와 본문 수치가 results/public 에서 다시 계산한 값과 같다", () => {
  assert.ok(summaryValues().length > 150, "요약에서 읽은 수치가 너무 적다");
  assert.deepEqual(wrong(), []);
});

test("SUMMARY 점검은 낡은 값과 빠진 행을 잡는다", () => {
  const text = readFileSync(path.join(ROOT, "reports", "SUMMARY.md"), "utf8");
  for (const [from, to] of [["| ORT | 0.72 |", "| ORT | 0.71 |"], ["| ORT | 0 |\n", ""], ["0.13 → 0,", "0.13 → 1.00,"], ["cdxgen 0.91 이다", "cdxgen 0.72 이다"], ["trivy 0.63,", "trivy 0.64,"]] as const) {
    assert.ok(text.includes(from), from);
    assert.ok(wrong(text.replace(from, to)).length > 0, `${from} 를 바꾼 것을 잡아야 한다`);
  }
});
