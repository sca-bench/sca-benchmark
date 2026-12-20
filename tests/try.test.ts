// 내 도구 평가하기(runner/try.ts). 공식 채점과 같은 점수를 내는지, 사용자가 흔히 하는 실수를 0 점으로 만들지 않는지 본다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { STARTER, axisCell, buildSubmission, compareRows, evaluate, fixtureOf, headline, parseCsv, parseResult, questions, readAnswer, reportHtml } from "../runner/try.js";
import type { Expected, Score } from "../core/schema.js";
import { logger } from "../core/log.js";
import { ROOT } from "./helpers.js";

const json = <T>(p: string): T => JSON.parse(readFileSync(new URL(`../${p}`, import.meta.url), "utf8")) as T;
const expecteds = readdirSync(new URL("../expected", import.meta.url)).filter((f) => f.endsWith(".json")).map((f) => json<Expected>(`expected/${f}`));
const published = json<Score[]>("results/public/scores.json");
const raw = (f: string, t: string): { file: string; text: string } => ({ file: `${f}.json`, text: readFileSync(new URL(`../results/public/raw/${f}__${t}.rawbom.json`, import.meta.url), "utf8") });

/** 테스트 러너의 TAP 은 stdout 으로 나가므로, 제출 안내는 logger 만 가로챈다. */
function captureLog(): { chunks: string[]; restore: () => void } {
  const chunks: string[] = [];
  const info = logger.info, warn = logger.warn, error = logger.error;
  logger.info = (msg) => { chunks.push(msg); };
  logger.warn = (msg) => { chunks.push(msg); };
  logger.error = (msg) => { chunks.push(msg); };
  return { chunks, restore: () => { logger.info = info; logger.warn = warn; logger.error = error; } };
}

async function withoutTty<T>(fn: () => Promise<T>): Promise<T> {
  const desc = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
  Object.defineProperty(process.stdin, "isTTY", { configurable: true, value: false });
  try { return await fn(); }
  finally {
    if (desc) Object.defineProperty(process.stdin, "isTTY", desc);
    else delete (process.stdin as { isTTY?: boolean }).isTTY;
  }
}

test("try: 공개 원시 출력을 넣으면 리더보드와 같은 점수가 나온다", () => {
  for (const tool of ["trivy", "cdxgen", "syft"]) {
    const files = STARTER.filter((f) => existsSync(new URL(`../results/public/raw/${f}__${tool}.rawbom.json`, import.meta.url))).map((f) => raw(f, tool));
    const ev = evaluate(files, expecteds, "mine");
    assert.deepEqual(ev.failed, []);
    assert.ok(ev.fixtures.length > 0);
    for (const s of ev.scores) {
      const p = published.find((x) => x.tool === tool && x.fixture === s.fixture && x.axis === s.axis);
      if (p) assert.equal(headline(s), headline(p), `${tool} ${s.fixture} ${s.axis}`);
    }
  }
});

test("try: 시작용 fixture 는 모두 있고 컴포넌트를 채점한다", () => {
  for (const f of STARTER) assert.ok((expecteds.find((e) => e.fixture === f)?.components.length ?? 0) > 0, f);
});

test("try: 비교는 내가 채점한 fixture 에서만 평균을 낸다", () => {
  const ev = evaluate([raw("java-maven", "trivy")], expecteds, "mine");
  const rows = compareRows(ev, published, "mine", expecteds);
  for (const r of rows) for (const v of Object.values(r.avg)) assert.equal(v.n, 1);
  assert.equal(rows.filter((r) => r.mine).length, 1);
});

test("try: CSV 로도 채점한다(purl 열, 또는 type, name, version 열)", () => {
  const e = expecteds.find((x) => x.fixture === "java-maven")!;
  const byPurl = "purl,license\n" + e.components.map((c) => `${c.purl},"${c.licenses.join(";")}"`).join("\n");
  const byName = "﻿Type;Name;Version\r\n" + e.components.map((c) => { const [, g, a] = c.purl.split("@")[0]!.split("/"); return `Maven;${g}:${a};${c.version}`; }).join("\r\n");
  for (const text of [byPurl, byName]) {
    const ev = evaluate([{ file: "java-maven.csv", text }], expecteds, "mine");
    assert.deepEqual(ev.failed, []);
    assert.equal(ev.scores.find((s) => s.axis === "component")?.metrics.f1, 1);
  }
  assert.deepEqual(parseCsv('a,b\n"x, ""y""",z\n'), [["a", "b"], ['x, "y"', "z"]]);
});

test("try: 형식 문제는 0 점이 아니라 읽지 못한 파일로 알린다", () => {
  const noPurl = JSON.stringify({ bomFormat: "CycloneDX", components: [{ type: "library", name: "a", version: "1" }] });
  const bad = [["java-maven.json", noPurl], ["npm-nolock.xlsx", "x"], ["go-mod.json", "{"], ["hello.json", "{}"], ["py-pinned.csv", "a,b\n1,2"]] as const;
  const ev = evaluate(bad.map(([file, text]) => ({ file, text })), expecteds, "mine");
  assert.equal(ev.failed.length, bad.length);
  assert.equal(ev.scores.length, 0);
  // 정말로 아무것도 찾지 못한 결과는 0 점이다.
  const empty = evaluate([{ file: "java-maven.json", text: JSON.stringify({ bomFormat: "CycloneDX", components: [] }) }], expecteds, "mine");
  assert.equal(empty.scores[0]?.metrics.recall, 0);
});

test("try: 라이선스와 취약점이 없는 CSV 는 제출 axes 에서 빼고, 알 수 없는 type 은 거부한다", () => {
  const ev = evaluate([{ file: "npm-vuln-pinned.csv", text: "purl\npkg:npm/lodash@4.17.15\n" }], expecteds, "mine");
  assert.deepEqual(ev.axes, ["component"]);
  assert.ok(ev.scores.some((s) => s.axis === "license"));
  assert.throws(() => parseResult("a.csv", "type,name,version\nwhat,a,1\n"));
});

test("try: 라이선스를 내지 않은 칸은 0 이고, 채점 행이 없는 취약점은 미지원이며, 측정하지 않는 항목은 대시다", () => {
  const ev = evaluate([raw("java-maven", "syft")], expecteds, "mine");
  assert.equal(ev.scores.find((s) => s.axis === "license")?.metrics.licenseMatchRate, 0);
  const rows = compareRows(ev, published, "mine", expecteds);
  const mine = rows.find((r) => r.mine)!;
  const syft = rows.find((r) => r.tool === "syft")!;
  assert.equal(axisCell(mine, "license"), "0%");
  assert.equal(axisCell(syft, "license"), "0%");
  assert.equal(axisCell(mine, "vulnerability"), "unsupported");
  const html = reportHtml(ev, rows, expecteds, published, { tool: "mine", round: "2026-12", pending: [] });
  assert.match(html, /<tr class="mine"><td>mine<\/td><td>[^<]*<\/td><td>0%/);
  assert.match(html, /unsupported/);
  const noVuln = evaluate([raw("android-app", "syft")], expecteds, "mine");
  const noVulnRows = compareRows(noVuln, published, "mine", expecteds);
  assert.equal(axisCell(noVulnRows.find((r) => r.mine)!, "vulnerability"), "-");
});

test("try: 파일 이름은 가장 긴 fixture 이름에 맞춘다", () => {
  const n = ["maven-uber-jar", "maven-uber-jar-bare", "go-mod"];
  assert.equal(fixtureOf("maven-uber-jar-bare.json", n), "maven-uber-jar-bare");
  assert.equal(fixtureOf("maven-uber-jar_2026.json", n), "maven-uber-jar");
  assert.equal(fixtureOf("go-module.json", n), undefined);
});

test("try: 표준 입력이 터미널이 아니면 채울 칸과 매니페스트 경로를 알리고 파일을 직접 채우라고 한다", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "scab-try-submit-"));
  const log = captureLog();
  try {
    mkdirSync(path.join(dir, "results"), { recursive: true });
    copyFileSync(path.join(ROOT, "results/public/raw/java-maven__syft.rawbom.json"), path.join(dir, "results", "java-maven.json"));
    const ev = evaluate([{ file: "java-maven.json", text: readFileSync(path.join(dir, "results", "java-maven.json"), "utf8") }], expecteds, "mine");
    const code = await withoutTty(() => buildSubmission(dir, ["java-maven.json"], ev, ["java-maven"], expecteds, {
      round: "2026-12", dbSnapshot: "2026-12-16", today: "2026-12-20", last: {}, rel: (p) => p,
    }));
    const out = log.chunks.join("\n");
    assert.equal(code, 1, out);
    assert.match(out, /Standard input is not a terminal/);
    assert.match(out, /submission\.json/);
    assert.match(out, /publicationConsent/);
    assert.match(out, /singleConfiguration/);
    assert.match(out, /Fill them in .+ and run npm run try -- --submit again/);
    const manifest = JSON.parse(readFileSync(path.join(dir, "submission", "submission.json"), "utf8")) as { singleConfiguration: boolean; publicationConsent: boolean; axes: string[] };
    assert.equal(manifest.singleConfiguration, false);
    assert.equal(manifest.publicationConsent, false);
    assert.ok(!manifest.axes.includes("license"), "라이선스를 내지 않은 syft raw 의 제출 axes 에 license 가 있다");
  } finally {
    log.restore();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("try: 라이선스를 지운 raw 로 제출하면 axes 에 license 가 없고, 이미 있는 axes 는 덮어쓰지 않는다", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "scab-try-axes-"));
  const log = captureLog();
  try {
    mkdirSync(path.join(dir, "results"), { recursive: true });
    const doc = JSON.parse(readFileSync(path.join(ROOT, "results/public/raw/java-maven__cdxgen.rawbom.json"), "utf8")) as { components?: { licenses?: unknown }[] };
    for (const c of doc.components ?? []) delete c.licenses;
    writeFileSync(path.join(dir, "results", "java-maven.json"), JSON.stringify(doc));
    const ev = evaluate([{ file: "java-maven.json", text: JSON.stringify(doc) }], expecteds, "mine");
    assert.deepEqual(ev.axes, ["component"]);
    await withoutTty(() => buildSubmission(dir, ["java-maven.json"], ev, ["java-maven"], expecteds, {
      round: "2026-12", dbSnapshot: "2026-12-16", today: "2026-12-20", last: {}, rel: (p) => p,
    }));
    const first = JSON.parse(readFileSync(path.join(dir, "submission", "submission.json"), "utf8")) as { axes: string[] };
    assert.deepEqual(first.axes, ["component"]);
    writeFileSync(path.join(dir, "submission", "submission.json"), JSON.stringify({ ...first, axes: ["component", "license", "vulnerability"] }));
    await withoutTty(() => buildSubmission(dir, ["java-maven.json"], ev, ["java-maven"], expecteds, {
      round: "2026-12", dbSnapshot: "2026-12-16", today: "2026-12-20", last: {}, rel: (p) => p,
    }));
    const kept = JSON.parse(readFileSync(path.join(dir, "submission", "submission.json"), "utf8")) as { axes: string[] };
    assert.deepEqual(kept.axes, ["component", "license", "vulnerability"]);
  } finally {
    log.restore();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("try: 제출할 때는 비었거나 잘못된 항목만 묻고, 잘못된 답은 받지 않는다", () => {
  const good = { tool: "a", version: "1", settings: "x", vulnDbDate: "2026-12-16", contact: "c", singleConfiguration: true, publicationConsent: true };
  const keys = (m: Record<string, unknown>, vuln = true): string[] => questions({ ...good, ...m }, vuln, "2026-12-17").map((x) => x.key);
  assert.deepEqual(keys({}), []);
  assert.deepEqual(keys({ vulnDbDate: "", publicationConsent: false }), ["vulnDbDate", "publicationConsent"]);
  assert.deepEqual(keys({ tool: "My Tool", version: "latest", vulnDbDate: "2026/12/17" }), ["tool", "version", "vulnDbDate"]);
  assert.deepEqual(keys({ vulnDbDate: "2026-02-30" }), ["vulnDbDate"]);
  assert.deepEqual(keys({ vulnDbDate: "2027-01-01" }), ["vulnDbDate"]);
  assert.deepEqual(keys({ vulnDbDate: "" }, false), []);
  const [tool] = questions({ ...good, tool: "" }, false), [consent] = questions({ ...good, publicationConsent: false }, false);
  assert.ok("error" in readAnswer(tool!, "My Tool"));
  assert.deepEqual(readAnswer(tool!, "", "my-tool"), { value: "my-tool" });
  assert.deepEqual(readAnswer(consent!, "no"), { value: false });
  assert.ok("error" in readAnswer(consent!, "maybe"));
});
