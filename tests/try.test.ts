// 내 도구 평가하기(runner/try.ts). 공식 채점과 같은 점수를 내는지, 사용자가 흔히 하는 실수를 0 점으로 만들지 않는지 본다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { STARTER, compareRows, evaluate, fixtureOf, headline, parseCsv, parseResult, questions, readAnswer } from "../runner/try.js";
import type { Expected, Score } from "../core/schema.js";

const json = <T>(p: string): T => JSON.parse(readFileSync(new URL(`../${p}`, import.meta.url), "utf8")) as T;
const expecteds = readdirSync(new URL("../expected", import.meta.url)).filter((f) => f.endsWith(".json")).map((f) => json<Expected>(`expected/${f}`));
const published = json<Score[]>("results/public/scores.json");
const raw = (f: string, t: string): { file: string; text: string } => ({ file: `${f}.json`, text: readFileSync(new URL(`../results/public/raw/${f}__${t}.rawbom.json`, import.meta.url), "utf8") });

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
  const rows = compareRows(ev, published, "mine");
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

test("try: 도구가 내지 않는 항목은 채점하지 않는다", () => {
  const ev = evaluate([{ file: "npm-vuln-pinned.csv", text: "purl\npkg:npm/lodash@4.17.15\n" }], expecteds, "mine");
  assert.deepEqual(ev.axes, ["component"]);
  assert.throws(() => parseResult("a.csv", "type,name,version\nwhat,a,1\n"));
});

test("try: 파일 이름은 가장 긴 fixture 이름에 맞춘다", () => {
  const n = ["maven-uber-jar", "maven-uber-jar-bare", "go-mod"];
  assert.equal(fixtureOf("maven-uber-jar-bare.json", n), "maven-uber-jar-bare");
  assert.equal(fixtureOf("maven-uber-jar_2026.json", n), "maven-uber-jar");
  assert.equal(fixtureOf("go-module.json", n), undefined);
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
