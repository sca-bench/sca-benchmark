// 도달성(VEX 판정) 채점 — 판정 읽는 규칙과 두 지표, osv-scanner 호출 분석 파싱을 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Expected, ToolOutput } from "../core/schema.js";
import { scoreReachability, scoreAll, expectedAxes, scoredAxes } from "../core/score.js";
import { osvAdapter } from "../adapters/osv.js";

const P = "pkg:golang/golang.org/x/text@v0.3.7";
const exp: Expected = {
  fixture: "r", input: { kind: "source", ref: "x" }, axes: ["reachability"], components: [],
  vulnerabilities: [
    { cve: "CVE-2022-32149", affectedPurl: P, aliases: ["GO-2022-1059"], reachability: "affected" },
    { cve: "CVE-2026-56852", affectedPurl: P, aliases: ["GO-2026-5970"], reachability: "not_affected" },
    { cve: "CVE-2026-56851", affectedPurl: P, aliases: ["GO-2026-6629"], reachability: "not_affected" },
  ],
};
const out = (vulns: ToolOutput["vulnerabilities"]): ToolOutput => ({
  tool: "t", toolVersion: "1", fixture: "r", axis: "vulnerability", grade: 1, components: [], vulnerabilities: vulns, durationMs: 0,
});

test("판정 기능이 없는 도구(전부 보고): 유지 100%, 거름 0%", () => {
  const s = scoreReachability(exp, out(exp.vulnerabilities.map((v) => ({ cve: v.cve }))));
  assert.deepEqual(s.metrics, { affectedKept: 1, notAffectedFiltered: 0 });
  assert.equal(s.detail.falseNegatives.length, 2);
});

test("호출 판정(reachable=false)과, 패키지를 찾은 뒤의 미보고는 not_affected 로 읽는다, 별칭으로도 맞춘다", () => {
  const s = scoreReachability(exp, out([
    { cve: "GO-2022-1059", reachable: true, affectedPurl: P },
    { cve: "CVE-2026-56852", reachable: false, affectedPurl: P },
  ]));
  assert.deepEqual(s.metrics, { affectedKept: 1, notAffectedFiltered: 1 });
});

test("패키지를 아예 못 본 도구는 보고하지 않았어도 거른 것으로 보지 않는다", () => {
  const blind = scoreReachability(exp, out([]));
  assert.equal(blind.metrics.notAffectedFiltered, 0);
  assert.ok(blind.detail.falseNegatives.every((x) => x.includes("미검출")));
  const seen = scoreReachability(exp, { ...out([]), components: [{ purl: "pkg:golang/golang.org/x/text@v0.3.7", name: "", version: "", licenses: [], scope: "unknown" }] });
  assert.equal(seen.metrics.notAffectedFiltered, 1);
});

test("grype 도달성 합본 raw 는 전체 패키지 목록을 컴포넌트로 담는다", async () => {
  const { grypeAdapter } = await import("../adapters/grype.js");
  const raw = JSON.stringify({ grype: { matches: [] }, inventory: ["pkg:golang/golang.org/x/text@v0.3.7"] });
  assert.deepEqual(grypeAdapter.parseRaw(raw, "r").components.map((c) => c.purl), ["pkg:golang/golang.org/x/text@v0.3.7"]);
  assert.deepEqual(grypeAdapter.parseRaw(JSON.stringify({ matches: [] }), "r").components, []);
});

test("실제로 호출되는 취약점을 숨기면 유지가 떨어지고 과탐 칸에 남는다", () => {
  const s = scoreReachability(exp, out([{ cve: "CVE-2022-32149", reachable: false }]));
  assert.equal(s.metrics.affectedKept, 0);
  assert.equal(s.detail.falsePositives.length, 1);
});

test("정답에 reachability 가 있으면 평가 항목이 생기고, 취약점을 내는 도구만 채점한다", () => {
  assert.ok(expectedAxes(exp).includes("reachability"));
  const o = out([{ cve: "CVE-2022-32149" }]);
  assert.ok(scoreAll(exp, o, ["vulnerability"]).some((s) => s.axis === "reachability"));
  assert.ok(!scoreAll(exp, o, ["component"]).some((s) => s.axis === "reachability"));
});

test("osv-scanner 의 experimental_analysis.called 를 reachable 로 옮긴다", () => {
  const raw = JSON.stringify({ results: [{ packages: [{
    package: { name: "golang.org/x/text", version: "0.3.7", ecosystem: "Go" },
    vulnerabilities: [
      { id: "GO-2022-1059", aliases: ["CVE-2022-32149", "GHSA-69ch-w2m2-3vjp"] },
      { id: "GO-2026-5970", aliases: ["CVE-2026-56852"] },
      { id: "GO-2026-0001", aliases: [] },
    ],
    groups: [
      { ids: ["GO-2022-1059", "GHSA-69ch-w2m2-3vjp"], experimental_analysis: { "GO-2022-1059": { called: true } } },
      { ids: ["GO-2026-5970"], experimental_analysis: { "GO-2026-5970": { called: false } } },
      { ids: ["GO-2026-0001"] },
    ],
  }] }] });
  const vs = osvAdapter.parseRaw(raw, "r").vulnerabilities;
  assert.equal(vs.find((v) => v.cve === "CVE-2022-32149")?.reachable, true);
  assert.equal(vs.find((v) => v.cve === "CVE-2026-56852")?.reachable, false);
  assert.equal(vs.find((v) => v.cve === "GO-2026-0001")?.reachable, undefined);
});

test("osv-scanner 레코드의 aliases 에 CVE 가 여럿이면 모두 취한다", () => {
  const raw = JSON.stringify({ results: [{ packages: [{
    package: { name: "lodash", version: "4.17.15", ecosystem: "npm" },
    vulnerabilities: [{ id: "GHSA-r5fr-rjxr-66jc", aliases: ["CVE-2021-23337", "CVE-2026-4800", "GHSA-35jh-r3h4-6jhm"] }],
  }] }] });
  assert.deepEqual(osvAdapter.parseRaw(raw, "r").vulnerabilities.map((v) => v.cve).sort(), ["CVE-2021-23337", "CVE-2026-4800"]);
});

test("BomLens 보안 리포트의 bomlens:reachability 판정을 reachable 로 옮긴다", async () => {
  const { parseSecurity } = await import("../adapters/bomlens.js");
  const sec = { Results: [{ Vulnerabilities: [
    { VulnerabilityID: "CVE-2022-32149", PkgIdentifier: { PURL: P }, "bomlens:reachability": { state: "exploitable" } },
    { VulnerabilityID: "CVE-2026-56852", PkgIdentifier: { PURL: P }, "bomlens:reachability": { state: "not_affected", justification: "code_not_present" } },
    { VulnerabilityID: "CVE-2026-56851", PkgIdentifier: { PURL: P } },
  ] }] };
  const vs = parseSecurity(sec);
  assert.equal(vs.find((v) => v.cve === "CVE-2022-32149")?.reachable, true);
  assert.equal(vs.find((v) => v.cve === "CVE-2026-56852")?.reachable, false);
  assert.equal(vs.find((v) => v.cve === "CVE-2026-56851")?.reachable, undefined);
});

test("어댑터에 넘기는 평가 항목: axes 를 적지 않은 fixture 도 정답에 도달성 판정이 있으면 reachability 를 포함한다", () => {
  const noAxes: Expected = { ...exp, axes: undefined };
  assert.ok(scoredAxes(noAxes).includes("reachability"));
  assert.ok(scoredAxes(noAxes).includes("vulnerability"));
  // axes 를 적었으면 그 평가 항목으로 한정한다(채점 필터와 같은 규칙).
  assert.deepEqual(scoredAxes(exp), ["reachability"]);
  // 판정이 없는 정답에는 reachability 가 없다.
  const plain: Expected = { ...noAxes, vulnerabilities: exp.vulnerabilities.map(({ reachability: _r, ...v }) => v) };
  assert.ok(!scoredAxes(plain).includes("reachability"));
});

test("osv parseRaw: OS 패키지는 소스 패키지 이름이 아니라 설치된 패키지 이름으로 purl 을 만든다(container-image 실측)", () => {
  const pkg = (name: string, os: string) => ({ package: { name, version: "3.1.4-r0", ecosystem: "Alpine:v3.19", os_package_name: os } });
  const raw = JSON.stringify({ results: [{ packages: [pkg("openssl", "libcrypto3"), pkg("openssl", "libssl3"), { package: { name: "org.example:lib", version: "1.0", ecosystem: "Maven" } }] }] });
  const comps = osvAdapter.parseRaw(raw, "r").components;
  assert.deepEqual(comps.map((c) => c.purl), ["pkg:apk/alpine/libcrypto3@3.1.4-r0", "pkg:apk/alpine/libssl3@3.1.4-r0", "pkg:maven/org.example/lib@1.0"]);
  assert.equal(comps[2]?.name, "org.example:lib");
});
