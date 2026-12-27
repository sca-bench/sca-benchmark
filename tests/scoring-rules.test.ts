// 채점 규칙 옵션(core/scoring-rules.ts). 규칙마다 켠 결과를 고정하고, 켜지 않으면 현행과 같음을 확인한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { explainedBy, joinVersionComma, preciseKey, PRECISE_ACCEPT, PRECISE_STRICT } from "../core/license-precise.js";
import { componentKey, licenseTerms } from "../core/normalize.js";
import type { Expected, NormalizedVuln, Score } from "../core/schema.js";
import { scoreAll, scoreComponents, scoreLicenses, scoreVulns, vulnPackageKeys } from "../core/score.js";
import { ADVISORY_PACKAGES, DISTRO_SOURCE, PINNED_TRANSITIVE, PROPOSED_RULES, type ScoringRules } from "../core/scoring-rules.js";
import { approvalStatus, compare, missingRows, VARIANTS } from "../scripts/scoring-rules-impact.js";
import { comp, EXPECTED_DIR, mkExpected, mkOut, ROOT } from "./helpers.js";

const lic = (expected: string[], actual: string[], rules: ScoringRules, licensesRaw?: string[]) =>
  scoreLicenses(
    mkExpected({ components: [{ purl: "pkg:pypi/x", version: "1.0", licenses: expected, scope: "direct" }] }),
    mkOut({ components: [comp("pkg:pypi/x@1.0", { licenses: actual, ...(licensesRaw ? { licensesRaw } : {}) })] }),
    rules,
  );
const rate = (...a: Parameters<typeof lic>): number | undefined => lic(...a).metrics.licenseMatchRate;
const allExpected = (): Expected[] => readdirSync(EXPECTED_DIR).filter((f) => f.endsWith(".json")).map((f) => JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")) as Expected);

test("규칙을 켜지 않으면 빈 옵션과 생략이 같고 새 지표가 붙지 않는다", () => {
  const e = mkExpected({ componentsComplete: true, components: [{ purl: "pkg:pypi/x", version: "1.0", licenses: ["MIT"], scope: "direct" }], vulnerabilities: [{ cve: "CVE-2024-1", affectedPurl: "pkg:pypi/x@1.0" }] });
  const o = mkOut({ components: [comp("pkg:pypi/x@1.0", { licenses: ["MIT", "GPL-3.0-only"] }), comp("pkg:pypi/y@1"), comp("pkg:pypi/y@1")], vulnerabilities: [{ cve: "CVE-2024-1", affectedPurl: "pkg:pypi/other@1" }] });
  const axes = ["component", "license", "vulnerability"] as const;
  assert.deepEqual(scoreAll(e, o, [...axes], {}), scoreAll(e, o, [...axes]));
  assert.deepEqual(Object.keys(scoreLicenses(e, o).metrics).sort(), ["evaluated", "expected", "licenseMatchRate", "licenseMissing"]);
  assert.equal(scoreLicenses(e, o).metrics.licenseMatchRate, 1);
  assert.equal(scoreVulns(e, o).metrics.recall, 1);
  assert.equal(scoreComponents(e, o).detail.falsePositives.length, 2);
});

test("1. 남는 라이선스: 정답에 없는 라이선스가 있으면 불일치이거나 비율만큼만 인정한다", () => {
  assert.equal(rate(["MIT"], ["MIT", "GPL-3.0-only"], { extraLicense: "wrong" }), 0);
  assert.equal(rate(["MIT"], ["MIT", "GPL-3.0-only"], { extraLicense: "partial" }), 0.5);
  assert.equal(lic(["MIT"], ["MIT", "GPL-3.0-only"], { extraLicense: "wrong" }).metrics.licenseExtra, 1);
  assert.equal(rate(["MIT"], ["MIT AND BSD-3-Clause"], { extraLicense: "wrong" }), 0);
});

test("1. 남는 라이선스: 정답의 선택지, 특정하지 않은 이름, 라이선스가 아닌 값은 남는 것이 아니다", () => {
  const on: ScoringRules = { extraLicense: "wrong" };
  assert.equal(rate(["MIT OR Apache-2.0"], ["MIT", "Apache-2.0"], on), 1);
  assert.equal(rate(["MIT OR AFL-2.1"], ["MIT", "Academic Free License (AFL)"], on), 1);
  assert.equal(rate(["MIT"], ["MIT", "UNKNOWN", `sha256:${"a".repeat(64)}`, "Dual License"], on), 1);
  // 구분 강화와 함께 켜도, 정확한 값과 나란히 낸 특정하지 않은 표기는 남는 것이 아니다.
  assert.equal(rate(["BSD-3-Clause"], ["BSD-3-Clause", "BSD License"], { ...on, preciseLicense: "strict" }), 1);
  assert.equal(rate(["BSD-3-Clause"], ["BSD-3-Clause", "BSD-2-Clause"], { ...on, preciseLicense: "strict" }), 0);
});

test("1. 남는 라이선스: -or-later 정답은 높은 판을 허용하고, -only 정답은 허용하지 않는다", () => {
  assert.ok(explainedBy("GPL-2.0-or-later", ["GPL-1.0-or-later"], false));
  assert.ok(!explainedBy("GPL-1.0-or-later", ["GPL-3.0-only"], false));
  assert.ok(!explainedBy("GPL-1.0-only", ["GPL-2.0-or-later"], false));
  assert.ok(!explainedBy("AFL-3.0", ["AFL-2.1"], false), "판을 적은 이름은 느슨하게 보지 않는다");
});

test("2. 구분 키: -only 와 -or-later, BSD 조항, Apache 와 MPL 의 판", () => {
  const cases: [string, string][] = [
    ["GPL-2.0-only", "gpl|2.0|only"], ["GPL-2.0-or-later", "gpl|2.0|later"], ["GPL-2.0+", "gpl|2.0|later"],
    ["GPL-2.0", "gpl|2.0|only"], ["GPLv2", "gpl|2.0|?"], ["GPL 2", "gpl|2.0|?"], ["LGPL", "lgpl|?|?"],
    ["GNU Lesser General Public License v2 or later (LGPLv2+)", "lgpl|2.0|later"], ["GNU Affero General Public License v3", "agpl|3.0|?"],
    ["BSD-3-Clause", "bsd|3"], ["2-Clause BSD", "bsd|2"], ["BSD", "bsd|?"], ["BSD License", "bsd|?"], ["New BSD License", "bsd|3"], ["0BSD", "0bsd"],
    ["BSD-3-Clause-Clear", "bsd-3-clause-clear"], ["Apache Software License", "apache|?"], ["Apache-1.1", "apache|1.1"], ["Apache 2", "apache|2.0"], ["MPL-2.0", "mpl|2.0"], ["MIT", "mit"],
  ];
  for (const [text, key] of cases) assert.equal(preciseKey(text), key, text);
  assert.equal(preciseKey(joinVersionComma("Apache License, Version 2.0")), "apache|2.0");
  assert.deepEqual(licenseTerms(joinVersionComma("Apache License, Version 2.0")), ["Apache License Version 2.0"]);
  assert.ok(PRECISE_ACCEPT.matches("bsd|3", "bsd|?") && !PRECISE_STRICT.matches("bsd|3", "bsd|?") && !PRECISE_ACCEPT.matches("bsd|3", "bsd|2"));
});

test("2. 구분 강화: 다른 조항이나 접미사는 어느 방식이든 불일치, 특정하지 않은 표기는 방식에 따라 갈리고 따로 센다", () => {
  for (const preciseLicense of ["strict", "accept"] as const) {
    assert.equal(rate(["BSD-3-Clause"], ["BSD-2-Clause"], { preciseLicense }), 0);
    assert.equal(rate(["LGPL-2.1-only"], ["LGPL-2.1-or-later"], { preciseLicense }), 0);
    assert.equal(rate(["Apache-2.0"], ["Apache-1.1"], { preciseLicense }), 0);
    assert.equal(rate(["(Apache-2.0 OR MIT) AND BSD-3-Clause"], ["(MIT OR Apache-2.0) AND BSD-3-Clause"], { preciseLicense }), 1);
    assert.equal(lic(["BSD-3-Clause"], ["BSD License"], { preciseLicense }).metrics.licenseUnspecified, 1);
  }
  assert.equal(rate(["BSD-3-Clause"], ["BSD License"], { preciseLicense: "strict" }), 0);
  assert.equal(rate(["BSD-3-Clause"], ["BSD License"], { preciseLicense: "accept" }), 1);
});

test("2. 구분 강화: 별칭이 BSD 를 BSD-3-Clause 로 바꾸기 전의 표기를 본다", () => {
  const { components } = parseCycloneDX({ components: [{ purl: "pkg:pypi/x@1.0", name: "x", version: "1.0", licenses: [{ license: { name: "BSD" } }] }] });
  assert.deepEqual([components[0]!.licenses, components[0]!.licensesRaw], [["BSD-3-Clause"], ["BSD"]]);
  assert.equal(rate(["BSD-3-Clause"], components[0]!.licenses, { preciseLicense: "strict" }, components[0]!.licensesRaw), 0);
});

const pinnedExp = (fixture: string, version = "2.1.2"): Expected => mkExpected({
  fixture, componentsComplete: true,
  components: [{ purl: "pkg:npm/debug", version: "4.3.1", licenses: [], scope: "direct" }, { purl: "pkg:npm/ms", version, licenses: [], scope: "transitive" }],
});

test("3. 전이 버전: 버전이 결정적인 fixture 만 버전까지 보고, 나머지와 버전 없는 정답은 이름만 본다", () => {
  const out = mkOut({ components: [comp("pkg:npm/debug@4.3.1"), comp("pkg:npm/ms@2.0.0")] });
  const on: ScoringRules = { pinnedTransitive: true };
  assert.equal(scoreComponents(pinnedExp("npm-nolock"), out).metrics.f1, 1);
  const s = scoreComponents(pinnedExp("npm-nolock"), out, on);
  assert.deepEqual([s.detail.falsePositives, s.detail.falseNegatives], [["pkg:npm/ms@2.0.0"], ["pkg:npm/ms"]]);
  assert.equal(scoreComponents(pinnedExp("php-nolock"), out, on).metrics.f1, 1);
  assert.equal(scoreComponents(pinnedExp("npm-nolock", ""), out, on).metrics.f1, 1);
});

test("3. 전이 버전: PEP 440 에서 같은 버전(3.22 와 3.22.0)은 같다", () => {
  const e = mkExpected({ fixture: "py-vuln-pinned", componentsComplete: true, components: [{ purl: "pkg:pypi/idna@3.22", version: "3.22", licenses: [], scope: "transitive" }] });
  const f1 = (v: string): number | undefined => scoreComponents(e, mkOut({ components: [comp(`pkg:pypi/idna@${v}`)] }), { pinnedTransitive: true }).metrics.f1;
  assert.deepEqual([f1("3.22.0"), f1("3.22"), f1("3.22.1"), f1("3.2")], [1, 1, 0, 0]);
});

test("3. 전이 버전: 전이가 있는 모든 fixture 의 방식을 정했고, 대조하는 fixture 의 정답에는 버전이 있다", () => {
  for (const e of allExpected()) {
    const trans = e.components.filter((c) => c.scope === "transitive");
    if (!trans.length) continue;
    const p = PINNED_TRANSITIVE[e.fixture];
    assert.ok(p, `${e.fixture}: PINNED_TRANSITIVE 에 방식과 근거를 적는다`);
    if (p.compare) assert.ok(trans.every((c) => c.version), `${e.fixture}: 버전 없는 전이가 있다`);
  }
});

const vulnExp = (fixture = "f"): Expected => mkExpected({ fixture, vulnComplete: true, vulnerabilities: [{ cve: "CVE-2021-44906", affectedPurl: "pkg:npm/minimist@1.2.5", fixedVersion: "1.2.6" }] });
const vulns = (e: Expected, vs: NormalizedVuln[], mode: ScoringRules["vulnPackage"]) => scoreVulns(e, mkOut({ fixture: e.fixture, vulnerabilities: vs }), { vulnPackage: mode });

test("4. CVE 와 패키지: 엉뚱한 패키지나 알 수 없는 패키지에 붙은 CVE 는 찾은 것도 대응도 아니다", () => {
  const wrong = vulns(vulnExp(), [{ cve: "CVE-2021-44906", affectedPurl: "pkg:npm/debug@4.3.1", fixedVersion: "1.2.6" }], "advisory");
  assert.deepEqual([wrong.metrics.recall, wrong.metrics.precision, wrong.metrics.remediationRate], [0, 0, 0]);
  const none = vulns(vulnExp(), [{ cve: "CVE-2021-44906" }], "advisory");
  assert.deepEqual([none.metrics.recall, none.metrics.vulnPackageUnknown], [0, 1]);
  // 맞는 패키지에도 붙였으면 찾은 것이고, 다른 패키지에 함께 붙인 것은 감점하지 않는다.
  const both = vulns(vulnExp(), [{ cve: "CVE-2021-44906", affectedPurl: "pkg:npm/debug@4.3.1" }, { cve: "CVE-2021-44906", affectedPurl: "pkg:npm/minimist@1.2.5" }], "advisory");
  assert.deepEqual([both.metrics.recall, both.metrics.precision], [1, 1]);
});

test("4. CVE 와 패키지: 한 취약점에 붙은 패키지를 모두 본다", () => {
  const { vulnerabilities } = parseCycloneDX({ vulnerabilities: [{ id: "CVE-2021-44906", affects: [{ ref: "pkg:npm/debug@4.3.1" }, { ref: "pkg:npm/minimist@1.2.5" }] }] });
  assert.equal(vulnerabilities.length, 1);
  assert.equal(vulns(vulnExp(), vulnerabilities, "advisory").metrics.recall, 1);
});

test("4. CVE 와 패키지: 같은 권고가 지목하는 다른 정답 컴포넌트와 같은 패키지의 다른 식별자를 인정한다", () => {
  const e = mkExpected({ fixture: "maven-shaded-dependency", vulnerabilities: [{ cve: "CVE-2025-55163", affectedPurl: "pkg:maven/io.netty/netty-codec-http2@4.1.110.Final" }] });
  const v = [{ cve: "CVE-2025-55163", affectedPurl: "pkg:maven/io.grpc/grpc-netty-shaded@1.70.0" }];
  assert.deepEqual([vulns(e, v, "advisory").metrics.recall, vulns(e, v, "exact").metrics.recall], [1, 0]);
  const js = [{ cve: "CVE-2021-44906", affectedPurl: "pkg:javascript/Minimist@1.2.5" }];
  assert.deepEqual([vulns(vulnExp(), js, "advisory").metrics.recall, vulns(vulnExp(), js, "exact").metrics.recall], [1, 0]);
  const share = (a: string, b: string): boolean => vulnPackageKeys(a).some((k) => vulnPackageKeys(b).includes(k));
  assert.ok(share("pkg:deb/debian/libc6@2.36", "pkg:deb/debian/glibc@2.36"), "소스 패키지 이름");
  assert.ok(share("pkg:deb/debian/libc6@2.36", "pkg:deb/debian/libc-bin@2.36?upstream=glibc"), "같은 소스의 다른 바이너리 패키지");
  assert.ok(!share("pkg:deb/debian/libc6@2.36", "pkg:deb/debian/libssl3@3.0?upstream=openssl"));
});

test("4. 보조 표는 정답과 맞다(권고 패키지는 정답 컴포넌트, 소스 패키지는 truth/vuln-recheck.json)", () => {
  const byName = new Map(allExpected().map((e) => [e.fixture, e]));
  for (const [fx, cves] of Object.entries(ADVISORY_PACKAGES)) {
    const e = byName.get(fx)!;
    for (const [cve, purls] of Object.entries(cves)) {
      assert.ok(e.vulnerabilities.some((v) => v.cve === cve), `${fx} ${cve}`);
      for (const p of purls) assert.ok(e.components.some((c) => componentKey(c.purl, { ignoreVersion: true }) === componentKey(p)), `${fx} ${p}`);
    }
  }
  const recheck = JSON.parse(readFileSync(path.join(ROOT, "truth", "vuln-recheck.json"), "utf8")) as Record<string, { debSource?: Record<string, string> }>;
  assert.deepEqual(DISTRO_SOURCE, Object.assign({}, ...Object.values(recheck).map((r) => r.debSource ?? {})));
});

test("5. 과탐 중복: 같은 컴포넌트는 한 번, 다른 버전은 각각 센다", () => {
  const e = mkExpected({ componentsComplete: true, components: [{ purl: "pkg:npm/a", version: "1", licenses: [], scope: "direct" }] });
  const o = mkOut({ components: [comp("pkg:npm/a@1"), comp("pkg:npm/b@1"), comp("pkg:npm/b@1?x=y"), comp("pkg:npm/b@2")] });
  assert.equal(scoreComponents(e, o).metrics.precision, 0.25);
  const s = scoreComponents(e, o, { uniqueFalsePositives: true });
  assert.equal(s.metrics.precision, 0.333);
  assert.deepEqual(s.detail.falsePositives, ["pkg:npm/b@1", "pkg:npm/b@2"]);
});

test("영향표는 규칙마다 하나씩과 전부 켠 것을 담는다", () => {
  for (const k of Object.keys(PROPOSED_RULES) as (keyof ScoringRules)[]) {
    assert.ok(VARIANTS.some((v) => Object.keys(v.rules).length === 1 && v.rules[k] === PROPOSED_RULES[k]), k);
  }
  assert.ok(VARIANTS.some((v) => v.rules === PROPOSED_RULES));
});

// 아래는 반박 검토(2026-12-27)의 반례 중 재현된 것이다.
const both: ScoringRules = { extraLicense: "wrong", preciseLicense: "strict" };

test("반례 1. 이름 속 쉼표는 구분 강화를 켜지 않아도 별도 라이선스가 되지 않는다", () => {
  const name = "The Apache Software License, Version 2.0";
  for (const rules of [{}, { extraLicense: "wrong" }, { extraLicense: "partial" }, both] as ScoringRules[]) assert.equal(rate(["Apache-2.0"], [name], rules), 1, JSON.stringify(rules));
});

test("반례 1. 비율 인정은 같은 라이선스의 다른 표기를 한 번만 센다", () => {
  for (const preciseLicense of [undefined, "strict", "accept"] as const) {
    const rules: ScoringRules = { extraLicense: "partial", preciseLicense };
    assert.equal(rate(["MIT"], ["MIT", "ISC"], rules), 0.5);
    assert.equal(rate(["MIT"], ["MIT", "MIT License", "mit", "ISC"], rules), 0.5);
    assert.equal(rate(["BSD-3-Clause"], ["BSD License", "BSD-3-Clause", "ISC"], rules), 0.5, "특정하지 않은 표기를 덧붙여도 비율이 오르지 않는다");
    assert.equal(rate(["GPL-2.0-only"], ["GPL-2.0-only", "GNU General Public License v2", "ISC"], rules), 0.5);
  }
});

test("반례 1. 정답 OR 의 다른 선택지에만 있는 항을 AND 로 섞으면 남는 라이선스다", () => {
  const exp = ["MIT OR (ISC AND Apache-2.0)"];
  for (const rules of [{ extraLicense: "wrong" }, both] as ScoringRules[]) {
    assert.equal(rate(exp, ["MIT AND ISC"], rules), 0);
    assert.equal(rate(exp, ["ISC AND Apache-2.0"], rules), 1);
    assert.equal(rate(exp, ["MIT OR (Apache-2.0 AND ISC)"], rules), 1);
    // 배열로 나눠 낸 것은 AND 로 단정하지 않는다.
    assert.equal(rate(exp, ["MIT", "ISC"], rules), 1);
    assert.equal(rate(["MIT OR ISC"], ["MIT", "ISC"], rules), 1);
  }
  assert.equal(rate(exp, ["MIT AND ISC"], { extraLicense: "partial" }), 0.5);
});

test("반례 1. 같은 이름의 두 버전 중 한쪽만 남는 항을 내면 그쪽만 감점한다", () => {
  const e = mkExpected({ components: ["1", "2"].map((version) => ({ purl: "pkg:npm/x", version, licenses: ["MIT"], scope: "direct" as const })) });
  const r = (cs: ReturnType<typeof comp>[]): number | undefined => scoreLicenses(e, mkOut({ components: cs }), { extraLicense: "wrong" }).metrics.licenseMatchRate;
  const clean = comp("pkg:npm/x@1", { licenses: ["MIT"] });
  assert.equal(r([clean, comp("pkg:npm/x@2", { licenses: ["MIT", "ISC"] })]), 0.5);
  assert.equal(r([clean, comp("pkg:npm/x", { version: "2", licenses: ["MIT", "ISC"] })]), 0.5, "버전이 version 필드에만 있어도 같다");
  assert.equal(r([clean, comp("pkg:npm/x", { licenses: ["MIT", "ISC"] })]), 0, "버전을 알 수 없으면 양쪽에 적용한다");
});

test("반례 2. WITH 예외는 대조하지 않고, 예외 이름만 따로 나와도 남는 라이선스가 아니다", () => {
  for (const id of ["Classpath-exception-2.0", "LLVM-exception", "GPL-3.0-linking-exception", "Linux-syscall-note"]) {
    assert.equal(rate(["GPL-2.0-only"], ["GPL-2.0-only", id], both), 1, id);
  }
  assert.equal(rate(["GPL-2.0-only WITH Classpath-exception-2.0"], ["GPL-2.0-only"], both), 1);
  // 폐기된 결합 식별자는 예외가 아니라 라이선스다.
  assert.equal(rate(["MIT"], ["MIT", "GPL-2.0-with-classpath-exception"], both), 0);
});

test("반례 2. 정밀 키가 같으면 패밀리 검사와 관계없이 맞다(기본 규칙은 그대로)", () => {
  assert.equal(rate(["GPL-2.0-only"], ["GNU General Public License v2 only"], {}), 0);
  assert.equal(rate(["GPL-2.0-only"], ["GNU General Public License v2 only"], both), 1);
  assert.equal(rate(["GPL-2.0-or-later"], ["GNU General Public License v2 only"], both), 0);
  assert.equal(rate(["BSD-4-Clause"], ["Original BSD License"], {}), 1);
  assert.equal(rate(["BSD-4-Clause"], ["Original BSD License"], both), 1);
  assert.equal(rate(["BSD-3-Clause"], ["Original BSD License"], both), 0);
});

test("반례 3. 전이 버전이 purl 이 아니라 version 필드에 있으면 채워서 대조한다", () => {
  const on: ScoringRules = { pinnedTransitive: true };
  const f1 = (purl: string, version: string): number | undefined => scoreComponents(pinnedExp("npm-nolock"), mkOut({ components: [comp("pkg:npm/debug@4.3.1"), comp(purl, { version })] }), on).metrics.f1;
  assert.equal(f1("pkg:npm/ms", "2.1.2"), 1);
  assert.equal(f1("pkg:npm/ms?arch=x#lib", "2.1.2"), 1, "한정자 앞에 넣는다");
  assert.equal(f1("pkg:npm/ms", "2.0.0"), 0.5);
  const scoped = mkExpected({ fixture: "node-lock", componentsComplete: true, components: [{ purl: "pkg:npm/%40a/x", version: "1", licenses: [], scope: "transitive" }] });
  assert.equal(scoreComponents(scoped, mkOut({ components: [comp("pkg:npm/@a/x", { version: "1" })] }), on).metrics.f1, 1, "npm 범위의 @ 는 버전이 아니다");
});

test("반례 3. PyPI 버전의 끝자리 0 은 릴리스 부분에서만 정리한다", () => {
  const f1 = (want: string, got: string): number | undefined => scoreComponents(
    mkExpected({ fixture: "py-vuln-pinned", componentsComplete: true, components: [{ purl: "pkg:pypi/x", version: want, licenses: [], scope: "transitive" }] }),
    mkOut({ components: [comp(`pkg:pypi/x@${got}`)] }), { pinnedTransitive: true }).metrics.f1;
  assert.equal(f1("1.0+build", "1.0+build.0"), 0);
  for (const [a, b] of [["1.0+build", "1.0.0+build"], ["1.0rc1", "1.0.0rc1"], ["1.0.post1", "1.post1"], ["10", "10.0"]] as const) assert.equal(f1(a, b), 1, `${a} ${b}`);
  for (const [a, b] of [["1.0.5", "1.5"], ["1.10", "1.1"], ["1.05", "1.5"]] as const) assert.equal(f1(a, b), 0, `${a} ${b}`);
});

test("반례 4. affects 가 bom-ref 이면 컴포넌트의 purl 로 풀고, 풀지 못하면 패키지를 알 수 없는 것으로 센다", () => {
  const parse = (affects: unknown): NormalizedVuln[] => parseCycloneDX({
    components: [{ "bom-ref": "ref-1", purl: "pkg:npm/minimist@1.2.5", name: "minimist", version: "1.2.5" }],
    vulnerabilities: [{ id: "CVE-2021-44906", affects, recommendation: "Upgrade minimist to version 1.2.6" }],
  }).vulnerabilities;
  const known = vulns(vulnExp(), parse([{ ref: "ref-1" }]), "advisory").metrics;
  assert.deepEqual([known.recall, known.precision, known.remediationRate, known.vulnPackageUnknown], [1, 1, 1, 0]);
  const unknown = vulns(vulnExp(), parse([{ ref: "ref-9" }]), "advisory").metrics;
  assert.deepEqual([unknown.recall, unknown.precision, unknown.remediationRate, unknown.vulnPackageUnknown], [0, 0, 0, 1]);
  assert.equal(parse([{ ref: "ref-1" }])[0]!.affectedPurl, "ref-1", "기본 규칙이 보는 값은 그대로다");
});

test("반례 4. affects 에 비정상 원소가 있어도 나머지를 읽는다", () => {
  const purls = (affects: unknown): string[] | undefined => {
    const v = parseCycloneDX({ vulnerabilities: [{ id: "CVE-1", affects }] }).vulnerabilities[0]!;
    return v.affectedPurls ?? (v.affectedPurl ? [v.affectedPurl] : undefined);
  };
  assert.deepEqual(purls([{ ref: "pkg:npm/x@1" }, null]), ["pkg:npm/x@1"]);
  assert.deepEqual(purls([null, { ref: "pkg:npm/x@1" }, 3, { ref: 7 }]), ["pkg:npm/x@1"]);
  assert.equal(purls({}), undefined);
});

test("반례 5. 버전이 version 필드에만 있어도 다른 버전이면 과탐을 따로 센다", () => {
  for (const category of ["firmware", "source"] as const) {
    const e = mkExpected({ category, componentsComplete: true, components: [{ purl: "pkg:npm/x@1", version: "1", licenses: [], scope: "direct" }] });
    const o = mkOut({ components: [comp("pkg:npm/x@1"), ...["1", "2", "2"].map((version) => comp("pkg:npm/y", { version }))] });
    const m = scoreComponents(e, o, { uniqueFalsePositives: true }).metrics;
    assert.deepEqual([m.precision, m.f1], [0.333, 0.5], category);
  }
});

const impact = (before: Score[], after: Score[]) => compare([mkExpected({ fixture: "f", category: "dependency", componentsComplete: true, components: [{ purl: "pkg:npm/x@1", version: "1", licenses: [], scope: "direct" }] })], [], before, after);
const row = (tool: string, f1?: number): Score => ({ tool, toolVersion: "1", fixture: "f", axis: "component", grade: 1, metrics: f1 === undefined ? {} : { f1 }, detail: { truePositives: [], falsePositives: [], falseNegatives: [] } });

test("영향표: 사라진 행과 숫자에서 결측으로 바뀐 칸을 실패로 드러낸다", () => {
  assert.deepEqual(missingRows([row("a", 1), row("b", 1)], [row("a", 1)]), ["b|f|component"]);
  const r = impact([row("a", 1)], [row("a")]);
  assert.deepEqual([r.cells.length, r.lost.length], [0, 1]);
  assert.match(approvalStatus({ ...r, missing: [] }), /실패/);
  assert.match(approvalStatus({ cells: [], lost: [], missing: ["b|f|component"] }), /실패/);
});

test("영향표: BomLens 가 그대로이고 다른 도구만 내려가도 승인 대기로 표시한다", () => {
  const status = (before: Score[], after: Score[]): string => approvalStatus({ ...impact(before, after), missing: [] });
  assert.match(status([row("bomlens", 1), row("a", 1)], [row("bomlens", 1), row("a", 0.5)]), /승인 대기.*상대적으로 유리/);
  assert.match(status([row("bomlens", 1), row("a", 1)], [row("bomlens", 0.5), row("a", 1)]), /승인 대기.*점수가 바뀐다/);
  assert.match(status([row("bomlens", 1), row("a", 0.5)], [row("bomlens", 1), row("a", 1)]), /영향 없음/);
});
