// core/score.ts 단위 테스트 — 채점 분기(완전성, 하이브리드 매칭, 별칭, 대응율)와
// 방법론적 선택(빈 출력의 precision=1, 단 f1=0)을 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { binaryKey, scoreComponents, scoreLicenses, scoreVulns, scoreAll } from "../core/score.js";
import { mkExpected, mkOut, comp } from "./helpers.js";

test("binaryKey: 도구별 purl type·버전 표기 차이를 name@version 으로 흡수한다(시그니처 매칭 도구 실측)", () => {
  // syft=pkg:generic/busybox@1.35.0, 시그니처 매칭 도구=pkg:github/mirror/busybox@1_35_0 이 같은 키가 된다.
  assert.equal(binaryKey("pkg:generic/busybox@1.35.0"), "busybox@1.35.0");
  assert.equal(binaryKey("pkg:github/mirror/busybox@1_35_0"), "busybox@1.35.0");
  // golang 의 v 접두도 흡수한다.
  assert.equal(binaryKey("pkg:golang/github.com/spf13/cobra@v1.8.0"), "cobra@1.8.0");
  // purl 에 버전이 없으면 version 인자로 보강, 그것도 없으면 이름만.
  assert.equal(binaryKey("pkg:generic/busybox", "1.35.0"), "busybox@1.35.0");
  assert.equal(binaryKey("pkg:generic/busybox"), "busybox");
});

test("scoreComponents: 직접 의존성은 버전까지, 전이는 이름만 매칭한다(하이브리드)", () => {
  const exp = mkExpected({
    componentsComplete: true,
    components: [
      { purl: "pkg:npm/lodash", version: "4.17.21", licenses: [], scope: "direct" },
      { purl: "pkg:npm/minimist", version: "1.2.5", licenses: [], scope: "transitive" },
    ],
  });
  // 직접은 버전이 달라 미탐, 전이는 버전이 달라도 이름으로 정탐.
  const out = mkOut({
    components: [comp("pkg:npm/lodash@4.17.20"), comp("pkg:npm/minimist@1.2.8")],
  });
  const s = scoreComponents(exp, out);
  assert.deepEqual(s.detail.truePositives, ["pkg:npm/minimist"]);
  assert.deepEqual(s.detail.falseNegatives, ["pkg:npm/lodash"]);
  // 버전 어긋난 직접 의존성은 과탐으로도 계산된다(다른 버전을 주장한 것).
  assert.deepEqual(s.detail.falsePositives, ["pkg:npm/lodash@4.17.20"]);
});

test("scoreComponents: 직접이라도 정답에 버전이 없으면 이름만 매칭한다(추상 범위 fixture)", () => {
  const exp = mkExpected({
    componentsComplete: true,
    components: [{ purl: "pkg:pypi/requests", version: "", licenses: [], scope: "direct" }],
  });
  const s = scoreComponents(exp, mkOut({ components: [comp("pkg:pypi/requests@2.32.0")] }));
  assert.equal(s.metrics.f1, 1);
});

test("scoreComponents: 정답에 있는 구성요소에 붙은 scope: optional 을 scope 오표시로 센다(검출은 인정)", () => {
  const exp = mkExpected({
    componentsComplete: true,
    components: [
      { purl: "pkg:golang/github.com/spf13/cobra@v1.8.0", version: "v1.8.0", licenses: [], scope: "direct" },
      { purl: "pkg:golang/github.com/spf13/pflag", version: "", licenses: [], scope: "transitive" },
    ],
  });
  // pflag 는 실제로 링크되는데 optional 로 표시했다. 정답 밖 구성요소의 optional 은 세지 않는다.
  const out = mkOut({
    components: [
      comp("pkg:golang/github.com/spf13/cobra@v1.8.0"),
      { ...comp("pkg:golang/github.com/spf13/pflag@v1.0.5"), optional: true },
      { ...comp("pkg:golang/github.com/inconshreveable/mousetrap@v1.1.0"), optional: true },
    ],
  });
  const s = scoreComponents(exp, out);
  assert.equal(s.metrics.recall, 1);
  assert.equal(s.metrics.scopeMislabeled, 1);
  assert.deepEqual(s.detail.scopeMislabeled, ["pkg:golang/github.com/spf13/pflag"]);
  // optional 표시가 없으면 지표를 붙이지 않는다(0 으로 읽는다).
  const clean = scoreComponents(exp, mkOut({ components: [comp("pkg:golang/github.com/spf13/cobra@v1.8.0"), comp("pkg:golang/github.com/spf13/pflag@v1.0.5")] }));
  assert.equal(clean.metrics.scopeMislabeled, undefined);
});

test("scoreComponents: componentsComplete=false 면 recall 만 채점하고 과탐 목록을 비운다", () => {
  const exp = mkExpected({
    componentsComplete: false,
    components: [{ purl: "pkg:npm/lodash", version: "4.17.21", licenses: [], scope: "direct" }],
  });
  const out = mkOut({
    components: [comp("pkg:npm/lodash@4.17.21"), comp("pkg:npm/extra@1.0.0")],
  });
  const s = scoreComponents(exp, out);
  assert.deepEqual(Object.keys(s.metrics), ["recall"]);
  assert.equal(s.metrics.recall, 1);
  assert.deepEqual(s.detail.falsePositives, []);
});

test("scoreComponents: 빈 출력은 precision=1 이지만 recall=0 이라 f1=0 (만점 불가, 의도된 동작)", () => {
  const exp = mkExpected({
    componentsComplete: true,
    components: [{ purl: "pkg:npm/lodash", version: "4.17.21", licenses: [], scope: "direct" }],
  });
  const s = scoreComponents(exp, mkOut({ components: [] }));
  assert.equal(s.metrics.precision, 1);
  assert.equal(s.metrics.recall, 0);
  assert.equal(s.metrics.f1, 0);
});

test("scoreComponents: 입력 이미지 자신(pkg:oci, 같은 sha256 해시)은 TP 도 FP 도 아니다", () => {
  const d = "fd032399cd767f310a1d1274e81cab9f0fd8a49b3589eba2c3420228cd45b6a7";
  const exp = mkExpected({
    componentsComplete: true,
    input: { kind: "image", ref: `alpine:3.18@sha256:${d}` },
    components: [{ purl: "pkg:apk/alpine/musl", version: "1.2.4-r2", licenses: [], scope: "direct" }],
  });
  const out = mkOut({
    components: [
      comp(`pkg:oci/alpine@sha256%3A${d}?arch=amd64&repository_url=docker.io/library/alpine&tag=3.18`),
      comp("pkg:oci/other@sha256%3A0000000000000000000000000000000000000000000000000000000000000000"), // 다른 이미지는 그대로 과탐
      comp("pkg:apk/alpine/musl@1.2.4-r2"),
    ],
  });
  const s = scoreComponents(exp, out);
  assert.equal(s.detail.falsePositives.length, 1);
  assert.ok(s.detail.falsePositives[0]!.startsWith("pkg:oci/other@"));
});

test("scoreComponents: rootPurls 는 이름 단위로 걸러 TP 도 FP 도 아니게 한다", () => {
  const exp = mkExpected({
    componentsComplete: true,
    rootPurls: ["pkg:golang/example.com/myapp"],
    components: [{ purl: "pkg:golang/github.com/spf13/cobra", version: "1.8.0", licenses: [], scope: "direct" }],
  });
  const out = mkOut({
    components: [
      comp("pkg:golang/example.com/myapp@0.0.1"), // 루트 자신 — 버전이 달라도 걸러진다.
      comp("pkg:golang/github.com/spf13/cobra@1.8.0"),
    ],
  });
  const s = scoreComponents(exp, out);
  assert.equal(s.metrics.f1, 1);
  assert.deepEqual(s.detail.falsePositives, []);
});

test("scoreComponents: rootPurls 는 purl 타입이 달라도 프로젝트 자신을 거른다", () => {
  const exp = mkExpected({
    componentsComplete: true,
    rootPurls: ["pkg:maven/com.example/demo", "pkg:npm/%40scab/util"],
    components: [{ purl: "pkg:maven/com.google.guava/guava", version: "33.0.0-jre", licenses: [], scope: "direct" }],
  });
  const out = mkOut({
    components: [
      comp("pkg:gradle/com.example/demo@1.0.0"), // ORT 는 Gradle 프로젝트를 pkg:gradle 로 낸다.
      comp("pkg:pnpm/%40scab/util@1.0.0"), // pnpm 워크스페이스 패키지는 pkg:pnpm 으로 낸다.
      comp("pkg:maven/com.google.guava/guava@33.0.0-jre"),
    ],
  });
  const s = scoreComponents(exp, out);
  assert.equal(s.metrics.f1, 1);
  assert.deepEqual(s.detail.falsePositives, []);
});

test("scoreComponents: 루트 비교는 namespace 와 이름이 다른 컴포넌트를 거르지 않고, 합성 루트는 다른 타입의 같은 이름을 거른다", () => {
  const exp = mkExpected({
    fixture: "node-app",
    componentsComplete: true,
    rootPurls: ["pkg:maven/com.example/demo"],
    components: [{ purl: "pkg:npm/debug", version: "4.3.4", licenses: [], scope: "direct" }],
  });
  const out = mkOut({
    components: [
      comp("pkg:npm/node-app@1.0.0"), // package.json 의 name 이 fixture 이름이면 프로젝트 자신(합성 루트 pkg:generic/node-app)
      comp("pkg:npm/demo@1.0.0"), // namespace 가 없어 com.example/demo 와 다르다
      comp("pkg:npm/debug@4.3.4"),
    ],
  });
  const s = scoreComponents(exp, out);
  assert.deepEqual(s.detail.falsePositives, ["pkg:npm/demo@1.0.0"]);
});

test("scoreComponents: firmware 카테고리는 binaryKey 매칭을 쓴다", () => {
  const exp = mkExpected({
    category: "firmware",
    componentsComplete: true,
    components: [{ purl: "pkg:generic/busybox", version: "1.35.0", licenses: [], scope: "unknown" }],
  });
  const s = scoreComponents(exp, mkOut({ components: [comp("pkg:github/mirror/busybox@1_35_0")] }));
  assert.equal(s.metrics.f1, 1);
});

test("scoreLicenses: 패밀리 일치로 판정하고, 분모는 정답에 라이선스가 있는 컴포넌트만", () => {
  const exp = mkExpected({
    components: [
      { purl: "pkg:pypi/requests", version: "", licenses: ["Apache-2.0"], scope: "direct" },
      { purl: "pkg:pypi/click", version: "", licenses: ["BSD-3-Clause"], scope: "direct" },
      { purl: "pkg:pypi/nolicense", version: "", licenses: [], scope: "direct" }, // 분모 제외
    ],
  });
  const out = mkOut({
    components: [
      comp("pkg:pypi/requests@2.32.0", { licenses: ["Apache Software License"] }), // 패밀리 일치
      comp("pkg:pypi/click@8.1.0", { licenses: ["MIT"] }), // 불일치
    ],
  });
  const s = scoreLicenses(exp, out);
  assert.equal(s.metrics.evaluated, 2);
  assert.equal(s.metrics.licenseMatchRate, 0.5);
});

test("scoreLicenses: 라이선스를 내지 않은 누락은 오답으로 세고 licenseMissing 에 따로 센다", () => {
  const exp = mkExpected({
    components: [
      { purl: "pkg:pypi/a", version: "", licenses: ["MIT"], scope: "direct" },
      { purl: "pkg:pypi/b", version: "", licenses: ["MIT"], scope: "direct" },
      { purl: "pkg:pypi/c", version: "", licenses: ["MIT"], scope: "direct" },
    ],
  });
  const out = mkOut({
    components: [
      comp("pkg:pypi/a@1", { licenses: ["MIT"] }), // 정답
      comp("pkg:pypi/b@1", { licenses: ["GPL-2.0-only"] }), // 오답
      comp("pkg:pypi/c@1", { licenses: [] }), // 누락
    ],
  });
  const s = scoreLicenses(exp, out);
  assert.equal(s.metrics.evaluated, 3);
  assert.equal(s.metrics.licenseMatchRate, 0.333);
  assert.equal(s.metrics.licenseMissing, 1);
});

test("scoreLicenses: 정답 라이선스가 하나도 없으면 licenseMatchRate=1 (채점 대상 없음)", () => {
  const exp = mkExpected({
    components: [{ purl: "pkg:pypi/x", version: "", licenses: [], scope: "direct" }],
  });
  assert.equal(scoreLicenses(exp, mkOut()).metrics.licenseMatchRate, 1);
});

test("scoreLicenses: 찾지 못한 컴포넌트는 분모에서 빼고, 정답 개수는 expected 로 남긴다", () => {
  const exp = mkExpected({
    components: [
      { purl: "pkg:pypi/requests", version: "", licenses: ["Apache-2.0"], scope: "direct" },
      { purl: "pkg:pypi/missed", version: "", licenses: ["MIT"], scope: "direct" }, // 미탐: 컴포넌트 평가 항목에서만 감점
    ],
  });
  const s = scoreLicenses(exp, mkOut({ components: [comp("pkg:pypi/requests@2.32.0", { licenses: ["Apache-2.0"] })] }));
  assert.equal(s.metrics.evaluated, 1);
  assert.equal(s.metrics.expected, 2);
  assert.equal(s.metrics.licenseMatchRate, 1);
});

test("scoreLicenses: 정답 컴포넌트를 하나도 찾지 못하면 licenseMatchRate 를 내지 않는다(평균에서 빠짐)", () => {
  const exp = mkExpected({
    components: [{ purl: "pkg:pypi/requests", version: "", licenses: ["Apache-2.0"], scope: "direct" }],
  });
  const s = scoreLicenses(exp, mkOut());
  assert.equal(s.metrics.licenseMatchRate, undefined);
  assert.equal(s.metrics.evaluated, 0);
});

test("scoreLicenses: 파일 라이선스 fixture(source)는 찾지 못한 것도 오답으로 센다", () => {
  const exp = mkExpected({
    category: "source",
    components: [{ purl: "pkg:generic/src@1.0.0", version: "1.0.0", licenses: ["MIT"], scope: "unknown" }],
  });
  const s = scoreLicenses(exp, mkOut());
  assert.equal(s.metrics.evaluated, 1);
  assert.equal(s.metrics.licenseMatchRate, 0);
});

test("scoreVulns: 별칭(GHSA)으로 보고해도 대표 CVE 로 환원해 TP 인정한다", () => {
  const exp = mkExpected({
    vulnComplete: true,
    vulnerabilities: [
      { cve: "CVE-2021-44228", affectedPurl: "pkg:maven/org.apache.logging.log4j/log4j-core", aliases: ["GHSA-jfh8-c2jp-5v3q"] },
    ],
  });
  const out = mkOut({ vulnerabilities: [{ cve: "GHSA-jfh8-c2jp-5v3q" }] });
  const s = scoreVulns(exp, out);
  assert.equal(s.metrics.recall, 1);
  assert.deepEqual(s.detail.falsePositives, []);
});

test("scoreVulns: RUSTSEC 별칭으로 보고해도 정답 GHSA 로 인정한다(app-bat, osv-scanner 실측)", () => {
  const exp = mkExpected({
    vulnComplete: false,
    vulnerabilities: [{ cve: "GHSA-jh2m-fhpj-3vr7", affectedPurl: "pkg:cargo/rustix@1.1.4", aliases: ["RUSTSEC-2026-0486"] }],
  });
  const s = scoreVulns(exp, mkOut({ vulnerabilities: [{ cve: "RUSTSEC-2026-0486" }] }));
  assert.equal(s.metrics.recall, 1);
});

test("scoreVulns: vulnComplete=false 면 recall 만 채점하고 과탐 목록을 비운다", () => {
  const exp = mkExpected({
    vulnComplete: false,
    vulnerabilities: [{ cve: "CVE-2021-44228", affectedPurl: "pkg:maven/x" }],
  });
  const out = mkOut({ vulnerabilities: [{ cve: "CVE-2021-44228" }, { cve: "CVE-2020-9999" }] });
  const s = scoreVulns(exp, out);
  assert.deepEqual(Object.keys(s.metrics).sort(), ["recall", "remediationRate"]);
  assert.equal(s.metrics.recall, 1);
  assert.deepEqual(s.detail.falsePositives, []);
});

test("scoreVulns: 중복 보고는 CVE 집합으로 접혀 분자를 부풀리지 않는다", () => {
  const exp = mkExpected({
    vulnComplete: true,
    vulnerabilities: [{ cve: "CVE-2021-44228", affectedPurl: "pkg:maven/x" }],
  });
  // 같은 CVE 를 두 패키지에서 보고 + 정답에 없는 CVE 하나.
  const out = mkOut({
    vulnerabilities: [{ cve: "CVE-2021-44228" }, { cve: "CVE-2021-44228" }, { cve: "CVE-2020-9999" }],
  });
  const s = scoreVulns(exp, out);
  assert.equal(s.metrics.precision, 0.5); // TP 1, FP 1 (중복은 1로 접힘)
});

test("scoreVulns: remediationRate 분모는 fixable(정답에 fixedVersion 있는 CVE)만", () => {
  const exp = mkExpected({
    vulnComplete: true,
    vulnerabilities: [
      { cve: "CVE-2021-0001", affectedPurl: "pkg:npm/a", fixedVersion: "2.0.0" },
      { cve: "CVE-2021-0002", affectedPurl: "pkg:npm/b" }, // unfixed — 분모 제외
    ],
  });
  const out = mkOut({
    vulnerabilities: [
      { cve: "CVE-2021-0001", fixedVersion: "2.0.0" },
      { cve: "CVE-2021-0002" },
    ],
  });
  assert.equal(scoreVulns(exp, out).metrics.remediationRate, 1);
});

test("scoreVulns: fixable 이 없으면 remediationRate=1 (대응할 것이 없음)", () => {
  const exp = mkExpected({
    vulnComplete: true,
    vulnerabilities: [{ cve: "CVE-2021-0002", affectedPurl: "pkg:npm/b" }],
  });
  assert.equal(scoreVulns(exp, mkOut()).metrics.remediationRate, 1);
});

test("scoreAll: produces 와 정답 보유 평가 항목의 교집합만 채점한다", () => {
  const exp = mkExpected({
    components: [{ purl: "pkg:npm/lodash", version: "4.17.21", licenses: ["MIT"], scope: "direct" }],
    vulnerabilities: [{ cve: "CVE-2021-0001", affectedPurl: "pkg:npm/lodash" }],
  });
  // 생성 도구(component+license)는 취약점 평가 항목에서 채점되지 않는다.
  const gen = scoreAll(exp, mkOut(), ["component", "license"]);
  assert.deepEqual(gen.map((s) => s.axis).sort(), ["component", "license"]);
  // 취약점 도구는 취약점 평가 항목만.
  const vuln = scoreAll(exp, mkOut(), ["vulnerability"]);
  assert.deepEqual(vuln.map((s) => s.axis), ["vulnerability"]);
});

test("scoreAll: 라이선스 평가 항목은 정답에 라이선스가 있을 때만 열린다", () => {
  const exp = mkExpected({
    components: [{ purl: "pkg:npm/lodash", version: "4.17.21", licenses: [], scope: "direct" }],
  });
  const scores = scoreAll(exp, mkOut(), ["component", "license"]);
  assert.deepEqual(scores.map((s) => s.axis), ["component"]);
});

test("scoreAll: binary-firmware produces 도 컴포넌트 평가 항목을 채점한다", () => {
  const exp = mkExpected({
    category: "firmware",
    components: [{ purl: "pkg:generic/busybox", version: "1.35.0", licenses: [], scope: "unknown" }],
  });
  const scores = scoreAll(exp, mkOut(), ["binary-firmware"]);
  assert.deepEqual(scores.map((s) => s.axis), ["component"]);
});

test("어댑터의 합성 구성요소(pkg:generic/<fixture>)는 프로젝트 자신이라 컴포넌트 과탐이 아니다", () => {
  const exp = { fixture: "fx", input: { kind: "source" as const, ref: "x" }, componentsComplete: true,
    components: [{ purl: "pkg:npm/a@1.0.0", version: "1.0.0", licenses: [], scope: "direct" as const }], vulnerabilities: [] };
  const out = { tool: "t", toolVersion: "1", fixture: "fx", axis: "component" as const, grade: 1 as const, durationMs: 0, vulnerabilities: [],
    components: [{ purl: "pkg:npm/a@1.0.0", name: "a", version: "1.0.0", licenses: [], scope: "direct" as const },
                 { purl: "pkg:generic/fx@1.0.0", name: "fx", version: "1.0.0", licenses: ["MIT"], scope: "direct" as const }] };
  assert.equal(scoreComponents(exp, out).metrics.precision, 1);
});

test("scoreLicenses: 같은 컴포넌트의 AND, OR 구분은 도구가 낸 식 구조로 본다", () => {
  const exp = mkExpected({
    components: [
      { purl: "pkg:cargo/a", version: "", licenses: ["MIT AND Apache-2.0"], scope: "direct" },
      { purl: "pkg:cargo/b", version: "", licenses: ["MIT OR Apache-2.0"], scope: "direct" },
      { purl: "pkg:cargo/c", version: "", licenses: ["AGPL-3.0-only"], scope: "direct" },
    ],
  });
  const out = mkOut({
    components: [
      comp("pkg:cargo/a@1.0.0", { licenses: ["MIT OR Apache-2.0"] }), // AND 정답에 OR 식: 오답
      comp("pkg:cargo/b@1.0.0", { licenses: ["MIT"] }), // OR 정답의 선택지 하나: 정답
      comp("pkg:cargo/c@1.0.0", { licenses: ["GPL-3.0-only"] }), // AGPL 정답에 GPL: 오답
    ],
  });
  const s = scoreLicenses(exp, out);
  assert.equal(s.metrics.evaluated, 3);
  assert.equal(s.metrics.licenseMatchRate, 0.333);
});

test("scoreLicenses: 이중 라이선스를 값 여러 개로 나눠 낸 도구는 정답 OR 를 맞힌 것으로 본다(회귀)", () => {
  const exp = mkExpected({
    components: [
      { purl: "pkg:cargo/hashbrown", version: "", licenses: ["MIT OR Apache-2.0"], scope: "direct" },
      { purl: "pkg:composer/nette/utils", version: "", licenses: ["BSD-3-Clause OR GPL-2.0-only OR GPL-3.0-only"], scope: "direct" },
      { purl: "pkg:cargo/both", version: "", licenses: ["MIT OR Apache-2.0"], scope: "direct" },
    ],
  });
  const out = mkOut({
    components: [
      comp("pkg:cargo/hashbrown@0.14.5", { licenses: ["MIT", "Apache-2.0"] }),
      comp("pkg:composer/nette/utils@v4.1.6", { licenses: ["BSD-3-Clause", "GPL-2.0-only", "GPL-3.0-only"] }),
      comp("pkg:cargo/both@1.0.0", { licenses: ["MIT AND Apache-2.0"] }), // 한 값 안의 명시적 AND: 오답
    ],
  });
  const s = scoreLicenses(exp, out);
  assert.equal(s.metrics.licenseMatchRate, 0.667);
});
