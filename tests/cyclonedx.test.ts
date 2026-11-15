// core/cyclonedx.ts 단위 테스트 — CDX 문서에서 컴포넌트/라이선스/scope/취약점 추출을 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseCycloneDX } from "../core/cyclonedx.js";

test("parseCycloneDX: 빈 입력은 빈 결과를 준다(크래시 금지)", () => {
  assert.deepEqual(parseCycloneDX({}), { components: [], vulnerabilities: [], models: [] });
  assert.deepEqual(parseCycloneDX(null), { components: [], vulnerabilities: [], models: [] });
});

test("parseCycloneDX: purl 없는 컴포넌트는 제외한다", () => {
  const r = parseCycloneDX({ components: [{ name: "no-purl" }, { purl: "pkg:npm/a@1.0.0", name: "a", version: "1.0.0" }] });
  assert.equal(r.components.length, 1);
  assert.equal(r.components[0]?.purl, "pkg:npm/a@1.0.0");
});

test("parseCycloneDX: scope excluded 는 배포물에 없다는 도구의 판단이라 제외하고, optional 은 유지한다", () => {
  const r = parseCycloneDX({
    components: [
      { purl: "pkg:maven/org.projectlombok/lombok@1.18.30", name: "lombok", version: "1.18.30", scope: "excluded" },
      { purl: "pkg:maven/junit/junit@4.13.2", name: "junit", version: "4.13.2", scope: "optional" },
      { purl: "pkg:maven/a/b@1.0.0", name: "b", version: "1.0.0", scope: "required" },
    ],
  });
  assert.deepEqual(r.components.map((c) => c.name), ["junit", "b"]);
  // optional 표시는 scope 오표시 채점에 쓰려고 남긴다.
  assert.deepEqual(r.components.map((c) => c.optional ?? false), [true, false]);
});

test("parseCycloneDX: type file 항목은 purl 이 있어도 컴포넌트에서 뺀다", () => {
  const r = parseCycloneDX({
    components: [
      { type: "file", purl: "pkg:generic/fstab#etc/fstab", name: "fstab" },
      { type: "library", purl: "pkg:apk/alpine/musl@1.2.5", name: "musl", version: "1.2.5" },
    ],
  });
  assert.deepEqual(r.components.map((c) => c.name), ["musl"]);
});

test("parseCycloneDX: 라이선스는 id/name/expression 을 모으고 중복 제거, 별칭 정규화", () => {
  const r = parseCycloneDX({
    components: [{
      purl: "pkg:npm/a@1.0.0",
      licenses: [
        { license: { id: "MIT" } },
        { license: { name: "The MIT License" } }, // 별칭 → MIT, 중복 제거
        { expression: "Apache-2.0 OR GPL-3.0-only" },
      ],
    }],
  });
  assert.deepEqual(r.components[0]?.licenses, ["MIT", "Apache-2.0 OR GPL-3.0-only"]);
});

test("parseCycloneDX: 의존성 그래프로 direct/transitive 를 추론한다", () => {
  const r = parseCycloneDX({
    metadata: { component: { "bom-ref": "root", name: "myapp", version: "1.0.0" } },
    components: [
      { "bom-ref": "a", purl: "pkg:npm/a@1.0.0" },
      { "bom-ref": "b", purl: "pkg:npm/b@1.0.0" },
    ],
    dependencies: [
      { ref: "root", dependsOn: ["a"] },
      { ref: "a", dependsOn: ["b"] },
    ],
  });
  const scope = Object.fromEntries(r.components.map((c) => [c.name || c.purl, c.scope]));
  assert.equal(scope["pkg:npm/a@1.0.0"], "direct");
  assert.equal(scope["pkg:npm/b@1.0.0"], "transitive");
});

test("parseCycloneDX: 그래프가 없으면 scope=unknown", () => {
  const r = parseCycloneDX({ components: [{ purl: "pkg:npm/a@1.0.0" }] });
  assert.equal(r.components[0]?.scope, "unknown");
});

test("parseCycloneDX: 프로젝트 자신(metadata.component)은 컴포넌트에서 제외한다", () => {
  const r = parseCycloneDX({
    metadata: { component: { "bom-ref": "pkg:npm/myapp@1.0.0", name: "myapp", version: "1.0.0" } },
    components: [
      { "bom-ref": "pkg:npm/myapp@1.0.0", purl: "pkg:npm/myapp@1.0.0", name: "myapp", version: "1.0.0" },
      { purl: "pkg:npm/a@1.0.0", name: "a", version: "1.0.0" },
    ],
  });
  assert.deepEqual(r.components.map((c) => c.purl), ["pkg:npm/a@1.0.0"]);
});

test("parseCycloneDX: syft 스타일 — metadata.name 이 스캔 경로여도 basename+버전으로 루트를 식별한다", () => {
  const r = parseCycloneDX({
    metadata: { component: { name: "/scan/target/myapp", version: "1.0.0" } },
    components: [
      { purl: "pkg:npm/myapp@1.0.0", name: "myapp", version: "1.0.0" },
      { purl: "pkg:npm/a@1.0.0", name: "a", version: "1.0.0" },
    ],
  });
  assert.deepEqual(r.components.map((c) => c.purl), ["pkg:npm/a@1.0.0"]);
});

test("parseCycloneDX: ref 의 qualifier(?package-id=…)를 떼고 그래프와 맞춘다(syft 실측)", () => {
  const r = parseCycloneDX({
    metadata: { component: { "bom-ref": "root" } },
    components: [{ "bom-ref": "pkg:npm/a@1.0.0?package-id=abc", purl: "pkg:npm/a@1.0.0" }],
    dependencies: [{ ref: "root", dependsOn: ["pkg:npm/a@1.0.0?package-id=abc"] }],
  });
  assert.equal(r.components[0]?.scope, "direct");
});

test("parseCycloneDX: 취약점은 id/영향 purl/severity 를 추출한다", () => {
  const r = parseCycloneDX({
    vulnerabilities: [
      { id: "CVE-2021-44228", affects: [{ ref: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }], ratings: [{ severity: "critical" }] },
      { affects: [{ ref: "pkg:npm/x@1.0.0" }] }, // id 없음 — 제외
    ],
  });
  assert.equal(r.vulnerabilities.length, 1);
  assert.equal(r.vulnerabilities[0]?.cve, "CVE-2021-44228");
  assert.equal(r.vulnerabilities[0]?.severity, "critical");
});

test("parseCycloneDX: trivy 스타일 recommendation 문자열에서 고칠 버전을 뽑는다", () => {
  const r = parseCycloneDX({
    vulnerabilities: [
      { id: "CVE-2020-7598", recommendation: "Upgrade minimist to version 1.2.6, 0.2.4" },
      { id: "CVE-2020-0001", recommendation: "No fix available" },
    ],
  });
  assert.equal(r.vulnerabilities[0]?.fixedVersion, "1.2.6");
  assert.equal(r.vulnerabilities[1]?.fixedVersion, undefined);
});
