// SBOM 품질(CISA 2026 최소 요소 충족률) — 필드 판정과 raw 형식 처리를 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { assessQuality, isValidPurl, META_FIELDS, COMPONENT_FIELDS } from "../core/quality.js";
import { cyclonedxOf, collectQuality } from "../runner/quality.js";
import { mkdtempSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

const full = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  version: 1,
  signature: { algorithm: "ES256", value: "x" },
  metadata: {
    timestamp: "2026-10-14T00:00:00Z",
    authors: [{ name: "Example Corp" }],
    lifecycles: [{ phase: "build" }],
    tools: { components: [{ name: "gen", version: "1.0.0" }] },
    component: { "bom-ref": "root", name: "app" },
  },
  components: [
    {
      "bom-ref": "a", name: "a", version: "1.0.0", purl: "pkg:npm/a@1.0.0",
      supplier: { name: "A Inc" }, hashes: [{ alg: "SHA-256", content: "00" }], licenses: [{ license: { id: "MIT" } }],
    },
    {
      "bom-ref": "b", name: "b", version: "2.0.0", purl: "pkg:npm/b@2.0.0",
      manufacturer: { name: "B Inc" }, hashes: [{ alg: "SHA-256", content: "11" }], licenses: [{ expression: "MIT OR Apache-2.0" }],
    },
  ],
  dependencies: [{ ref: "root", dependsOn: ["a"] }, { ref: "a", dependsOn: ["b"] }],
};

test("모든 필드를 채운 SBOM 은 100%", () => {
  const q = assessQuality(full);
  for (const f of META_FIELDS) assert.equal(q.meta[f], true, f);
  for (const f of COMPONENT_FIELDS) assert.equal(q.component[f], 1, f);
  assert.equal(q.componentCount, 2);
  assert.equal(q.overall, 1);
});

test("빈 문서는 0%이고 예외를 던지지 않는다", () => {
  const q = assessQuality({});
  assert.equal(q.overall, 0);
  assert.equal(q.componentCount, 0);
  assert.equal(assessQuality(null).overall, 0);
});

test("구성요소 필드는 채운 비율로 잰다", () => {
  const half = structuredClone(full);
  delete (half.components[1] as Record<string, unknown>).hashes;
  delete (half.components[1] as Record<string, unknown>).manufacturer;
  const q = assessQuality(half);
  assert.equal(q.component.hash, 0.5);
  assert.equal(q.component.producer, 0.5);
  assert.equal(q.component.license, 1);
});

test("루트 구성요소(metadata.component)는 구성요소 집계에서 뺀다", () => {
  const withRoot = structuredClone(full);
  withRoot.components.push({ "bom-ref": "root", name: "app" } as never);
  assert.equal(assessQuality(withRoot).componentCount, 2);
});

test("파일 항목(type file)은 구성요소 집계에서 뺀다", () => {
  const withFile = structuredClone(full);
  withFile.components.push({ type: "file", name: "/etc/passwd" } as never);
  assert.equal(assessQuality(withFile).componentCount, 2);
  assert.equal(assessQuality(withFile).overall, 1);
});

test("1.4 형식의 tools 배열도 도구 이름과 버전으로 인정한다", () => {
  const old = structuredClone(full) as Record<string, any>;
  old.metadata.tools = [{ vendor: "x", name: "gen", version: "1.0.0" }];
  const q = assessQuality(old);
  assert.equal(q.meta.toolName, true);
  assert.equal(q.meta.toolVersion, true);
});

test("관계 선언: dependencies 에 ref 나 dependsOn 으로 나와야 인정", () => {
  const d = structuredClone(full);
  d.dependencies = [{ ref: "root", dependsOn: ["a"] }];
  assert.equal(assessQuality(d).component.dependency, 0.5);
});

test("purl 기본 문법", () => {
  assert.equal(isValidPurl("pkg:npm/%40angular/core@16.0.0"), true);
  assert.equal(isValidPurl("pkg:maven/org.apache/log4j-core@2.14.1?type=jar"), true);
  assert.equal(isValidPurl("pkg:golang/github.com/spf13/pflag@v1.0.5#sub"), true);
  assert.equal(isValidPurl("pkg:npm/a"), true);
  assert.equal(isValidPurl("npm/a@1"), false);
  assert.equal(isValidPurl("pkg:npm/@1.0.0"), false);
  assert.equal(isValidPurl("pkg:npm/a@"), false);
  assert.equal(isValidPurl("pkg:1npm/a@1"), false);
  assert.equal(isValidPurl("pkg:npm/a%2@1"), false);
});

test("raw 에서 CycloneDX 를 꺼낸다(bomlens 합본 포함), 아니면 undefined", () => {
  assert.equal(cyclonedxOf(full), full);
  assert.equal(cyclonedxOf({ bom: full, security: null }), full);
  assert.equal(cyclonedxOf({ matches: [] }), undefined);
  assert.equal(cyclonedxOf(null), undefined);
});

test("구성요소가 없는 SBOM 은 품질 집계에서 뺀다", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "scab-quality-"));
  writeFileSync(path.join(dir, "fx__empty.rawbom.json"), JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [] }));
  writeFileSync(path.join(dir, "fx__one.rawbom.json"), JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ name: "a", version: "1" }] }));
  const rows = await collectQuality([dir], new Set(["fx"]));
  assert.deepEqual(rows.map((r) => r.tool), ["one"]);
});

test("도구 이름만 채운 작성자는 작성자로 인정하지 않는다", () => {
  const base = { bomFormat: "CycloneDX", specVersion: "1.6", components: [] };
  const withTool = (authors: unknown) => assessQuality({ ...base, metadata: { tools: { components: [{ name: "BomLens", version: "1.15.3" }] }, authors } });
  assert.equal(withTool([{ name: "BomLens 1.15.3" }]).meta.author, false);
  assert.equal(withTool([{ name: "bomlens" }]).meta.author, false);
  assert.equal(withTool([{ name: "Example Corp" }]).meta.author, true);
});
