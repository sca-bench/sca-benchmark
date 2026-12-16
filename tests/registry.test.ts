// 어댑터 정합성 — adapter-auditor 점검 항목의 코드 승격.
// 어댑터 파일은 있는데 registry 등록이 빠지면 그 도구만 조용히 벤치마크에서 사라진다(과거
// grype 미등록 실측). adapters/*.ts 를 자동 열거해 등록 누락을 잡고, 계약(produces, supports,
// parseRaw 의 관용성)을 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import path from "node:path";
import type { Adapter } from "../adapters/types.js";
import { OSS_ADAPTERS } from "../runner/registry.js";
import { ROOT } from "./helpers.js";

const NON_ADAPTER = new Set(["types.ts", "util.ts", "community.ts", "vulndb.ts"]);
// 어댑터는 있으나 일부러 등록을 미룬 도구. 이유를 runner/registry.ts 주석에 적고, 등록하면 여기서 뺀다.
// cve-bin-tool: NVD 데이터를 받을 경로가 막혀 2026-12 회차에 DB 를 만들지 못했다.
const DEFERRED = new Set(["cve-bin-tool"]);
const AXES = new Set(["component", "license", "vulnerability", "binary-firmware", "sbom-ingest", "aibom"]);
const KINDS = new Set(["source", "sbom", "binary", "firmware", "image"]);

async function discoverAdapters(): Promise<{ file: string; adapter: Adapter }[]> {
  const found: { file: string; adapter: Adapter }[] = [];
  const dir = path.join(ROOT, "adapters");
  for (const f of readdirSync(dir).filter((f) => f.endsWith(".ts") && !NON_ADAPTER.has(f))) {
    const mod = (await import(path.join(dir, f))) as Record<string, unknown>;
    for (const v of Object.values(mod)) {
      const a = v as Adapter;
      if (a && typeof a === "object" && typeof a.tool === "string" && typeof a.run === "function") {
        found.push({ file: f, adapter: a });
      }
    }
  }
  return found;
}

test("adapters/*.ts 의 모든 어댑터가 registry 에 등록돼 있다(누락 시 조용히 사라짐)", async () => {
  const registered = new Set(OSS_ADAPTERS.map((a) => a.tool));
  for (const { file, adapter } of await discoverAdapters()) {
    if (DEFERRED.has(adapter.tool)) {
      assert.ok(!registered.has(adapter.tool), `${adapter.tool}: 등록됐으니 DEFERRED 에서 뺀다`);
      continue;
    }
    assert.ok(registered.has(adapter.tool), `${file}: 어댑터 "${adapter.tool}" 가 runner/registry.ts OSS_ADAPTERS 에 없다`);
  }
});

test("어댑터 계약: produces 는 유효한 평가 항목 1개 이상, supports 는 유효한 kind 를 판정한다", () => {
  for (const a of OSS_ADAPTERS) {
    assert.ok(a.produces.length > 0, `${a.tool}: produces 가 비어 있다(평가 항목 없음)`);
    for (const x of a.produces) assert.ok(AXES.has(x), `${a.tool}: 알 수 없는 평가 항목 "${x}"`);
    const supported = [...KINDS].filter((k) => a.supports(k as never));
    assert.ok(supported.length > 0, `${a.tool}: 지원하는 입력 종류가 하나도 없다`);
    assert.equal(typeof a.parseRaw, "function", `${a.tool}: parseRaw 가 없다(score 재채점 불가)`);
  }
});

test("어댑터 계약: parseRaw 는 빈 JSON({})에 크래시 없이 빈 ToolOutput 을 낸다", () => {
  // raw 가 비거나 필드가 빠져도 재채점 전체가 죽지 않아야 한다(rescore 는 파일 단위 try/catch 지만
  // 계약을 고정해 두면 어댑터 추가 시 실수를 바로 잡는다).
  for (const a of OSS_ADAPTERS) {
    const out = a.parseRaw("{}", "test-fixture");
    assert.equal(out.tool, a.tool);
    assert.ok(Array.isArray(out.components), `${a.tool}: parseRaw 가 components 배열을 내지 않았다`);
    assert.ok(Array.isArray(out.vulnerabilities), `${a.tool}: parseRaw 가 vulnerabilities 배열을 내지 않았다`);
  }
});
