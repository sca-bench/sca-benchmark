// 테스트 공용 헬퍼 — Expected/ToolOutput 최소 생성기와 저장소 경로.
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Expected, ToolOutput } from "../core/schema.js";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const EXPECTED_DIR = path.join(ROOT, "expected");
export const PUBLIC_RESULTS_DIR = path.join(ROOT, "results", "public");

/** 최소 Expected — 필요한 필드만 덮어써서 쓴다. */
export function mkExpected(over: Partial<Expected> = {}): Expected {
  return {
    fixture: "test-fixture",
    input: { kind: "source", ref: "fixtures/test-fixture" },
    components: [],
    vulnerabilities: [],
    ...over,
  };
}

/** 최소 ToolOutput — 필요한 필드만 덮어써서 쓴다. */
export function mkOut(over: Partial<ToolOutput> = {}): ToolOutput {
  return {
    tool: "test-tool",
    toolVersion: "0.0.0",
    fixture: "test-fixture",
    axis: "component",
    grade: 1,
    components: [],
    vulnerabilities: [],
    durationMs: 0,
    ...over,
  };
}

type Comp = ToolOutput["components"][number];
/** purl 문자열로 NormalizedComponent 를 만든다(name/version 은 purl 에서 유도). */
export function comp(purl: string, over: Partial<Comp> = {}): Comp {
  const at = purl.lastIndexOf("@");
  const version = at > purl.indexOf("/") ? purl.slice(at + 1) : "";
  const name = purl.slice(purl.lastIndexOf("/") + 1, at > 0 ? at : undefined);
  return { purl, name, version, licenses: [], scope: "unknown", ...over };
}
