// 정답의 tools 목록(그 검증 대상을 돌릴 도구)에 비공개 도구를 덧붙이는 오버레이.
// 공개 정답에는 공개 도구만 적고, 비공개 오버레이(adapters/private/expected-tools.json, gitignore)가 있으면
// 검증 대상별로 비공개 도구를 합친다. 공개 환경에서는 파일이 없어 아무것도 바꾸지 않는다.
import { readFileSync, existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Expected } from "../core/schema.js";

const OVERLAY = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "adapters", "private", "expected-tools.json");
let cache: Record<string, string[]> | undefined;

export function withPrivateTools(e: Expected): Expected {
  cache ??= existsSync(OVERLAY) ? (JSON.parse(readFileSync(OVERLAY, "utf8")) as Record<string, string[]>) : {};
  const extra = cache[e.fixture];
  if (!e.tools || !extra?.length) return e;
  return { ...e, tools: [...e.tools, ...extra.filter((t) => !e.tools!.includes(t))] };
}
