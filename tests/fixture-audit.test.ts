// 감사표(docs/fixture-audit.md)가 낡지 않았는지 본다. 빠진 fixture 가 있으면 `npx tsx scripts/audit-fixtures.ts` 를 다시 돌린다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("fixture 감사표의 행이 fixture 와 일치한다", () => {
  const fixtures = readdirSync(path.join(ROOT, "expected")).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -5)).sort();
  const table = readFileSync(path.join(ROOT, "docs", "fixture-audit.md"), "utf8").split("\n## ")[0]!;
  // 표의 머리 두 줄(열 이름, 구분선)을 뺀 행의 첫 칸.
  const rows = table.split("\n").filter((l) => l.startsWith("|")).slice(2).map((l) => l.split("|")[1]!.trim()).sort();
  assert.deepEqual(rows, fixtures);
});
