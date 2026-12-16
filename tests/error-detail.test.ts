// 어댑터 오류 문구: 표시용 요약과 원인 확인용 전문.
import { test } from "node:test";
import assert from "node:assert/strict";
test("errorDetail: 명령 실패의 stderr 를 붙이고, 너무 길면 앞뒤를 남긴다", async () => {
  const { errorDetail, errorSummary } = await import("../adapters/util.js");
  const e = Object.assign(new Error("Command failed: ort analyze\nline2\nline3\nline4"), { stderr: "Cannot run program \"bun\": error=2, No such file or directory" });
  const d = errorDetail(e);
  assert.match(d, /Cannot run program "bun"/);
  assert.equal(errorSummary(e), "line2 line3 line4");
  const long = errorDetail(new Error("a".repeat(1000) + "TAIL"), 400);
  assert.ok(long.length < 600 && long.endsWith("TAIL"));
});
