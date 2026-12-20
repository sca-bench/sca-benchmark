import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { isToolRaw, mergeToolResults } from "../scripts/merge-tool-results.js";

const row = (tool: string, fixture: string, components: number) =>
  ({ tool, toolVersion: "1", fixture, grade: 1, durationMs: 1, components });

const sc = (tool: string, fixture: string, f1: number) => ({ tool, fixture, axis: "component", metrics: { f1 } });

async function setup() {
  const root = await mkdtemp(path.join(tmpdir(), "scab-merge-"));
  const base = path.join(root, "base");
  const art = path.join(root, "art");
  await mkdir(path.join(base, "raw"), { recursive: true });
  await writeFile(path.join(base, "outputs.json"), JSON.stringify([row("syft", "a", 1), row("syft", "old", 1), row("grype", "a", 5)]));
  await writeFile(path.join(base, "run-info.json"), "{\"old\":true,\"transientErrors\":0}");
  await writeFile(path.join(base, "scores.json"), JSON.stringify([sc("syft", "old", 1), sc("grype", "a", 5)]));
  for (const f of ["a__syft.rawbom.json", "old__syft.rawbom.json", "a__grype.rawbom.json"]) await writeFile(path.join(base, "raw", f), "old");
  // syft 작업 결과물: syft 행은 바뀌었고, 다른 도구 행(grype)은 커밋된 그대로 들어 있다.
  const s = path.join(art, "results-syft");
  await mkdir(path.join(s, "raw"), { recursive: true });
  // syft 의 b 는 이번에 오류로 끝났다. 결과물에는 체크아웃 때의 옛 raw(b__syft.rawbom.json)가 남아 있다.
  await writeFile(path.join(s, "outputs.json"), JSON.stringify([row("syft", "a", 2), { ...row("syft", "b", 0), error: "boom" }, row("grype", "a", 99)]));
  await writeFile(path.join(s, "raw", "b__syft.rawbom.json"), "stale");
  await writeFile(path.join(s, "raw", "b__syft.error.log"), "boom");
  await writeFile(path.join(s, "run-info.json"), "{\"new\":true,\"transientErrors\":7}");
  await writeFile(path.join(s, "scores.json"), JSON.stringify([sc("syft", "a", 2), sc("grype", "a", 99)]));
  await writeFile(path.join(s, "raw", "a__syft.rawbom.json"), "new");
  await writeFile(path.join(s, "raw", "a__syft.error.log"), "err");
  await writeFile(path.join(s, "raw", "a__grype.rawbom.json"), "stale");
  return { base, art };
}

test("merge: 각 결과물에서 자기 도구의 행과 raw 만 가져온다", async () => {
  const { base, art } = await setup();
  const s = await mergeToolResults(art, base);
  assert.deepEqual(s.tools, ["syft"]);
  const out = JSON.parse(await readFile(path.join(base, "outputs.json"), "utf8"));
  assert.deepEqual(out.map((r: { tool: string; fixture: string; components: number }) => `${r.fixture}/${r.tool}/${r.components}`), ["a/grype/5", "a/syft/2", "b/syft/0"]);
  const raw = (await readdir(path.join(base, "raw"))).sort();
  // a 의 오류 기록은 이번 실행에 오류가 없으니 버리고, 오류로 끝난 b 는 옛 raw 대신 오류 기록만 가져온다.
  assert.deepEqual(raw, ["a__grype.rawbom.json", "a__syft.rawbom.json", "b__syft.error.log"]);
  assert.equal(await readFile(path.join(base, "raw", "a__grype.rawbom.json"), "utf8"), "old");
  assert.equal(await readFile(path.join(base, "raw", "a__syft.rawbom.json"), "utf8"), "new");
  const info = JSON.parse(await readFile(path.join(base, "run-info.json"), "utf8"));
  assert.equal(info.new, true);
  assert.equal(info.transientErrors, 1, "오류 셀 수는 합친 결과로 다시 센다");
  const scores = JSON.parse(await readFile(path.join(base, "scores.json"), "utf8"));
  assert.deepEqual(scores.map((r: { tool: string; fixture: string; metrics: { f1: number } }) => `${r.fixture}/${r.tool}/${r.metrics.f1}`), ["a/grype/5", "a/syft/2"]);
});

test("merge: 호스트 도구 판은 각 결과물의 자기 도구 것만 모은다", async () => {
  const { base, art } = await setup();
  const g = path.join(art, "results-grype");
  await mkdir(g, { recursive: true });
  await writeFile(path.join(g, "outputs.json"), JSON.stringify([row("grype", "a", 5)]));
  await writeFile(path.join(g, "scores.json"), JSON.stringify([sc("grype", "a", 5)]));
  // 결과물에는 커밋돼 있던 다른 도구의 기록도 남아 있을 수 있다.
  await writeFile(path.join(g, "run-info.json"), JSON.stringify({ hostTools: { grype: { go: "1.0" }, syft: { go: "stale" } } }));
  await writeFile(path.join(art, "results-syft", "run-info.json"), JSON.stringify({ hostTools: { syft: { go: "2.0" }, grype: { go: "stale" } } }));
  await mergeToolResults(art, base);
  const info = JSON.parse(await readFile(path.join(base, "run-info.json"), "utf8"));
  assert.deepEqual(info.hostTools, { grype: { go: "1.0" }, syft: { go: "2.0" } });
});

test("merge: 도구 행이 없는 결과물은 실패한다", async () => {
  const { base, art } = await setup();
  await writeFile(path.join(art, "results-syft", "outputs.json"), JSON.stringify([row("grype", "a", 1)]));
  await assert.rejects(mergeToolResults(art, base), /syft 행이 없습니다/);
});

test("isToolRaw: 도구 이름이 다른 이름의 일부여도 섞이지 않는다", () => {
  assert.equal(isToolRaw("a__ort.rawbom.json", "ort"), true);
  assert.equal(isToolRaw("a__osv-scalibr.rawbom.json", "ort"), false);
  assert.equal(isToolRaw("a__osv-scanner.rawbom.json", "osv-scalibr"), false);
});
