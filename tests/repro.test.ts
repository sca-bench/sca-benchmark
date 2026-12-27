// 외부에서 다시 측정하고 대조하는 흐름: 결과 행 순서, score --compare, 부분 실행의 실행 기록,
// 사이트의 동점 순서, 복원 구분, docker 가 없을 때의 안내.
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, copyFileSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import type { Score } from "../core/schema.js";
import { sortOutputs, sortScores, type OutRow } from "../runner/rescore.js";
import { compareScores } from "../runner/compare.js";
import { mergeRunInfo, type RunRecord } from "../runner/run-info.js";
import { buildSite } from "../runner/site.js";
import { restoreRound, type RestoreDeps } from "../runner/vuln-db-archive.js";
import { osvAdapter } from "../adapters/osv.js";
import { PUBLIC_RESULTS_DIR, ROOT } from "./helpers.js";

const readPublic = <T>(name: string): T => JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, name), "utf8")) as T;

function tempDir(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "scab-repro-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("커밋된 scores.json, outputs.json 은 고정 순서로 놓여 있고, 섞은 입력도 같은 순서가 된다", () => {
  const scores = readPublic<Score[]>("scores.json");
  const outputs = readPublic<OutRow[]>("outputs.json");
  assert.deepEqual(sortScores([...scores].reverse()), scores);
  assert.deepEqual(sortOutputs([...outputs].reverse()), outputs);
});

const cell = (tool: string, f1: number, tp: string[] = ["a", "b"]): Score =>
  ({ tool, toolVersion: "1", fixture: "fx", axis: "component", grade: 1, metrics: { f1 }, detail: { truePositives: tp, falsePositives: [], falseNegatives: [] } });

test("compareScores: 순서와 세부 목록 순서는 무시하고, 지표, 세부 목록, 없는 칸을 가린다", () => {
  const base = [cell("a", 1), cell("b", 1), cell("c", 1), cell("gone", 1)];
  const now = [cell("c", 1, ["a", "c"]), cell("b", 0.5), cell("a", 1, ["b", "a"]), cell("new", 1)];
  const r = compareScores(base, now);
  assert.equal(r.same, 1);
  assert.deepEqual(r.different.map((d) => `${d.key}: ${d.what}`), [
    "fx / b [component]: f1 1 -> 0.5",
    "fx / c [component]: same metrics, different detail lists",
    "fx / gone [component]: only in the baseline",
    "fx / new [component]: only in this result",
  ]);
});

test("score --compare: 파일을 쓰지 않고, 같으면 0, 다르면 1 로 끝난다", (t) => {
  const dir = tempDir(t);
  const files = ["scores.json", "outputs.json"];
  for (const f of files) copyFileSync(path.join(PUBLIC_RESULTS_DIR, f), path.join(dir, f));
  const stamp = () => files.map((f) => statSync(path.join(PUBLIC_RESULTS_DIR, f)).mtimeMs);
  const compare = () => spawnSync(process.execPath, ["--import", "tsx", "runner/cli.ts", "score", "node-lock", "--only", "syft", "--compare", dir], { cwd: ROOT, encoding: "utf8" });
  const before = stamp();
  const same = compare();
  assert.equal(same.status, 0, same.stdout + same.stderr);
  assert.match(same.stdout + same.stderr, /Compared 2 score cells .*: 2 same, 0 different/);
  const scores = readPublic<Score[]>("scores.json");
  const target = scores.find((s) => s.fixture === "node-lock" && s.tool === "syft" && s.axis === "component")!;
  target.metrics = { ...target.metrics, f1: 0 };
  writeFileSync(path.join(dir, "scores.json"), JSON.stringify(scores));
  const differs = compare();
  assert.equal(differs.status, 1);
  assert.match(differs.stdout + differs.stderr, /node-lock \/ syft \[component\]: f1 0 -> 1/);
  assert.deepEqual(stamp(), before, "--compare 가 결과 파일을 썼다");
});

const record = (platform: string, transientErrors = 0): RunRecord => ({
  generatedAt: `${platform}-time`, profile: "default", dbSnapshot: "2026-01-01", platform, nodeVersion: "v22",
  toolsLock: null, hostTools: undefined, toolDataDates: {}, transientErrors, holdoutHashes: null,
});

test("mergeRunInfo: 부분 실행은 전체 기록을 두고 다시 잰 행만 partialRuns 에 적는다", () => {
  const full = record("linux-x64");
  assert.deepEqual(mergeRunInfo(full, record("darwin-arm64"), ["f|syft"], false), record("darwin-arm64"));
  const first = mergeRunInfo(full, record("darwin-arm64", 2), ["f|syft", "g|syft"], true);
  assert.equal(first.platform, "linux-x64");
  assert.equal(first.generatedAt, "linux-x64-time");
  assert.equal(first.transientErrors, 2);
  assert.deepEqual(first.partialRuns!.map((p) => [p.platform, p.rows]), [["darwin-arm64", ["f|syft", "g|syft"]]]);
  const second = mergeRunInfo(first, record("linux-arm64"), ["f|syft"], true);
  assert.deepEqual(second.partialRuns!.map((p) => [p.platform, p.rows]), [["darwin-arm64", ["g|syft"]], ["linux-arm64", ["f|syft"]]]);
  // 돌린 공개 행이 없으면(비공개 도구만 돌림) 기록을 더하지 않는다.
  assert.equal(mergeRunInfo(full, record("darwin-arm64"), [], true).partialRuns, undefined);
});

test("사이트의 도구 순서는 입력 행 순서에 좌우되지 않는다", async (t) => {
  const build = async (reorder: <T>(rows: T[]) => T[]): Promise<string> => {
    const results = tempDir(t);
    copyFileSync(path.join(PUBLIC_RESULTS_DIR, "run-info.json"), path.join(results, "run-info.json"));
    for (const f of ["scores.json", "outputs.json", "quality.json"]) writeFileSync(path.join(results, f), JSON.stringify(reorder(readPublic<unknown[]>(f))));
    const out = tempDir(t);
    await buildSite(false, out, undefined, { publicDir: results, privateDir: results });
    return ["index.html", "tools.html", path.join("ko", "index.html")].map((f) => readFileSync(path.join(out, f), "utf8")).join("\n")
      .replace(/\d{4}-\d\d-\d\d \d\d:\d\d UTC/g, "");
  };
  assert.equal(await build((rows) => [...rows].reverse()), await build((rows) => rows));
});

test("vuln-db restore: 의도한 제외와 도구 미설치를 구분한다", async (t) => {
  const noTools: RestoreDeps = { download: async () => { throw new Error("no network"); }, has: async () => false, exec: async () => { throw new Error("no exec"); } };
  const list = { r: {
    dbSnapshot: "2026-01-02", bundles: [], unavailable: [{ db: "dc", tools: ["dependency-check"], reason: "r" }],
    grype: { file: "g", url: "", sha256: "0" },
  } };
  const report = await restoreRound(list, "r", tempDir(t), {}, noTools);
  assert.deepEqual(report.missing.map((m) => [m.db, m.excluded]), [["grype", false], ["dc", true]]);
});

test("osv-scanner: docker 가 없어 이미지 스캔이 실패하면 그 이유가 남는다", async (t) => {
  if (process.platform === "win32") return t.skip("sh 스크립트를 쓴다");
  const bin = tempDir(t);
  const fake = path.join(bin, "osv-scanner");
  writeFileSync(fake, "#!/bin/sh\necho 'failed to load image' >&2\nexit 127\n");
  chmodSync(fake, 0o755);
  const path0 = process.env.PATH;
  // which() 는 sh 를 쓴다. Linux 는 /bin 에 docker 가 있을 수 있어 PATH 에는 sh 링크를 둔 이 폴더만 남긴다.
  symlinkSync("/bin/sh", path.join(bin, "sh"));
  process.env.PATH = bin;
  t.after(() => { process.env.PATH = path0; });
  const out = await osvAdapter.run({ fixture: "img", kind: "image", path: "example.invalid/x:1", axes: ["component"] }, { rawDir: tempDir(t) });
  assert.match(out.error ?? "", /docker was not found on PATH/);
});
