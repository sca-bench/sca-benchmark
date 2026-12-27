// 다음 회차 전용 fixture(runner/next-round.ts): 공개 파일에 새지 않고, 집계에 들지 않고, 본 위치로 옮길 수 있다.
// 여기서 쓰는 fixture 이름은 시험용으로 지어낸 것이다. 실제 다음 회차 fixture 의 이름을 적으면 그 자체가 새는 것이다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { findNextNames, isNextPath, nextFixtureNames, promoteNext } from "../runner/next-round.js";
import { ROOT } from "./helpers.js";

const tracked = (): string[] => execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\0").filter(Boolean);

test("isNextPath: 세 폴더의 next/ 아래만 다음 회차 전용이다", () => {
  for (const f of ["expected/next/a.json", "fixtures/next/a/x", "truth/next/a/derive.sh"]) assert.ok(isNextPath(f), f);
  for (const f of ["expected/a.json", "fixtures/a/next/x", "results/next/scores.json", "runner/next-round.ts", "fixtures/nextjs-app/x"]) assert.ok(!isNextPath(f), f);
});

test("findNextNames: 이름 전체가 나올 때만 걸린다", () => {
  const names = ["zz-sample"];
  for (const text of ["run zz-sample", "`zz-sample`", "fixtures/zz-sample/x", "zz-sample__tool.rawbom.json".replace("__", " "), "ZZ-SAMPLE"]) assert.deepEqual(findNextNames(text, names), names, text);
  for (const text of ["zz-sample-lock", "xzz-sample", "zz-samples", "zz_sample"]) assert.deepEqual(findNextNames(text, names), [], text);
});

test("다음 회차 fixture 의 이름이 공개 대상 파일에 나오지 않는다", () => {
  // 공개 동기화 스크립트도 같은 점검을 한다. 여기서는 PR 단계에서 먼저 막는다. 내부 문서(CLAUDE.md, .claude/)는 공개하지 않는다.
  const names = nextFixtureNames(ROOT);
  if (!names.length) return;
  const internal = /^(CLAUDE\.md|\.claude\/|scripts\/sync-public\.ts|docs\/.*handoff.*\.md)/;
  const hits = tracked()
    .filter((f) => !isNextPath(f) && !internal.test(f) && existsSync(path.join(ROOT, f)))
    .flatMap((f) => findNextNames(`${f}\n${readFileSync(path.join(ROOT, f), "utf8")}`, names).map((n) => `${f}: ${n}`));
  assert.deepEqual(hits, []);
});

test("공개 결과에는 다음 회차 fixture 의 행이 없다", () => {
  const names = new Set(nextFixtureNames(ROOT));
  for (const file of ["scores.json", "outputs.json", "quality.json"]) {
    const rows = JSON.parse(readFileSync(path.join(ROOT, "results", "public", file), "utf8")) as { fixture: string }[];
    assert.deepEqual(rows.filter((r) => names.has(r.fixture)), [], file);
  }
});

test("--next 를 모르는 명령은 --next 를 거부한다", () => {
  for (const cmd of ["score", "site", "quality"]) {
    assert.throws(() => execFileSync("npx", ["--no-install", "tsx", "runner/cli.ts", cmd, "--next"], { cwd: ROOT, stdio: "pipe" }), cmd);
  }
});

function repo(): { root: string; write: (rel: string, text: string) => void; git: (...args: string[]) => string } {
  const root = mkdtempSync(path.join(os.tmpdir(), "scab-next-"));
  const git = (...args: string[]): string => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: root, encoding: "utf8" });
  const write = (rel: string, text: string): void => {
    mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    writeFileSync(path.join(root, rel), text);
  };
  git("init", "-q");
  return { root, write, git };
}

test("promoteNext: 세 폴더를 옮기고 경로를 고쳐 색인에만 둔다", () => {
  const { root, write, git } = repo();
  try {
    write("expected/next/zz-one.json", JSON.stringify({ fixture: "zz-one", input: { ref: "fixtures/next/zz-one" }, derivation: { script: "truth/next/zz-one/derive.sh" } }));
    write("expected/next/zz-one-b.json", JSON.stringify({ fixture: "zz-one-b", input: { ref: "fixtures/next/zz-one-b" } }));
    write("fixtures/next/zz-one/package.json", "{}");
    write("fixtures/next/zz-one-b/package.json", "{}");
    write("truth/next/zz-one/derive.sh", "cp -R \"$ROOT/fixtures/next/zz-one/.\" /tmp/x\n");
    git("add", "-A");
    git("commit", "-qm", "init");
    assert.deepEqual(nextFixtureNames(root), ["zz-one", "zz-one-b"]);
    const before = git("rev-parse", "HEAD");

    const [p] = promoteNext(root, ["zz-one"]);
    assert.deepEqual(p!.moved, ["expected/zz-one.json", "fixtures/zz-one", "truth/zz-one"]);
    assert.deepEqual(p!.leftover, []);
    assert.equal(readFileSync(path.join(root, "truth/zz-one/derive.sh"), "utf8"), "cp -R \"$ROOT/fixtures/zz-one/.\" /tmp/x\n");
    const exp = JSON.parse(readFileSync(path.join(root, "expected/zz-one.json"), "utf8"));
    assert.equal(exp.input.ref, "fixtures/zz-one");
    assert.equal(exp.derivation.script, "truth/zz-one/derive.sh");
    // 이름이 앞부분만 같은 다른 fixture 는 그대로다.
    assert.deepEqual(nextFixtureNames(root), ["zz-one-b"]);
    assert.equal(git("rev-parse", "HEAD"), before, "커밋하지 않는다");
    assert.equal(git("diff", "--name-only").trim(), "", "모든 변경이 색인에 있다");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("promoteNext: 커밋하지 않은 변경이나 같은 이름의 본 fixture 가 있으면 아무것도 옮기지 않는다", () => {
  const { root, write, git } = repo();
  try {
    write("expected/next/zz-a.json", "{}");
    write("expected/next/zz-b.json", "{}");
    write("expected/zz-b.json", "{}");
    git("add", "-A");
    git("commit", "-qm", "init");
    assert.throws(() => promoteNext(root), /zz-b: expected\/zz-b\.json 가 이미 있다/);
    assert.ok(existsSync(path.join(root, "expected/next/zz-a.json")));
    write("expected/next/zz-a.json", "{ }");
    assert.throws(() => promoteNext(root, ["zz-a"]), /커밋하지 않은 변경/);
    assert.throws(() => promoteNext(root, ["zz-none"]), /zz-none/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
