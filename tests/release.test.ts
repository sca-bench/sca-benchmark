// 회차 릴리스 스크립트(scripts/make-release.ts)와 CITATION.cff.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { cffAuthors, changedScoreRows, makeRelease, nextTag } from "../scripts/make-release.js";
import { ROOT } from "./helpers.js";

test("태그: 첫 릴리스는 round-<회차>, 정정은 번호를 올리고, 태그가 있는 커밋은 그 이름을 쓴다", () => {
  assert.deepEqual(nextTag("2026-12", [], "a"), { tag: "round-2026-12", previous: null });
  const tags = [{ name: "round-2026-12", commit: "a" }, { name: "round-2026-11", commit: "z" }];
  assert.deepEqual(nextTag("2026-12", tags, "b"), { tag: "round-2026-12.1", previous: "round-2026-12" });
  assert.deepEqual(nextTag("2026-12", tags, "a"), { tag: "round-2026-12", previous: null });
  const more = [...tags, { name: "round-2026-12.9", commit: "c" }, { name: "round-2026-12.10", commit: "d" }];
  assert.deepEqual(nextTag("2026-12", more, "e"), { tag: "round-2026-12.11", previous: "round-2026-12.10" });
});

test("점수 행 비교: 바뀐 값, 생긴 행, 없어진 행을 센다", () => {
  const row = (tool: string, v: number) => ({ tool, fixture: "f", axis: "component", metrics: { f1: v } });
  assert.equal(changedScoreRows([row("a", 1), row("b", 1)], [row("a", 1), row("b", 0), row("c", 1)]), 2);
  assert.equal(changedScoreRows([row("a", 1)], []), 1);
});

test("CITATION.cff: 회차와 게시일이 highlights.json 과 맞고 이메일이 없다", () => {
  const cff = readFileSync(path.join(ROOT, "CITATION.cff"), "utf8");
  const hl = JSON.parse(readFileSync(path.join(ROOT, "reports", "highlights.json"), "utf8")) as { round: string; published: string };
  const version = /^version: "(.+)"$/m.exec(cff)![1]!;
  assert.match(version, new RegExp(`^${hl.round}(\\.[1-9][0-9]*)?$`));
  const released = /^date-released: (\S+)$/m.exec(cff)![1]!;
  if (version === hl.round) assert.equal(released, hl.published);
  else assert.ok(released >= hl.published);
  assert.doesNotMatch(cff, /@|email/);
  assert.ok(cffAuthors(cff).length > 0);
});

const sha = (file: string) => createHash("sha256").update(readFileSync(file)).digest("hex");

test("릴리스 묶음: 같은 커밋은 같은 바이트, 정정은 새 태그와 변경 이력, 어긋난 입력은 중단", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "scab-release-"));
  const repo = path.join(tmp, "repo");
  const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", ...args], { cwd: repo, encoding: "utf8" });
  const put = (file: string, data: string) => {
    mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
    writeFileSync(path.join(repo, file), data);
  };
  const results = (f1: number) => {
    const outputs = `[${f1}]\n`;
    put("results/public/outputs.json", outputs);
    put("results/public/gate-report.json", JSON.stringify({ outputsSha256: createHash("sha256").update(outputs).digest("hex") }));
    put("results/public/scores.json", JSON.stringify([{ tool: "syft", fixture: "f", axis: "component", metrics: { f1 } }]));
  };
  const cff = (v: string) => put("CITATION.cff", `version: "${v}"\nauthors:\n  - family-names: Doe\n    given-names: Jane\n`);
  const commit = (message: string) => { git("add", "-A"); git("commit", "-qm", message); };
  try {
    mkdirSync(repo);
    git("init", "-q");
    put("reports/highlights.json", JSON.stringify({ round: "2030-01", published: "2030-01-05", items: ["요약"], itemsEn: ["Summary"] }));
    put("results/public/run-info.json", JSON.stringify({ generatedAt: "2030-01-04T00:00:00Z", dbSnapshot: "2030-01-03", platform: "linux-x64", toolsLock: { syft: "1.0.0" } }));
    put("tools.lock", "# c\nsyft=1.0.0\n");
    put("expected/f.json", JSON.stringify({ vulnComplete: true }));
    results(0.5);
    put("reports/vuln-db-archive.json", JSON.stringify({ rounds: { "2030-01": { bundles: [{ file: "a.zip", url: "https://example.org/a.zip", sha256: "aa" }, { file: "b.zip", url: "", sha256: "bb" }] } } }));
    cff("2030-01");
    commit("publish");

    const run = (out: string) => makeRelease({ repo, commit: "HEAD", out: path.join(tmp, out) });
    const a = run("a");
    const b = run("b");
    assert.equal(a.tag, "round-2030-01");
    assert.deepEqual(a.files, b.files);
    for (const f of a.files) assert.equal(sha(path.join(tmp, "a", f.name)), f.sha256);
    // 데이터 묶음을 풀면 FILES.sha256 이 그대로 맞는다.
    mkdirSync(path.join(tmp, "x"));
    execFileSync("tar", ["-xzf", path.join(tmp, "a", "sca-bench-round-2030-01-data.tar.gz"), "-C", path.join(tmp, "x")]);
    for (const line of readFileSync(path.join(tmp, "a", "FILES.sha256"), "utf8").trim().split("\n")) {
      const [hash, file] = line.split("  ") as [string, string];
      assert.equal(sha(path.join(tmp, "x", file)), hash, file);
    }
    assert.throws(() => run("a"), /비어 있지 않다/);

    git("tag", "round-2030-01");
    assert.deepEqual(run("c").files, a.files);

    results(1);
    commit("Fix a scoring error");
    assert.throws(() => run("d"), /CITATION\.cff/);
    cff("2030-01.1");
    commit("cite the correction");
    const e = run("e");
    assert.equal(e.tag, "round-2030-01.1");
    const notes = readFileSync(path.join(tmp, "e", "RELEASE_NOTES.md"), "utf8");
    assert.match(notes, /Changes since round-2030-01\n/);
    // 주소가 있는 DB 묶음만 적는다.
    assert.match(notes, /https:\/\/example\.org\/a\.zip/);
    assert.doesNotMatch(notes, /b\.zip/);
    assert.match(notes, /Fix a scoring error \(1 score rows changed\)/);

    put("tools.lock", "syft=2.0.0\n");
    commit("drift");
    assert.throws(() => run("g"), /도구 버전이 다르다/);
    put("CLAUDE.md", "x\n");
    commit("internal");
    assert.throws(() => run("h"), /공개 저장소/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
