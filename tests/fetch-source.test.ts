// 원격 소스 fixture(input.git) 받기: 해시 대조, 풀기(최상위 한 단계 제거), 하위 디렉토리, 형식 검증.
// 네트워크 없이 돌도록 내려받기 함수를 주입하고, 테스트 안에서 만든 tar.gz 를 돌려준다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { ArchiveHashMismatch, archiveUrl, ensureGitSource } from "../runner/fetch-source.js";
import { validateExpected } from "../core/validate.js";
import type { GitSource } from "../core/schema.js";

const COMMIT = "0123456789abcdef0123456789abcdef01234567";

/** codeload 와 같은 모양(<repo>-<commit>/ 아래 파일)의 tar.gz 를 만든다. */
function makeArchive(files: Record<string, string>): Buffer {
  const dir = mkdtempSync(path.join(os.tmpdir(), "scab-fetch-src-"));
  const top = `demo-${COMMIT}`;
  for (const [rel, body] of Object.entries(files)) {
    const p = path.join(dir, top, rel);
    mkdirSync(path.dirname(p), { recursive: true });
    writeFileSync(p, body);
  }
  const out = path.join(dir, "a.tar.gz");
  execFileSync("tar", ["-czf", out, "-C", dir, top]);
  const buf = readFileSync(out);
  rmSync(dir, { recursive: true, force: true });
  return buf;
}
const sha = (b: Buffer): string => createHash("sha256").update(b).digest("hex");

test("archiveUrl: GitHub 저장소 주소를 커밋 압축 파일 주소로 바꾸고, 다른 호스트는 거부한다", () => {
  const g: GitSource = { url: "https://github.com/acme/demo", commit: COMMIT, archiveSha256: "0".repeat(64) };
  assert.equal(archiveUrl(g), `https://codeload.github.com/acme/demo/tar.gz/${COMMIT}`);
  assert.equal(archiveUrl({ ...g, url: "https://github.com/acme/demo.git" }), `https://codeload.github.com/acme/demo/tar.gz/${COMMIT}`);
  assert.throws(() => archiveUrl({ ...g, url: "https://gitlab.com/acme/demo" }), /지원하지 않는 저장소/);
});

test("ensureGitSource: 해시가 맞으면 최상위 한 단계를 벗겨 풀고, 캐시한 압축 파일을 재사용한다", async () => {
  const cacheRoot = mkdtempSync(path.join(os.tmpdir(), "scab-fetch-cache-"));
  try {
    const buf = makeArchive({ "go.mod": "module demo\n", "cmd/app/main.go": "package main\n" });
    const g: GitSource = { url: "https://github.com/acme/demo", commit: COMMIT, archiveSha256: sha(buf) };
    let calls = 0;
    const download = async (url: string): Promise<Buffer> => {
      calls++;
      assert.equal(url, archiveUrl(g));
      return buf;
    };
    const src = await ensureGitSource("demo", g, { cacheRoot, download, fresh: true });
    assert.equal(readFileSync(path.join(src, "go.mod"), "utf8"), "module demo\n");
    assert.ok(existsSync(path.join(src, "cmd", "app", "main.go")));
    // 이전 실행이 남긴 부산물은 다음 풀기에서 사라진다(사본을 새로 만든다).
    writeFileSync(path.join(src, "leftover.txt"), "x");
    const again = await ensureGitSource("demo", g, { cacheRoot, download, fresh: true });
    assert.equal(calls, 1, "캐시한 압축 파일이 있으면 다시 받지 않는다");
    assert.ok(!existsSync(path.join(again, "leftover.txt")));
    // 하위 디렉토리
    const sub = await ensureGitSource("demo", { ...g, subdir: "cmd/app" }, { cacheRoot, download, fresh: true });
    assert.ok(existsSync(path.join(sub, "main.go")));
    await assert.rejects(ensureGitSource("demo", { ...g, subdir: "nope" }, { cacheRoot, download, fresh: true }), /하위 디렉토리/);
  } finally {
    rmSync(cacheRoot, { recursive: true, force: true });
  }
});

test("ensureGitSource: 받은 파일의 해시가 다르면 ArchiveHashMismatch 로 실패하고 아무것도 풀지 않는다", async () => {
  const cacheRoot = mkdtempSync(path.join(os.tmpdir(), "scab-fetch-cache-"));
  try {
    const buf = makeArchive({ "a.txt": "a" });
    const g: GitSource = { url: "https://github.com/acme/demo", commit: COMMIT, archiveSha256: "f".repeat(64) };
    await assert.rejects(ensureGitSource("demo", g, { cacheRoot, download: async () => buf, fresh: true }), (e: unknown) => {
      assert.ok(e instanceof ArchiveHashMismatch);
      assert.equal(e.actual, sha(buf));
      assert.match(e.message, /sha256/);
      return true;
    });
    const dir = path.join(cacheRoot, `demo@${COMMIT.slice(0, 12)}`);
    assert.ok(!existsSync(path.join(dir, "src")), "해시가 틀리면 풀지 않는다");
    assert.ok(!existsSync(path.join(dir, "source.tar.gz")), "해시가 틀린 파일은 캐시에 남기지 않는다");
  } finally {
    rmSync(cacheRoot, { recursive: true, force: true });
  }
});

test("ensureGitSource: 캐시의 압축 파일이 손상됐으면 다시 받는다", async () => {
  const cacheRoot = mkdtempSync(path.join(os.tmpdir(), "scab-fetch-cache-"));
  try {
    const buf = makeArchive({ "a.txt": "a" });
    const g: GitSource = { url: "https://github.com/acme/demo", commit: COMMIT, archiveSha256: sha(buf) };
    const dir = path.join(cacheRoot, `demo@${COMMIT.slice(0, 12)}`);
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, "source.tar.gz"), "broken");
    let calls = 0;
    const src = await ensureGitSource("demo", g, { cacheRoot, download: async () => { calls++; return buf; }, fresh: true });
    assert.equal(calls, 1);
    assert.equal(readFileSync(path.join(src, "a.txt"), "utf8"), "a");
  } finally {
    rmSync(cacheRoot, { recursive: true, force: true });
  }
});

test("validateExpected: input.git 형식을 검증한다", () => {
  const base = (git: unknown, over: Record<string, unknown> = {}) => ({
    fixture: "demo",
    input: { kind: "source", ref: "fixtures/demo", git },
    components: [],
    vulnerabilities: [],
    ...over,
  });
  const ok = { url: "https://github.com/acme/demo", commit: COMMIT, archiveSha256: "a".repeat(64) };
  assert.doesNotThrow(() => validateExpected(base(ok), "demo.json"));
  assert.doesNotThrow(() => validateExpected(base({ ...ok, subdir: "apps/web" }), "demo.json"));
  assert.throws(() => validateExpected(base({ ...ok, commit: "v1.2.3" }), "demo.json"), /input\.git\.commit/);
  assert.throws(() => validateExpected(base({ ...ok, archiveSha256: "abc" }), "demo.json"), /archiveSha256/);
  assert.throws(() => validateExpected(base({ ...ok, url: "https://example.com/acme/demo" }), "demo.json"), /input\.git\.url/);
  assert.throws(() => validateExpected(base({ ...ok, subdir: "../x" }), "demo.json"), /subdir/);
  assert.throws(() => validateExpected({ ...base(ok), input: { kind: "image", ref: "fixtures/demo", git: ok } }, "demo.json"), /source 인 입력/);
  assert.throws(() => validateExpected({ ...base(ok), input: { kind: "source", ref: "fixtures/other", git: ok } }, "demo.json"), /fixtures\/demo/);
});
