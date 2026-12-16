// 비공개 검증 fixture 해시 목록과 전환 검증. 임시 디렉터리에 비공개 검증 fixture 를 흉내 낸 시험 데이터를 만들고,
// 공개 목록에 경로와 내용이 드러나지 않는지, 공개 fixture 로 옮긴 뒤 같은 파일이면 일치하고 바뀌면 어긋나는지 본다.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, cpSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildHoldoutHashes, verifyTransition, bundleHash, canonicalJson, fixtureFileHashes } from "../runner/holdout-hashes.js";

let root: string;
const SECRET_PKG = "secret-left-pad-xyz";

const write = (rel: string, body: string): void => {
  const f = path.join(root, rel);
  mkdirSync(path.dirname(f), { recursive: true });
  writeFileSync(f, body);
};

before(() => {
  root = mkdtempSync(path.join(os.tmpdir(), "scab-holdout-hashes-"));
  write("expected/holdout/npm-h.json", JSON.stringify({
    fixture: "npm-h",
    input: { kind: "source", ref: "fixtures/holdout/npm-h" },
    components: [{ purl: `pkg:npm/${SECRET_PKG}@1.0.0` }],
    vulnerabilities: [],
  }, null, 2));
  write("fixtures/holdout/npm-h/package.json", JSON.stringify({ dependencies: { [SECRET_PKG]: "1.0.0" } }));
  write("fixtures/holdout/npm-h/src/index.js", "module.exports = 1;\n");
  // 빌드 부산물은 해시에 넣지 않는다(공개 fixture 로 옮겨도 커밋되지 않는다).
  write("fixtures/holdout/npm-h/node_modules/x/index.js", "junk\n");
  write("fixtures/holdout/npm-h/build/out.txt", "junk\n");
  write("expected/holdout/image-h.json", JSON.stringify({
    fixture: "image-h",
    input: { kind: "image", ref: "alpine:3.21@sha256:aaaa" },
    components: [],
    vulnerabilities: [],
  }));
});

after(() => rmSync(root, { recursive: true, force: true }));

/** 비공개 검증 fixture 를 공개 fixture 로 옮긴다: 디렉터리를 복사하고 정답의 위치 필드만 바꾼다. */
function transition(from: string, to: string, edit?: (e: Record<string, unknown>) => void): void {
  cpSync(path.join(root, "fixtures/holdout", from), path.join(root, "fixtures", to), { recursive: true });
  const e = JSON.parse(readFileSync(path.join(root, "expected/holdout", `${from}.json`), "utf8")) as Record<string, unknown> & { input: { ref: string } };
  e.fixture = to;
  e.input.ref = `fixtures/${to}`;
  edit?.(e);
  // 서식(들여쓰기, 키 순서)이 달라도 같은 정답으로 본다.
  writeFileSync(path.join(root, "expected", `${to}.json`), JSON.stringify(Object.fromEntries(Object.entries(e).reverse()), null, 4));
}

test("목록은 결정적이고, fixture 이름 순이며, 빌드 부산물을 넣지 않는다", async () => {
  const a = await buildHoldoutHashes(root, path.join(root, "expected/holdout"), "2026-12");
  const b = await buildHoldoutHashes(root, path.join(root, "expected/holdout"), "2026-12");
  assert.equal(JSON.stringify(a), JSON.stringify(b));
  assert.deepEqual(a.pub.fixtures.map((f) => f.fixture), ["image-h", "npm-h"]);
  const npm = a.detail.fixtures.find((f) => f.fixture === "npm-h")!;
  assert.deepEqual(npm.fileHashes.map((f) => f.path), ["expected.json", "fixture/package.json", "fixture/src/index.js"]);
  assert.equal(npm.files, 3);
  assert.equal(npm.bundle, bundleHash(npm.fileHashes));
  // 이미지 입력은 정답 안의 sha256 해시가 입력을 고정하므로 정답 하나만 센다.
  assert.equal(a.pub.fixtures.find((f) => f.fixture === "image-h")!.files, 1);
});

test("공개 목록에는 fixture 이름, 파일 수, 묶음 해시만 있고 경로와 내용은 없다", async () => {
  const { pub } = await buildHoldoutHashes(root, path.join(root, "expected/holdout"));
  for (const f of pub.fixtures) assert.deepEqual(Object.keys(f).sort(), ["bundle", "files", "fixture"]);
  const text = JSON.stringify(pub);
  for (const leak of [SECRET_PKG, "package.json", "index.js", "fixtures/holdout"]) assert.ok(!text.includes(leak), `공개 목록에 ${leak} 가 있다`);
});

test("전환 검증: 같은 파일을 공개 fixture 로 옮기면 공개 목록과 일치한다", async () => {
  const { pub, detail } = await buildHoldoutHashes(root, path.join(root, "expected/holdout"));
  transition("npm-h", "npm-same");
  for (const list of [pub, detail]) {
    const r = await verifyTransition(list, "npm-h", root, path.join(root, "expected/npm-same.json"));
    assert.equal(r.ok, true);
    assert.equal(r.actual.bundle, r.expected.bundle);
  }
});

test("전환 검증: 파일 내용, 파일 추가, 정답 내용이 바뀌면 어긋나고 상세 목록으로 경로를 알려 준다", async () => {
  const { pub, detail } = await buildHoldoutHashes(root, path.join(root, "expected/holdout"));

  transition("npm-h", "npm-edited");
  writeFileSync(path.join(root, "fixtures/npm-edited/src/index.js"), "module.exports = 2;\n");
  assert.equal((await verifyTransition(pub, "npm-h", root, path.join(root, "expected/npm-edited.json"))).ok, false);
  assert.deepEqual((await verifyTransition(detail, "npm-h", root, path.join(root, "expected/npm-edited.json"))).changed, ["fixture/src/index.js"]);

  transition("npm-h", "npm-added");
  writeFileSync(path.join(root, "fixtures/npm-added/extra.txt"), "x\n");
  const added = await verifyTransition(detail, "npm-h", root, path.join(root, "expected/npm-added.json"));
  assert.equal(added.ok, false);
  assert.equal(added.actual.files, added.expected.files + 1);
  assert.deepEqual(added.changed, ["fixture/extra.txt"]);

  transition("npm-h", "npm-truth", (e) => { e.components = []; });
  const truth = await verifyTransition(detail, "npm-h", root, path.join(root, "expected/npm-truth.json"));
  assert.equal(truth.ok, false);
  assert.deepEqual(truth.changed, ["expected.json"]);
});

test("목록에 없는 이름은 오류다", async () => {
  const { pub } = await buildHoldoutHashes(root, path.join(root, "expected/holdout"));
  await assert.rejects(verifyTransition(pub, "nope-h", root, path.join(root, "expected/holdout/npm-h.json")), /공개 목록에 없는/);
});

test("canonicalJson: 키 순서와 공백에 무관하고 배열 순서는 유지한다", () => {
  assert.equal(canonicalJson({ b: 1, a: [2, 1], c: { y: null, x: "s" } }), '{"a":[2,1],"b":1,"c":{"x":"s","y":null}}');
});

test("입력 경로가 없으면 오류다", async () => {
  write("expected/broken/missing.json", JSON.stringify({ fixture: "missing", input: { kind: "source", ref: "fixtures/none" }, components: [], vulnerabilities: [] }));
  await assert.rejects(fixtureFileHashes(root, path.join(root, "expected/broken/missing.json")), /입력 경로가 없습니다/);
});
