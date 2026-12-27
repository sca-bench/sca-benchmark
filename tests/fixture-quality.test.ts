// fixture 수용 기준의 기계 점검(docs/fixture-quality-plan.md 1단계). 사람이 기억해야 했던 점검을 옮긴다.
// - fixture 와 정답의 1:1 대응
// - lockfile 없는 fixture 에 lockfile, 설치 산출물이 섞이지 않았는지(npm-nolock 잔여물 사고)
// - 컨테이너에서 실행되는 스크립트가 LF 인지(CRLF gradlew 로 빈 SBOM 이 조용히 채점된 사고)
// - 수용 기준 기록(purpose, lockfile, derivation, review)이 있는지
// - 취약점 정답의 dbSnapshot 이 현재 회차 스냅샷과 같은지
// - docs/fixtures.md(영어), docs/fixtures.ko.md(한국어) 표가 실제 fixture 목록과 같은지
// 기존 fixture 중 아직 기준을 채우지 못한 것은 tests/fixture-quality-exceptions.json 에 두고,
// 그 목록은 줄어들기만 하게 한다(기준을 채운 fixture 가 목록에 남아 있으면 실패).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { validateExpected } from "../core/validate.js";
import type { Expected } from "../core/schema.js";
import { EXPECTED_DIR, NEXT_EXPECTED_DIR, PUBLIC_RESULTS_DIR, ROOT, expectedFiles } from "./helpers.js";
import { NEXT_SEGMENT } from "../runner/next-round.js";
import { sourceCacheRoot } from "../runner/fetch-source.js";

const FIXTURES_DIR = path.join(ROOT, "fixtures");
const EXCEPTIONS = JSON.parse(readFileSync(path.join(ROOT, "tests", "fixture-quality-exceptions.json"), "utf8")) as {
  acceptance: string[];
  dbSnapshot: string[];
};

function load(dir: string): Expected[] {
  return expectedFiles([dir]).map((f) => validateExpected(JSON.parse(readFileSync(f, "utf8")), f));
}
// ALL 은 리더보드와 공개 문서가 세는 fixture 다. 다음 회차 fixture 는 파일 점검만 함께 받는다(EVERY).
const ALL = load(EXPECTED_DIR);
const EVERY = [...ALL, ...load(NEXT_EXPECTED_DIR)];

function gitFiles(rel: string, others = false): string[] {
  const args = others ? ["ls-files", "--others", "--exclude-standard", "--", rel] : ["ls-files", "--", rel];
  return execFileSync("git", args, { cwd: ROOT, encoding: "utf8" }).split("\n").filter(Boolean);
}

/** 입력을 저장소 안 디렉토리로 갖는 fixture 의 경로(이미지 참조 등은 undefined). */
function localDir(e: Expected): string | undefined {
  const p = path.join(ROOT, e.input.ref);
  return e.input.ref.startsWith("fixtures/") && existsSync(p) && statSync(p).isDirectory() ? p : undefined;
}

const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|Pipfile\.lock|uv\.lock|pdm\.lock|Gemfile\.lock|composer\.lock|Cargo\.lock|gradle\.lockfile|[^/]+\.lockfile|packages\.lock\.json|conan\.lock|vcpkg-lock\.json)$/;
/** 요구 사항 줄이 모두 name==version 인 requirements*.txt(pip freeze 형식)는 lockfile 역할을 한다. */
function isPinnedRequirements(rel: string): boolean {
  if (!/(^|\/)requirements[^/]*\.txt$/.test(rel)) return false;
  const reqs = readFileSync(path.join(ROOT, rel), "utf8").split("\n").map((l) => l.replace(/#.*/, "").trim()).filter(Boolean);
  return reqs.length > 0 && reqs.every((l) => /^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?==[^\s;=<>!~]+(\s*;.*)?$/.test(l));
}
const INSTALL_DIRS = ["node_modules", ".venv", "vendor", ".gradle", "build", "target"];

test("실행 파일과 gradlew 에 실행 권한이 있다", () => {
  // trivy 와 OSV-SCALIBR 는 실행 권한이 없는 바이너리를 읽지 않는다. 2026-12-16 첫 측정에서 공개 동기화가 권한을
  // 빠뜨려 Go 바이너리 fixture 3개가 조용히 빈 결과가 됐다.
  const MAGIC = new Set(["7f454c46", "cffaedfe", "cefaedfe", "cafebabe"]);
  for (const rel of gitFiles("fixtures")) {
    const p = path.join(ROOT, rel);
    if (!existsSync(p) || !statSync(p).isFile() || /\.(class|jar)$/.test(rel)) continue;
    if (path.basename(rel) !== "gradlew" && !MAGIC.has(readFileSync(p).subarray(0, 4).toString("hex"))) continue;
    assert.ok(statSync(p).mode & 0o100, `${rel}: 실행 권한이 없다`);
  }
});

test("정답과 fixture 디렉토리가 1:1 로 짝을 이룬다", () => {
  assert.equal(new Set(EVERY.map((e) => e.fixture)).size, EVERY.length, "expected/ 와 expected/next/ 에 같은 이름의 fixture 가 있다");
  for (const e of EVERY) {
    if (e.input.ref.startsWith("fixtures/")) {
      assert.ok(existsSync(path.join(ROOT, e.input.ref)), `${e.fixture}: input.ref(${e.input.ref})가 없다`);
    }
  }
  // fixtures/next/ 는 expected/next/ 와, 그 밖의 fixtures/ 는 expected/ 와 짝이다.
  for (const [sub, list] of [["", ALL], [NEXT_SEGMENT, EVERY.filter((e) => !ALL.includes(e))]] as const) {
    const base = path.join(FIXTURES_DIR, sub);
    if (!existsSync(base)) continue;
    const names = new Set(list.map((e) => e.fixture));
    for (const d of readdirSync(base, { withFileTypes: true }).filter((d) => d.isDirectory() && d.name !== "holdout" && !(sub === "" && d.name === NEXT_SEGMENT))) {
      assert.ok(names.has(d.name), `fixtures/${sub ? `${sub}/` : ""}${d.name} 에 대응하는 정답이 없다`);
    }
    for (const e of list.filter((x) => x.input.ref.startsWith("fixtures/"))) assert.ok(`${e.input.ref}/`.startsWith(`${path.posix.join("fixtures", sub, e.fixture)}/`), `${e.fixture}: input.ref 가 자기 폴더가 아니다`);
  }
});

// 원격 소스 fixture(input.git)는 코드가 저장소 밖에 있어 아래 두 점검 대신 별도 점검을 받는다.
const LOCAL = EVERY.filter((x) => !x.input.git);
const REMOTE = EVERY.filter((x) => x.input.git);

test("lockfile 이 없어야 하는 fixture 에 lockfile 과 설치 산출물이 없다", () => {
  for (const e of LOCAL.filter((x) => x.lockfile === "absent")) {
    const dir = localDir(e);
    assert.ok(dir, `${e.fixture}: lockfile=absent 인데 저장소 안 입력 디렉토리가 아니다`);
    const rel = path.relative(ROOT, dir!);
    const files = [...gitFiles(rel), ...gitFiles(rel, true)];
    const locks = files.filter((f) => LOCKFILE.test(f));
    assert.deepEqual(locks, [], `${e.fixture}: lockfile 이 섞여 있다(도구 잔여물이거나 잘못 커밋된 파일)`);
    // gitignore 된 설치 산출물(node_modules 등)도 디스크에 남아 있으면 다음 도구의 결과를 오염시킨다.
    for (const d of INSTALL_DIRS) {
      assert.ok(!existsSync(path.join(dir!, d)), `${e.fixture}: 설치 산출물 ${d}/ 가 남아 있다`);
    }
  }
});

test("lockfile 이 있어야 하는 fixture 는 실제로 lockfile 을 커밋했다", () => {
  for (const e of LOCAL.filter((x) => x.lockfile === "present")) {
    const dir = localDir(e);
    assert.ok(dir, `${e.fixture}: lockfile=present 인데 저장소 안 입력 디렉토리가 아니다`);
    const files = gitFiles(path.relative(ROOT, dir!));
    assert.ok(files.some((f) => LOCKFILE.test(f) || /(^|\/)go\.sum$/.test(f) || isPinnedRequirements(f)), `${e.fixture}: lockfile=present 인데 커밋된 lockfile 이 없다`);
  }
});

test("원격 소스 fixture 는 출처 README 에 저장소와 커밋을 적고, 재도출 스크립트가 있다", () => {
  for (const e of REMOTE) {
    const g = e.input.git!;
    const rel = `fixtures/${e.fixture}`;
    // README 외 파일이 없는지는 tests/public-leak.test.ts 가 본다(공개본에 제3자 코드를 싣지 않는다).
    const readme = readFileSync(path.join(ROOT, rel, "README.md"), "utf8");
    assert.ok(readme.includes(g.url) && readme.includes(g.commit), `${e.fixture}: README 에 저장소 주소와 커밋(${g.commit})을 적는다`);
    assert.ok(e.derivation?.script && existsSync(path.join(ROOT, e.derivation.script)), `${e.fixture}: 원격 소스 fixture 는 재도출 스크립트가 있어야 한다`);
    assert.ok(e.lockfile === "present" || e.lockfile === "absent", `${e.fixture}: lockfile 은 원 저장소 상태(present 또는 absent)로 적는다`);
  }
});

test("받아 둔 원격 소스가 있으면 lockfile 기록이 실제 소스와 맞는다", () => {
  // CI 는 네트워크로 소스를 받지 않으므로 캐시에 있는 것만 본다(로컬에서 run 이나 fixture-path 를 한 뒤).
  for (const e of REMOTE) {
    const g = e.input.git!;
    const src = path.join(sourceCacheRoot(), `${e.fixture}@${g.commit.slice(0, 12)}`, "src", g.subdir ?? "");
    if (!existsSync(src)) continue;
    const top = readdirSync(src);
    const hasLock = top.some((f) => LOCKFILE.test(f) || f === "go.sum");
    assert.equal(hasLock, e.lockfile === "present", `${e.fixture}: lockfile=${e.lockfile} 인데 받은 소스의 최상위 lockfile 유무가 다르다`);
  }
});

test("fixture 의 셸 스크립트와 gradlew 는 LF 다", () => {
  for (const f of gitFiles("fixtures")) {
    if (!/(^|\/)(gradlew|[^/]+\.sh)$/.test(f)) continue;
    const buf = readFileSync(path.join(ROOT, f));
    assert.ok(!buf.includes(0x0d), `${f}: CRLF 가 들어 있다(컨테이너 안에서 bad interpreter 로 실행 실패)`);
  }
});

test("수용 기준 기록(purpose, lockfile, derivation, review)이 있다(예외 목록 제외)", () => {
  const missing = (e: Expected): string[] =>
    (["purpose", "lockfile", "derivation", "review"] as const).filter((k) => e[k] === undefined);
  const names = new Set(ALL.map((e) => e.fixture));
  for (const n of EXCEPTIONS.acceptance) assert.ok(names.has(n), `예외 목록의 ${n} 은 없는 fixture 다`);
  for (const e of EVERY) {
    const m = missing(e);
    if (EXCEPTIONS.acceptance.includes(e.fixture)) {
      assert.ok(m.length > 0, `${e.fixture}: 기준을 모두 채웠으니 예외 목록에서 빼야 한다`);
    } else {
      assert.deepEqual(m, [], `${e.fixture}: 수용 기준 기록이 빠졌다`);
    }
  }
});

test("derivation.script 가 가리키는 재도출 스크립트가 있다", () => {
  for (const e of EVERY) {
    const s = e.derivation?.script;
    if (!s) continue;
    assert.ok(existsSync(path.join(ROOT, s)), `${e.fixture}: derivation.script(${s})가 없다`);
    assert.ok(!s.startsWith("fixtures/"), `${e.fixture}: 재도출 스크립트를 fixture 안에 두면 스캔 입력에 섞인다`);
  }
});

test("취약점 정답의 dbSnapshot 은 현재 회차 스냅샷과 같다(예외 목록 제외)", () => {
  const runInfo = JSON.parse(readFileSync(path.join(PUBLIC_RESULTS_DIR, "run-info.json"), "utf8")) as { dbSnapshot?: string };
  assert.ok(runInfo.dbSnapshot, "results/public/run-info.json 에 dbSnapshot 이 없다");
  for (const e of ALL.filter((x) => x.vulnerabilities.length > 0)) {
    const ok = e.dbSnapshot === runInfo.dbSnapshot;
    if (EXCEPTIONS.dbSnapshot.includes(e.fixture)) {
      assert.ok(!ok, `${e.fixture}: 스냅샷이 맞았으니 dbSnapshot 예외 목록에서 빼야 한다`);
    } else {
      assert.equal(e.dbSnapshot, runInfo.dbSnapshot, `${e.fixture}: 정답의 dbSnapshot 이 회차 스냅샷과 다르다(재검증 필요)`);
    }
  }
});

test("docs/fixtures.md(영어)와 docs/fixtures.ko.md(한국어) 표의 fixture 목록이 실제 목록과 같다", () => {
  for (const [file, heading] of [["fixtures.md", "## Current fixtures"], ["fixtures.ko.md", "## 현재 fixture"]] as const) {
    const md = readFileSync(path.join(ROOT, "docs", file), "utf8");
    const start = md.indexOf(heading);
    assert.ok(start >= 0, `${file}: "${heading}" 절이 없다`);
    const end = md.indexOf("\n## ", start + 1);
    const section = md.slice(start, end < 0 ? undefined : end);
    const listed = new Set<string>();
    for (const line of section.split("\n")) {
      const m = /^\| ([a-z0-9][a-z0-9, -]*?) \|/.exec(line);
      if (!m || m[1] === "fixture") continue;
      for (const n of m[1]!.split(",")) listed.add(n.trim());
    }
    const actual = new Set(ALL.map((e) => e.fixture));
    assert.deepEqual([...listed].filter((n) => !actual.has(n)).sort(), [], `${file}: 문서에만 있는 fixture`);
    assert.deepEqual([...actual].filter((n) => !listed.has(n)).sort(), [], `${file}: 문서에 빠진 fixture`);
  }
});
