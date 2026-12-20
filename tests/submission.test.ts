// 자체 보고(grade 3) 제출 경로의 처음부터 끝까지. 공개 OSS 도구 하나를 벤더처럼 다룬다: 그 도구의 공개 raw 로
// 제출 디렉토리를 만들고(CycloneDX 둘, SPDX 하나), check 와 import 를 임시 결과 디렉토리에서 돌린 뒤
// grade 3 행, 배지, 취약점 DB 날짜 표시, 그리고 같은 이름의 grade 1 행이 그대로인지 확인한다.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, copyFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Expected, Score } from "../core/schema.js";
import type { OutRow } from "../runner/rescore.js";
import { validateExpected } from "../core/validate.js";
import { parseSpdx } from "../core/spdx.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { buildSite } from "../runner/site.js";
import {
  loadSubmission, scoreSubmission, importSubmission, refreshSubmissionResults, hashSubmission, activeSubmissions,
  fixtureInputs, submissionKey, parseSubmissionRaw, roundExpecteds, validateManifest, reportCheck, MANIFEST_FILE,
} from "../runner/submission.js";
import { logger } from "../core/log.js";
import { EXPECTED_DIR, PUBLIC_RESULTS_DIR, ROOT } from "./helpers.js";
import { readdirSync } from "node:fs";

const ROUND = "2026-12";
// 회차마다 바뀌므로 현재 회차 정답(image-log4shell)의 스냅샷 날짜를 쓴다.
const FREEZE = (JSON.parse(readFileSync(path.join(EXPECTED_DIR, "image-log4shell.json"), "utf8")) as { dbSnapshot: string }).dbSnapshot;
const day = (n: number): string => new Date(Date.parse(FREEZE) + n * 86_400_000).toISOString().slice(0, 10);
const PUBLISHED = day(1);
// 실제 오늘보다 뒤면 제출이 거부되므로 동결일 당일로 둔다.
const RUN_DATE = day(0);
const LATE_DB = day(7);
const TODAY = day(2);
let tmp: string;
let expecteds: Expected[];
let pubDir: string;
let privDir: string;
const rawOf = (fx: string, tool: string): string => path.join(PUBLIC_RESULTS_DIR, "raw", `${fx}__${tool}.rawbom.json`);
const readJson = <T>(f: string): T => JSON.parse(readFileSync(f, "utf8")) as T;

/** CycloneDX raw 의 컴포넌트로 SPDX 2.3 JSON 을 만든다(루트 패키지, DESCRIBES, DEPENDS_ON 포함). */
function toSpdx(cdxFile: string): string {
  const parsed = parseCycloneDX(readJson(cdxFile));
  const pkgs = parsed.components.map((c, i) => ({
    SPDXID: `SPDXRef-Package-${i}`, name: c.name, versionInfo: c.version, licenseConcluded: "NOASSERTION",
    licenseDeclared: c.licenses.length ? c.licenses.join(" AND ") : "NOASSERTION",
    externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: c.purl }],
  }));
  return JSON.stringify({
    spdxVersion: "SPDX-2.3", SPDXID: "SPDXRef-DOCUMENT", name: "test", dataLicense: "CC0-1.0",
    packages: [{ SPDXID: "SPDXRef-ROOT", name: "project", externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: "pkg:pypi/project@1.0.0" }] }, ...pkgs],
    relationships: [
      { spdxElementId: "SPDXRef-DOCUMENT", relatedSpdxElement: "SPDXRef-ROOT", relationshipType: "DESCRIBES" },
      ...pkgs.map((p) => ({ spdxElementId: "SPDXRef-ROOT", relatedSpdxElement: p.SPDXID, relationshipType: "DEPENDS_ON" })),
    ],
  });
}

/** 제출 디렉토리를 만든다. files: [fixture, 원본 파일 또는 내용, 확장자]. */
async function makeSubmission(name: string, files: [string, { file?: string; text?: string }, string][], fields: Record<string, unknown>): Promise<string> {
  const dir = path.join(tmp, name);
  mkdirSync(path.join(dir, "raw"), { recursive: true });
  for (const [fx, src, ext] of files) {
    const dest = path.join(dir, "raw", `${fx}.${ext}`);
    if (src.file) copyFileSync(src.file, dest);
    else writeFileSync(dest, src.text!);
  }
  await hashSubmission(dir); // 틀을 만들고 raw 해시를 채운다
  const m = readJson<Record<string, unknown>>(path.join(dir, MANIFEST_FILE));
  writeFileSync(path.join(dir, MANIFEST_FILE), JSON.stringify({ ...m, ...fields }, null, 2));
  return dir;
}

const baseFields = {
  version: "9.9.9", round: ROUND, runDate: RUN_DATE, environment: "Ubuntu 24.04 x86_64", settings: "tool scan <input> -o cyclonedx-json",
  contact: "test@example.org", singleConfiguration: true, publicationConsent: true,
};

let subA: string;
let subB: string;

before(async () => {
  tmp = mkdtempSync(path.join(os.tmpdir(), "scab-submission-test-"));
  expecteds = roundExpecteds(readdirSync(EXPECTED_DIR).filter((f) => f.endsWith(".json"))
    .map((f) => validateExpected(JSON.parse(readFileSync(path.join(EXPECTED_DIR, f), "utf8")), f)), readJson<OutRow[]>(path.join(PUBLIC_RESULTS_DIR, "outputs.json")));
  pubDir = path.join(tmp, "results", "public");
  privDir = path.join(tmp, "results", "private");
  mkdirSync(pubDir, { recursive: true });
  for (const f of ["scores.json", "outputs.json", "run-info.json"]) copyFileSync(path.join(PUBLIC_RESULTS_DIR, f), path.join(pubDir, f));
  // 제출 A: syft 를 벤더처럼. CycloneDX 둘(그대로), SPDX 하나(같은 도구 출력을 SPDX 로 옮긴 것).
  subA = await makeSubmission("sub-a", [
    ["node-lock", { file: rawOf("node-lock", "syft") }, "cdx.json"],
    ["npm-nolock", { file: rawOf("npm-nolock", "syft") }, "cdx.json"],
    ["py-pinned", { text: toSpdx(rawOf("py-pinned", "syft")) }, "spdx.json"],
  ], { ...baseFields, tool: "syft", axes: ["component", "license"], inputKinds: ["source"] });
  // 제출 B: trivy 를 벤더처럼, 취약점 평가 항목 포함(취약점 DB 날짜를 동결일보다 7일 뒤로).
  subB = await makeSubmission("sub-b", [
    ["npm-vuln-pinned", { file: rawOf("npm-vuln-pinned", "trivy") }, "cdx.json"],
  ], { ...baseFields, tool: "trivy", axes: ["component", "license", "vulnerability"], inputKinds: ["image"], vulnDbDate: LATE_DB });
});

after(() => rmSync(tmp, { recursive: true, force: true }));

const ctx = (): { expecteds: Expected[]; round: string; dbSnapshot: string; today: string } => ({ expecteds, round: ROUND, dbSnapshot: FREEZE, today: TODAY });

test("SPDX 파서: purl 이 있는 패키지만, 루트는 빼고, DEPENDS_ON 으로 직접 의존성을 가린다", () => {
  const s = parseSpdx(JSON.parse(toSpdx(rawOf("node-lock", "syft"))));
  assert.ok(s.components.length > 0);
  assert.ok(!s.components.some((c) => c.purl === "pkg:pypi/project@1.0.0"), "루트 패키지가 컴포넌트로 남았다");
  assert.ok(s.components.every((c) => c.scope === "direct"));
  assert.deepEqual(parseSubmissionRaw(toSpdx(rawOf("node-lock", "syft"))).format, "spdx-json");
  assert.throws(() => parseSubmissionRaw("{\"hello\":1}"), /unrecognized format/);
});

test("check: 올바른 제출은 오류가 없고, 빠진 fixture 는 경고로 알린다", async () => {
  const sub = await loadSubmission(subA, ctx());
  assert.deepEqual(sub.problems.filter((p) => p.level === "error"), []);
  assert.equal(sub.parsed.size, 3);
  assert.equal(sub.parsed.get("py-pinned")?.format, "spdx-json");
  assert.ok(sub.problems.some((p) => p.level === "warning" && p.fixture === "java-maven"), "선언한 입력 종류에서 빠진 fixture 경고가 없다");
  const { scores } = scoreSubmission(sub, expecteds);
  assert.ok(scores.every((s) => s.grade === 3 && s.tool === submissionKey("syft")));
  // 같은 raw 를 같은 규칙으로 채점하므로 grade 1 syft 의 점수와 같다(CycloneDX 그대로 제출한 fixture).
  const g1 = readJson<Score[]>(path.join(PUBLIC_RESULTS_DIR, "scores.json"));
  for (const fx of ["node-lock", "npm-nolock"]) {
    for (const axis of ["component", "license"] as const) {
      const a = scores.find((s) => s.fixture === fx && s.axis === axis);
      const b = g1.find((s) => s.tool === "syft" && s.fixture === fx && s.axis === axis);
      assert.deepEqual(a?.metrics, b?.metrics, `${fx}/${axis}: 제출 경로와 재현 가능 경로의 점수가 다르다`);
    }
  }
  // SPDX 로 옮긴 fixture 의 컴포넌트 재현율도 같다(컴포넌트 목록이 같으므로).
  const spdx = scores.find((s) => s.fixture === "py-pinned" && s.axis === "component");
  const g1py = g1.find((s) => s.tool === "syft" && s.fixture === "py-pinned" && s.axis === "component");
  assert.equal(spdx?.metrics.recall, g1py?.metrics.recall);
});

test("check: 해시 불일치, 회차 불일치, SPDX 와 취약점 평가 항목, 마감 지남을 오류로 잡는다", async () => {
  const bad = path.join(tmp, "sub-bad");
  mkdirSync(bad, { recursive: true });
  for (const f of readdirSync(path.join(subA, "raw"))) { mkdirSync(path.join(bad, "raw"), { recursive: true }); copyFileSync(path.join(subA, "raw", f), path.join(bad, "raw", f)); }
  const m = readJson<Record<string, unknown> & { raws: { sha256: string }[] }>(path.join(subA, MANIFEST_FILE));
  m.raws[0]!.sha256 = "0".repeat(64);
  writeFileSync(path.join(bad, MANIFEST_FILE), JSON.stringify({ ...m, round: "2026-10", axes: ["component", "vulnerability"], vulnDbDate: RUN_DATE, singleConfiguration: false }));
  const msgs = (await loadSubmission(bad, { ...ctx(), submissionsClosed: "2027-01-31", today: "2027-02-01" })).problems.filter((p) => p.level === "error").map((p) => p.message).join("\n");
  assert.match(msgs, /sha256 mismatch/);
  assert.match(msgs, /not the current round/);
  assert.match(msgs, /SPDX, which carries no vulnerabilities/);
  assert.match(msgs, /singleConfiguration must be true/);
  assert.match(msgs, /closed on/);
});

test("제출은 다음 회차 측정을 시작한 날 마감하고, 그 날짜가 없으면 계속 받는다", async () => {
  const late = async (today: string, submissionsClosed?: string): Promise<boolean> =>
    (await loadSubmission(subA, { ...ctx(), submissionsClosed, today })).problems.some((p) => p.level === "error" && /closed on/.test(p.message));
  assert.equal(await late(day(99), day(100)), false);
  assert.equal(await late(day(100), day(100)), true);
  assert.equal(await late(day(200)), false);
});

test("import: grade 3 행이 들어가고, 같은 이름의 grade 1 행은 바뀌지 않으며, 비공개 가져오기는 공개되지 않는다", async () => {
  const before0 = readJson<Score[]>(path.join(pubDir, "scores.json"));
  const g1Before = before0.filter((s) => s.tool === "syft" || s.tool === "trivy");
  await importSubmission(subA, ctx(), { resultsDir: pubDir, now: new Date(`${TODAY}T01:00:00Z`) });
  await importSubmission(subB, ctx(), { resultsDir: privDir, now: new Date(`${TODAY}T01:00:00Z`) });
  const r = await refreshSubmissionResults({ publicDir: pubDir, privateDir: privDir }, expecteds, new Set());
  assert.ok(r.submissions.some((s) => s.key === "syft@self-reported" && s.public));
  assert.ok(r.submissions.some((s) => s.key === "trivy@self-reported" && !s.public));

  const pub = readJson<Score[]>(path.join(pubDir, "scores.json"));
  const all = readJson<Score[]>(path.join(privDir, "scores.json"));
  assert.deepEqual(pub.filter((s) => s.tool === "syft" || s.tool === "trivy"), g1Before, "grade 1 행이 바뀌었다");
  assert.equal(pub.filter((s) => s.grade === 1).length, before0.filter((s) => s.grade === 1).length, "grade 1 행 수가 바뀌었다");
  const a = pub.filter((s) => s.tool === "syft@self-reported");
  assert.ok(a.length > 0 && a.every((s) => s.grade === 3));
  assert.ok(!pub.some((s) => s.tool === "trivy@self-reported"), "비공개로 가져온 제출이 공개 결과에 있다");
  assert.ok(all.some((s) => s.tool === "trivy@self-reported" && s.axis === "vulnerability"));
  // 제출하지 않은 같은 종류의 fixture 는 0 점과 입력 미지원 표시.
  const outs = readJson<OutRow[]>(path.join(pubDir, "outputs.json"));
  const miss = outs.find((o) => o.tool === "syft@self-reported" && o.fixture === "java-maven");
  assert.match(miss?.error ?? "", /input unsupported/);
  assert.equal(pub.find((s) => s.tool === "syft@self-reported" && s.fixture === "java-maven" && s.axis === "component")?.metrics.recall ?? pub.find((s) => s.tool === "syft@self-reported" && s.fixture === "java-maven" && s.axis === "component")?.metrics.f1, 0);
});

test("재제출: 같은 회차의 나중 제출이 앞 제출을 대신하고, 앞 제출은 이력으로 남는다", async () => {
  const m = readJson<Record<string, unknown>>(path.join(subA, MANIFEST_FILE));
  writeFileSync(path.join(subA, MANIFEST_FILE), JSON.stringify({ ...m, version: "9.9.10" }, null, 2));
  await importSubmission(subA, ctx(), { resultsDir: pubDir, now: new Date(`${TODAY}T02:00:00Z`) });
  const act = await activeSubmissions(pubDir);
  assert.equal(act.length, 1);
  assert.equal(act[0]!.history, 2);
  await refreshSubmissionResults({ publicDir: pubDir, privateDir: privDir }, expecteds, new Set());
  const pub = readJson<Score[]>(path.join(pubDir, "scores.json"));
  assert.ok(pub.filter((s) => s.tool === "syft@self-reported").every((s) => s.toolVersion === "9.9.10"));
});

test("사이트: 자체 보고 구간에 배지, 실행일, 취약점 DB 날짜 차이가 나오고 본 표에는 섞이지 않는다", async () => {
  const outPub = path.join(tmp, "site-pub");
  const outPriv = path.join(tmp, "site-priv");
  await buildSite(false, outPub, undefined, { publicDir: pubDir, privateDir: privDir });
  await buildSite(true, outPriv, undefined, { publicDir: pubDir, privateDir: privDir });
  const pubHtml = readFileSync(path.join(outPub, "index.html"), "utf8");
  const privHtml = readFileSync(path.join(outPriv, "index.html"), "utf8");
  const koHtml = readFileSync(path.join(outPub, "ko", "index.html"), "utf8");
  assert.match(pubHtml, /<section id="self-reported">/);
  assert.match(pubHtml, /badge g3">Vendor self-reported, not independently reproduced/);
  assert.match(koHtml, /벤더 자체 보고, 독립 재현 안 됨/);
  assert.match(pubHtml, new RegExp(`<dt>Run date</dt><dd>${RUN_DATE}</dd>`));
  assert.ok(!pubHtml.includes("trivy@self-reported") && !/id="self-trivy"/.test(pubHtml), "비공개 제출이 공개 사이트에 있다");
  assert.match(privHtml, /id="self-trivy"/);
  assert.match(privHtml, new RegExp(`${LATE_DB}, 7 days after the fixture snapshot ${FREEZE}`));
  // 본 표(카테고리 개요)의 도구 행에는 제출 키가 없다.
  const glance = pubHtml.split('<section id="self-reported">')[0]!;
  assert.ok(!glance.includes("@self-reported"), "제출 행이 재현 가능 등급 표에 섞였다");
});

test("check: UTC 날짜보다 하루 앞선 지역 날짜는 통과하고, 그보다 뒤는 미래로 거절한다", () => {
  const manifest = {
    schema: 1, tool: "example-scanner", version: "1.0.0", round: ROUND, runDate: "2026-12-20",
    environment: "Ubuntu 24.04 x86_64", settings: "scan", singleConfiguration: true, axes: ["component"],
    inputKinds: ["source"], contact: "test@example.org", publicationConsent: true,
    raws: [{ fixture: "java-maven", file: "raw/java-maven.json", sha256: "a".repeat(64) }],
  };
  // UTC 2026-12-19 23:54 이면 today 는 2026-12-19 이고, 한국 등에서는 이미 2026-12-20 이다.
  const utcEvening = { expecteds, round: ROUND, dbSnapshot: FREEZE, today: "2026-12-19" };
  assert.deepEqual(validateManifest(manifest, utcEvening).filter((p) => p.level === "error" && /runDate/.test(p.message)), []);
  const later = validateManifest({ ...manifest, runDate: "2026-12-21" }, utcEvening).filter((p) => p.level === "error").map((p) => p.message).join("\n");
  assert.match(later, /runDate 2026-12-21 is in the future/);
});

test("hash: 새 틀은 singleConfiguration 과 publicationConsent 를 false 로 두고, check 는 확인할 내용과 true 로 바꾸라고 안내한다", async () => {
  const dir = path.join(tmp, "hash-empty");
  mkdirSync(path.join(dir, "raw"), { recursive: true });
  const hashed = await hashSubmission(dir);
  assert.equal(hashed.created, true);
  assert.equal(hashed.manifest.singleConfiguration, false);
  assert.equal(hashed.manifest.publicationConsent, false);
  const filled = {
    ...hashed.manifest, tool: "example-scanner", version: "1.0.0", round: ROUND, runDate: RUN_DATE,
    environment: "Ubuntu 24.04 x86_64", settings: "scan", contact: "test@example.org",
    raws: [{ fixture: "java-maven", file: "raw/java-maven.json", sha256: "a".repeat(64) }],
  };
  const msgs = validateManifest(filled, ctx()).filter((p) => p.level === "error").map((p) => p.message).join("\n");
  assert.match(msgs, /singleConfiguration must be true: confirm you used one configuration/);
  assert.match(msgs, /set singleConfiguration to true/);
  assert.match(msgs, /publicationConsent must be true: confirm that the scores, manifest and raw outputs may be published/);
  assert.match(msgs, /set publicationConsent to true/);
});

test("check: 경고만 있고 통과하면 빠진 fixture 가 0 점으로 게시된다고 알린다", async () => {
  const sub = await loadSubmission(subA, ctx());
  const missing = sub.problems.filter((p) => p.level === "warning" && p.fixture).length;
  assert.ok(missing > 0);
  const chunks: string[] = [];
  const info = logger.info, warn = logger.warn, error = logger.error;
  logger.info = (msg) => { chunks.push(msg); };
  logger.warn = (msg) => { chunks.push(msg); };
  logger.error = (msg) => { chunks.push(msg); };
  try {
    reportCheck(sub, scoreSubmission(sub, expecteds));
  } finally {
    logger.info = info;
    logger.warn = warn;
    logger.error = error;
  }
  const note = missing === 1 ? "1 missing fixture will be published as 0." : `${missing} missing fixtures will be published as 0.`;
  assert.match(chunks.join("\n"), new RegExp(`OK: \\d+ warnings\\. Ready to submit\\. ${note.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
});

test("입력 목록: 모든 공개 fixture 를 담고, 저장소 안 입력은 sha256, 원격 소스는 커밋과 압축 해시, 이미지는 sha256 해시를 적는다", async () => {
  const m = await fixtureInputs(ROOT, expecteds, { round: ROUND, dbSnapshot: FREEZE, published: PUBLISHED });
  assert.equal(m.fixtures.length, expecteds.length);
  assert.equal(m.published, PUBLISHED);
  assert.equal(m.submissionsClosed, undefined);
  for (const f of m.fixtures) {
    const i = f.input;
    if (i.type === "git") assert.match(i.commit + i.archiveSha256, /^[0-9a-f]{40}[0-9a-f]{64}$/);
    else if (i.type === "image") assert.match(i.sha256 ?? "", /^[0-9a-f]{64}$/, `${f.fixture}: 이미지 참조가 sha256 해시로 고정돼 있지 않다`);
    else assert.match(i.sha256, /^[0-9a-f]{64}$/);
  }
  assert.equal(m.fixtures.find((f) => f.fixture === "binary-go")?.input.type, "file");
});
