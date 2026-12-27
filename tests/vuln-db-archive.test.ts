// 취약점 DB 보관 묶음과 복원, refresh 의 해시 기록. 작은 가짜 자료만 쓰고 네트워크를 쓰지 않는다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { readZip, storedEntry, writeZip } from "../core/zip.js";
import {
  DATA_PATHS, assertBundlePaths, assertGoVulndb, buildBundles, ccByRecords, filterOsvZip, loadArchiveList, openBundle, restoreRound, sha256, trivyMetadataHash,
  type RestoreDeps, type RoundArchive,
} from "../runner/vuln-db-archive.js";
import { bomlensFreezeEnv, downloadTrivyDb, recordFileHashes } from "../adapters/vulndb.js";
import { missingDebianDb } from "../adapters/osv.js";
import { ROOT } from "./helpers.js";

const noNetwork: RestoreDeps = {
  download: async (url) => { throw new Error(`네트워크를 쓰면 안 된다: ${url}`); },
  has: async () => false,
  exec: async (cmd) => { throw new Error(`실행하면 안 된다: ${cmd}`); },
};

const goZip = writeZip([storedEntry("ID/GO-2026-1.json", Buffer.from('{"id":"GO-2026-1"}')), storedEntry("index/db.json", Buffer.from("{}"))]);

const record = (id: string, source: string) => storedEntry(`${id}.json`, Buffer.from(JSON.stringify({ id, affected: [{ database_specific: { source } }] })));
const reviewed = record("GHSA-aaaa-bbbb-cccc", "https://github.com/github/advisory-database/blob/main/a.json");
const unreviewed = record("DRUPAL-CORE-2018-001", "https://github.com/DrupalSecurityTeam/drupal-advisory-database/a.json");

function setup(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "scab-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const snapshot = path.join(dir, "snapshot");
  for (const rel of DATA_PATHS) {
    mkdirSync(path.dirname(path.join(snapshot, rel)), { recursive: true });
    writeFileSync(path.join(snapshot, rel), rel.startsWith("osv/") ? writeZip([reviewed, unreviewed]) : goZip);
  }
  writeFileSync(path.join(snapshot, "snapshot.json"), JSON.stringify({ date: "2026-01-02" }));
  return { dir, out: path.join(dir, "out"), snapshot, target: path.join(dir, "target") };
}

const archiveOf = (bundles: { file: string; sha256: string }[], extra: Partial<RoundArchive> = {}): Record<string, RoundArchive> => ({
  "2026-01": { dbSnapshot: "2026-01-02", bundles: bundles.map((b) => ({ file: b.file, sha256: b.sha256, url: "" })), unavailable: [{ db: "dc", tools: ["dependency-check"], reason: "r" }], ...extra },
});

test("묶음은 다시 만들어도 같고, 확인하지 않은 출처는 빠지며, 복원된다", async (t) => {
  const { dir, out, snapshot, target } = setup(t);
  const first = await buildBundles(snapshot, out, "2026-01");
  const second = await buildBundles(snapshot, path.join(dir, "again"), "2026-01");
  assert.deepEqual(second.bundles, first.bundles);
  assert.equal(first.bundles.length, 2);
  assert.equal(first.excluded.length, DATA_PATHS.length - 1);
  assert.ok(!DATA_PATHS.some((p) => p.includes("Debian")));

  const report = await restoreRound(archiveOf(first.bundles), "2026-01", target, { from: out }, noNetwork);
  assert.deepEqual(report.missing.map((m) => m.db), ["dc"]);
  const restored = readZip(readFileSync(path.join(target, "osv/osv-scalibr/npm/all.zip")));
  assert.deepEqual(restored.map((e) => e.name), ["GHSA-aaaa-bbbb-cccc.json"]);
  assert.equal(JSON.parse(readFileSync(path.join(target, "snapshot.json"), "utf8")).date, "2026-01-02");
});

test("확인한 접두사라도 원 주소가 다르면 빠진다", () => {
  const result = filterOsvZip(writeZip([record("MAL-2026-1", "https://example.org/other/x.json")]));
  assert.equal(result.excluded.length, 1);
});

test("해시가 다르면 그 DB 는 실패하고 놓지 않으며, 나머지는 계속한다", async (t) => {
  const { out, snapshot, target } = setup(t);
  const { bundles } = await buildBundles(snapshot, out, "2026-01");
  writeFileSync(path.join(out, bundles[0]!.file), "tampered");
  const report = await restoreRound(archiveOf(bundles), "2026-01", target, { from: out }, noNetwork);
  assert.match(report.failed[0]!.reason, /hash mismatch/);
  assert.deepEqual(report.restored, []);
  assert.ok(!existsSync(path.join(target, "osv")));
  assert.equal(JSON.parse(readFileSync(path.join(target, "snapshot.json"), "utf8")).tools.osv.loaded, false);
});

test("주소가 비어 있고 --from 이 없으면 --from 을 안내한다", async (t) => {
  const { out, snapshot, target } = setup(t);
  const { bundles } = await buildBundles(snapshot, out, "2026-01");
  const report = await restoreRound(archiveOf(bundles), "2026-01", target, {}, noNetwork);
  assert.match(report.failed[0]!.reason, /--from/);
});

test("다른 DB 는 묶음에 담을 수도 복원할 수도 없다", () => {
  assert.throws(() => assertBundlePaths(["grype/6/vulnerability.db"]), /담을 수 없는/);
  for (const name of ["grype/6/vulnerability.db", "trivy/db/trivy.db", "dc/odc.mv.db"]) {
    assert.throws(() => openBundle(writeZip([storedEntry(name, Buffer.from("x"))])), /unexpected entry/);
  }
});

test("경로를 벗어나는 항목은 거부한다", () => {
  for (const name of ["../evil", "osv/../../evil", "/etc/passwd", "osv\\..\\evil"]) {
    assert.throws(() => openBundle(writeZip([storedEntry(name, Buffer.from("x"))])), /unexpected entry/);
  }
});

test("내용이 다른 파일이 이미 있으면 덮어쓰지 않는다", async (t) => {
  const { out, snapshot, target } = setup(t);
  const { bundles } = await buildBundles(snapshot, out, "2026-01");
  mkdirSync(path.join(target, "go-vulndb"), { recursive: true });
  writeFileSync(path.join(target, "go-vulndb/vulndb.zip"), "mine");
  const report = await restoreRound(archiveOf(bundles), "2026-01", target, { from: out }, noNetwork);
  assert.match(report.failed[0]!.reason, /already exists/);
  assert.equal(readFileSync(path.join(target, "go-vulndb/vulndb.zip"), "utf8"), "mine");
});

test("zip 은 항목이 65,535개를 넘어도 읽고 쓴다", () => {
  const entries = Array.from({ length: 70_000 }, (_, i) => storedEntry(`${i}`, Buffer.alloc(0)));
  assert.equal(readZip(writeZip(entries)).length, 70_000);
});

const META = JSON.stringify({ Version: 2, UpdatedAt: "u", NextUpdate: "n", DownloadedAt: "a" });
const trivySpec = () => ({
  db: { ref: "example/db@sha256:1", path: "trivy/db/trivy.db", sha256: sha256("db"), metadataSha256: trivyMetadataHash(META) },
  javaDb: { ref: "example/java@sha256:2", path: "trivy/java-db/trivy-java.db", sha256: sha256("java"), metadataSha256: trivyMetadataHash(META) },
});
/** 받을 때마다 DownloadedAt 이 달라지는 trivy 대역 */
const fakeTrivy = (content: (java: boolean) => string, meta = META.replace('"a"', '"later"'), calls: string[] = []): RestoreDeps => ({
  ...noNetwork,
  has: async () => true,
  exec: async (cmd, args) => {
    calls.push(cmd);
    const java = args.includes("--download-java-db-only");
    const d = path.join(args[args.indexOf("--cache-dir") + 1]!, java ? "java-db" : "db");
    mkdirSync(d, { recursive: true });
    writeFileSync(path.join(d, java ? "trivy-java.db" : "trivy.db"), content(java));
    writeFileSync(path.join(d, "metadata.json"), meta);
  },
});

test("trivy DB 는 해시로 받아 DB 와 metadata.json 을 대조하고, 끊긴 뒤 다시 실행하면 이어진다", async (t) => {
  const { out, snapshot, target } = setup(t);
  const { bundles } = await buildBundles(snapshot, out, "2026-01");
  const list = archiveOf(bundles, { trivy: trivySpec() });
  const good = (java: boolean) => (java ? "java" : "db");
  const restore = (deps: RestoreDeps) => restoreRound(list, "2026-01", target, { from: out }, deps);
  const loaded = () => JSON.parse(readFileSync(path.join(target, "snapshot.json"), "utf8")).tools.trivy.loaded;

  assert.match((await restore(fakeTrivy(() => "other"))).failed[0]!.reason, /hash mismatch/);
  assert.match((await restore(fakeTrivy(good, META.replace('"u"', '"x"')))).failed[0]!.reason, /metadata\.json/);
  assert.equal(loaded(), false);
  // 복사 중에 끊기면 임시 이름의 파일만 남는다. 다시 실행하면 그 파일을 덮고 끝낸다.
  mkdirSync(path.join(target, "trivy/db"), { recursive: true });
  writeFileSync(path.join(target, "trivy/db/trivy.db.partial"), "half");
  const report = await restore(fakeTrivy(good));
  assert.ok(report.restored.some((r) => r.db === "trivy") && !report.failed.length);
  assert.equal(readFileSync(path.join(target, "trivy/java-db/trivy-java.db"), "utf8"), "java");
  assert.ok(!existsSync(path.join(target, "trivy/db/trivy.db.partial")));
  assert.equal(loaded(), true);
  // 이미 놓인 것은 다시 받지 않는다. 바뀐 metadata.json 은 실패다.
  const calls: string[] = [];
  await restore(fakeTrivy(good, META, calls));
  assert.deepEqual(calls, []);
  writeFileSync(path.join(target, "trivy/db/metadata.json"), "{}");
  assert.match((await restore(fakeTrivy(good))).failed[0]!.reason, /different file/);
});

test("Debian 파일은 묶음에 없고, 원본을 --from 에 두면 해시를 대조해 놓는다", async (t) => {
  const { dir, out, snapshot, target } = setup(t);
  const { bundles } = await buildBundles(snapshot, out, "2026-01");
  const rel = "osv/osv-scalibr/Debian/all.zip";
  const list = archiveOf(bundles, { withheld: [{ db: "osv-debian", path: rel, sha256: sha256("debian"), tools: ["osv-scanner"], fixtures: ["image-debian-backport"], reason: "r" }] });
  const snap = () => JSON.parse(readFileSync(path.join(target, "snapshot.json"), "utf8"));
  const first = await restoreRound(list, "2026-01", target, { from: out }, noNetwork);
  assert.match(first.missing.find((m) => m.db === "osv-debian")!.reason, /image-debian-backport/);
  assert.deepEqual(snap().withheld, [rel]);
  mkdirSync(path.join(out, path.dirname(rel)), { recursive: true });
  writeFileSync(path.join(out, rel), "wrong");
  assert.match((await restoreRound(list, "2026-01", target, { from: out }, noNetwork)).failed[0]!.reason, /hash mismatch/);
  assert.ok(!existsSync(path.join(target, rel)));
  writeFileSync(path.join(out, rel), "debian");
  const second = await restoreRound(list, "2026-01", target, { from: out }, noNetwork);
  assert.ok(second.restored.some((r) => r.db === "osv-debian"));
  assert.deepEqual(snap().withheld, []);
  // refresh 가 만든 원래 snapshot.json 은 덮어쓰지 않는다.
  const original = path.join(dir, "frozen");
  mkdirSync(original);
  writeFileSync(path.join(original, "snapshot.json"), '{"date":"2026-01-02"}');
  await restoreRound(list, "2026-01", original, { from: out }, noNetwork);
  assert.equal(readFileSync(path.join(original, "snapshot.json"), "utf8"), '{"date":"2026-01-02"}');
});

test("묶음에 필수 파일이 빠져 있으면 성공으로 적지 않는다", async (t) => {
  const { out, snapshot, target } = setup(t);
  const { bundles } = await buildBundles(snapshot, out, "2026-01");
  const report = await restoreRound(archiveOf(bundles.slice(0, 1)), "2026-01", target, { from: out }, noNetwork);
  assert.match(report.failed[0]!.reason, /lack required files.*Alpine/);
  assert.ok(!report.restored.length && !existsSync(path.join(target, "osv")));
});

test("출처가 비었거나 일부 빠진 항목은 담지 않는다", () => {
  const src = { database_specific: { source: "https://github.com/github/advisory-database/a.json" } };
  const entry = (affected: unknown[] | undefined) => storedEntry("a.json", Buffer.from(JSON.stringify({ id: "GHSA-aaaa-bbbb-cccc", affected })));
  for (const affected of [undefined, [], [{}], [src, {}]]) assert.equal(filterOsvZip(writeZip([entry(affected)])).excluded.length, 1);
  assert.equal(filterOsvZip(writeZip([entry([src, src])])).excluded.length, 0);
});

test("go-vulndb 는 식별자를 확인하고, 동결 때의 해시와 다르면 만들지 않는다", async (t) => {
  const { out, snapshot } = setup(t);
  assert.throws(() => assertGoVulndb(writeZip([storedEntry("ID/CVE-2026-1.json", Buffer.from("{}"))])), /식별자/);
  assert.throws(() => assertGoVulndb(writeZip([storedEntry("ID/GO-2026-1.json", Buffer.from('{"id":"GO-2026-2"}'))])), /식별자/);
  writeFileSync(path.join(snapshot, "FILES.sha256"), `${sha256("other")}  go-vulndb/vulndb.zip\n`);
  await assert.rejects(buildBundles(snapshot, out, "2026-01"), /동결 때의 해시/);
});

test("NOTICE 의 표시 항목과 Apache-2.0 전문, RustSec 의 CC BY 목록", async (t) => {
  const { out, snapshot } = setup(t);
  const src = (prefix: string) => [{ database_specific: { source: prefix } }];
  const rec = (id: string, origin: string, extra = {}) => storedEntry(`${id}.json`, Buffer.from(JSON.stringify({ id, affected: src(origin), ...extra })));
  const crates = writeZip([rec("RUSTSEC-2026-0001", "https://github.com/rustsec/advisory-db/x", { aliases: ["GHSA-aaaa-bbbb-cccc"], database_specific: { license: "CC-BY-4.0" } }), rec("RUSTSEC-2026-0002", "https://github.com/rustsec/advisory-db/y")]);
  assert.deepEqual(ccByRecords(crates), ["RUSTSEC-2026-0001 https://rustsec.org/advisories/RUSTSEC-2026-0001.html https://github.com/advisories/GHSA-aaaa-bbbb-cccc"]);
  writeFileSync(path.join(snapshot, "osv/osv-scalibr/crates.io/all.zip"), crates);
  writeFileSync(path.join(snapshot, "osv/osv-scalibr/PyPI/all.zip"), writeZip([rec("PYSEC-2026-1", "https://github.com/pypa/advisory-database/x"), rec("MAL-2026-1", "https://github.com/ossf/malicious-packages/x")]));
  const { bundles } = await buildBundles(snapshot, out, "2026-01");
  const entries = new Map(readZip(readFileSync(path.join(out, bundles[0]!.file))).map((e) => [e.name, e.raw.toString("utf8")]));
  const notice = entries.get("NOTICE")!;
  for (const text of ["https://github.com/advisories)", "NIST", "RUSTSEC-2026-0001", "Conversion by OSV.dev", "Changes by SCA Bench", "endorses or guarantees"]) assert.ok(notice.includes(text), text);
  assert.ok(entries.get("LICENSE-Apache-2.0.txt")!.includes("END OF TERMS AND CONDITIONS"));
  assert.ok(readZip(readFileSync(path.join(out, bundles[1]!.file))).find((e) => e.name === "NOTICE")!.raw.includes("https://secdb.alpinelinux.org/license.txt"));
});

test("zip: 암호화, 분할, 로컬 헤더가 다른 파일은 거부한다", () => {
  const make = () => writeZip([storedEntry("a", Buffer.from("x"))]);
  const central = make().readUInt32LE(make().length - 6);
  const patched = (at: number, value: number) => { const b = make(); b.writeUInt16LE(value, at); return b; };
  assert.throws(() => readZip(patched(central + 8, 0x801)), /암호화/);
  assert.throws(() => readZip(patched(make().length - 18, 1)), /분할/);
  assert.throws(() => readZip(patched(30, 0x62)), /로컬 헤더/); // 로컬 헤더의 이름
  assert.throws(() => readZip(patched(14, 0)), /로컬 헤더/); // 로컬 헤더의 crc
  assert.equal(readZip(make()).length, 1);
});

test("osv-scanner 가 Debian DB 를 읽지 못한 것을 알아낸다", () => {
  assert.ok(missingDebianDb("could not load db for Debian ecosystem: unable to fetch OSV database: no offline version"));
  assert.equal(missingDebianDb("could not load db for NuGet ecosystem: x\nLoaded Debian local db from /x"), undefined);
});

test("BomLens: 동결 폴더에 trivy DB 가 없으면 일반 캐시로 넘어가지 않고 실패한다", async (t) => {
  const { dir, target } = setup(t);
  const saved = process.env.SCAB_VULN_DB_DIR;
  t.after(() => { if (saved === undefined) delete process.env.SCAB_VULN_DB_DIR; else process.env.SCAB_VULN_DB_DIR = saved; });
  delete process.env.SCAB_VULN_DB_DIR;
  assert.deepEqual(await bomlensFreezeEnv(dir), {});
  process.env.SCAB_VULN_DB_DIR = target;
  await assert.rejects(bomlensFreezeEnv(dir), /trivy DB 가 없다/);
});

test("공개 목록: 묶음과 trivy 해시 형식, 복원할 수 없는 DB 의 이유", async () => {
  for (const [round, a] of Object.entries(await loadArchiveList(path.join(ROOT, "reports", "vuln-db-archive.json")))) {
    for (const b of a.bundles) assert.match(b.sha256, /^[0-9a-f]{64}$/, `${round} ${b.file}`);
    for (const f of Object.values(a.trivy ?? {})) assert.match(f.ref, /@sha256:[0-9a-f]{64}$/);
    for (const u of a.unavailable) assert.ok(u.reason && u.tools.length);
  }
});

test("refresh: 해시로 받지 못하면 기본 저장소로 받고 digest 를 남기지 않는다", async (t) => {
  const { target } = setup(t);
  mkdirSync(path.join(target, "db"), { recursive: true });
  const calls: string[][] = [];
  const save = async (ref: string[]) => {
    calls.push(ref);
    writeFileSync(path.join(target, "db", "metadata.json"), JSON.stringify({ DownloadedAt: new Date().toISOString() }));
  };
  const digest = `sha256:${"a".repeat(64)}`;
  assert.equal((await downloadTrivyDb("db", target, save, async () => digest)).digest, digest);
  assert.deepEqual(calls.at(-1), ["--db-repository", `ghcr.io/aquasecurity/trivy-db@${digest}`]);
  assert.equal((await downloadTrivyDb("db", target, save, async () => null)).digest, null);
  const failing = async (ref: string[]) => { if (ref.length) throw new Error("x"); };
  assert.equal((await downloadTrivyDb("db", target, failing, async () => digest)).digest, null);
});

test("refresh: 적재한 도구의 DB 파일 해시를 적고 trivy 스캔 캐시는 빼며, 실패한 도구는 적지 않는다", async (t) => {
  const { target } = setup(t);
  for (const rel of ["trivy/db/trivy.db", "trivy/fanal/fanal.db", "dc/odc.mv.db"]) {
    mkdirSync(path.dirname(path.join(target, rel)), { recursive: true });
    writeFileSync(path.join(target, rel), "x");
  }
  const tools: Record<string, { loaded: boolean; files?: Record<string, string> }> = { trivy: { loaded: true }, dc: { loaded: false } };
  await recordFileHashes(target, tools);
  assert.deepEqual(tools.trivy!.files, { "trivy/db/trivy.db": sha256("x") });
  assert.equal(tools.dc!.files, undefined);
});

test("grype: 확인한 뒤에 놓고, 끊긴 뒤 다시 실행하면 이어지며, 바뀐 DB 와 출처를 모르는 DB 는 실패다", async (t) => {
  const { out, snapshot, target } = setup(t);
  const { bundles } = await buildBundles(snapshot, out, "2026-01");
  writeFileSync(path.join(out, "g.tar.zst"), "g");
  const list = archiveOf(bundles, { grype: { file: "g.tar.zst", url: "", sha256: sha256("g") } });
  let imports = 0;
  let interrupt = true;
  const deps: RestoreDeps = {
    ...noNetwork,
    has: async () => true,
    exec: async (_cmd, args, env) => {
      if (args[1] !== "import") return;
      imports++;
      mkdirSync(path.join(env!.GRYPE_DB_CACHE_DIR!, "6"), { recursive: true });
      writeFileSync(path.join(env!.GRYPE_DB_CACHE_DIR!, "6", "vulnerability.db"), "db");
      if (interrupt) throw new Error("끊김");
    },
  };
  const restore = () => restoreRound(list, "2026-01", target, { from: out }, deps);
  assert.match((await restore()).failed[0]!.reason, /끊김/);
  assert.ok(!existsSync(path.join(target, "grype")));
  interrupt = false;
  for (let i = 0; i < 2; i++) assert.ok((await restore()).restored.some((r) => r.db === "grype"));
  assert.equal(imports, 2);
  writeFileSync(path.join(target, "grype/6/vulnerability.db"), "changed");
  assert.match((await restore()).failed[0]!.reason, /changed after/);
  rmSync(path.join(target, "grype", "restored-from.sha256"));
  assert.match((await restore()).failed[0]!.reason, /unknown origin/);
});

test("grype 가 없으면 내려받지 않는다", async (t) => {
  const { out, snapshot, target } = setup(t);
  const { bundles } = await buildBundles(snapshot, out, "2026-01");
  const list = archiveOf(bundles, { grype: { file: "g.tar.zst", url: "https://example.org/g", sha256: sha256("g") } });
  const report = await restoreRound(list, "2026-01", target, { from: out }, noNetwork);
  assert.ok(report.missing.some((m) => m.db === "grype") && !report.failed.length);
});
