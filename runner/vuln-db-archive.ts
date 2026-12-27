// 취약점 DB 스냅샷의 보관 묶음을 만들고(scripts/make-vuln-db-bundle.ts) 복원한다(vuln-db restore).
// 묶음에는 재배포 조건을 확인한 osv 와 go-vulndb 만 담는다. 다른 DB 는 목록 파일(reports/vuln-db-archive.json)의
// 원 배포처 주소와 해시로 받거나, 복원할 수 없는 이유를 알린다.
// Debian 자료는 원자료의 허락 범위를 확인하지 못해 묶음에 넣지 않는다. 원본 파일을 가진 사람은 해시를 대조해 복원한다.
// 복원 대상 폴더는 본인만 쓰는 폴더여야 한다. 심볼릭 링크 바꿔치기와 동시 실행은 다루지 않는다.
import { createHash } from "node:crypto";
import { createReadStream, createWriteStream, existsSync } from "node:fs";
import { copyFile, mkdir, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { entryData, readZip, storedEntry, writeZip, type ZipEntry } from "../core/zip.js";
import { logger } from "../core/log.js";
import { run, which } from "../adapters/util.js";

export const OSV_ECOSYSTEMS = ["Alpine", "Go", "Maven", "Packagist", "PyPI", "crates.io", "npm"] as const;
const osvPath = (ecosystem: string): string => `osv/osv-scalibr/${ecosystem}/all.zip`;
const GO_VULNDB = "go-vulndb/vulndb.zip";
/** 묶음에 담는 자료 파일 전부. 여기 없는 경로는 만들 때도 복원할 때도 거부하고, 복원할 때는 모두 있어야 한다. */
export const DATA_PATHS: readonly string[] = [GO_VULNDB, ...OSV_ECOSYSTEMS.map(osvPath)];
const APACHE = "LICENSE-Apache-2.0.txt";
const APACHE_SOURCE = path.join(import.meta.dirname, "licenses", "Apache-2.0.txt");
const DOC_PATHS = ["NOTICE", "SHA256SUMS", "EXCLUDED.txt", APACHE];

interface Source { prefix: string; origin: string; name: string; license: string }

/** 재배포 조건을 확인한 출처. 식별자 접두사가 맞고 affected 마다 원 주소가 있으며 모두 맞는 항목만 담는다. */
export const REVIEWED_SOURCES: readonly Source[] = [
  { prefix: "GHSA", origin: "https://github.com/github/advisory-database/", name: "GitHub Advisory Database (https://github.com/advisories)", license: "CC-BY 4.0" },
  { prefix: "PYSEC", origin: "https://github.com/pypa/advisory-database/", name: "PyPI Advisory Database", license: "CC-BY 4.0" },
  { prefix: "GO", origin: "https://vuln.go.dev/", name: "Go Vulnerability Database", license: "CC-BY 4.0" },
  { prefix: "RUSTSEC", origin: "https://github.com/rustsec/advisory-db/", name: "RustSec Advisory Database", license: "CC0 1.0 (records that say otherwise in database_specific.license: that license)" },
  { prefix: "MAL", origin: "https://github.com/ossf/malicious-packages/", name: "OpenSSF Malicious Packages", license: "Apache-2.0" },
  { prefix: "ALPINE-CVE", origin: "https://storage.googleapis.com/cve-osv-conversion/alpine/", name: "Alpine SecDB, converted by OSV.dev", license: "CC-BY-SA 4.0" },
];

export const sha256 = (data: Buffer | string): string => createHash("sha256").update(data).digest("hex");

export async function sha256File(file: string): Promise<string> {
  const hash = createHash("sha256");
  await pipeline(createReadStream(file), hash);
  return hash.digest("hex");
}

export const idPrefix = (id: string): string => id.replace(/-(\d.*|[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})$/, "");

export interface FilterResult {
  data: Buffer;
  /** 담은 항목 수(접두사별) */
  kept: Record<string, number>;
  /** 빼낸 항목 */
  excluded: { id: string; origin: string }[];
}

/** OSV 생태계 zip 에서 확인된 출처의 항목만 남긴다. 뺄 것이 없으면 원본 바이트를 그대로 돌려준다. */
export function filterOsvZip(buf: Buffer): FilterResult {
  const keep: ZipEntry[] = [];
  const kept: Record<string, number> = {};
  const excluded: FilterResult["excluded"] = [];
  for (const e of readZip(buf)) {
    const record = JSON.parse(entryData(e).toString("utf8")) as { id: string; affected?: { database_specific?: { source?: string } }[] };
    const prefix = idPrefix(record.id);
    const source = REVIEWED_SOURCES.find((s) => s.prefix === prefix);
    const sources = (record.affected ?? []).map((a) => a.database_specific?.source);
    const origins = sources.filter((s): s is string => Boolean(s));
    // 출처가 하나도 없거나 일부 affected 에 빠진 항목은 어느 조건인지 확인할 수 없으므로 담지 않는다.
    if (source && sources.length > 0 && sources.every((o) => o?.startsWith(source.origin))) {
      keep.push(e);
      kept[prefix] = (kept[prefix] ?? 0) + 1;
    } else {
      excluded.push({ id: record.id, origin: origins[0]?.split("/").slice(0, 5).join("/") ?? "(unknown)" });
    }
  }
  return { data: excluded.length ? writeZip(keep) : buf, kept, excluded };
}

interface BundleSpec { suffix: string; title: string; license: string; paths: string[] }

// Alpine 자료는 CC-BY-SA 4.0(동일 조건 변경 허락)이라 따로 담는다. 라이선스 경계가 파일 단위로 분명해진다.
const BUNDLES: BundleSpec[] = [
  { suffix: "osv", title: "OSV (Go, Maven, npm, Packagist, PyPI, crates.io) and the Go vulnerability database", license: "per source, see NOTICE", paths: DATA_PATHS.filter((p) => p !== osvPath("Alpine")) },
  { suffix: "osv-alpine-cc-by-sa", title: "OSV Alpine", license: "CC-BY-SA 4.0", paths: [osvPath("Alpine")] },
];

/** 자료 경로가 허용 목록에 없으면 실패한다(grype, trivy, dependency-check DB 가 섞이는 것을 막는다). */
export function assertBundlePaths(paths: string[]): void {
  const bad = paths.filter((p) => !DATA_PATHS.includes(p));
  if (bad.length) throw new Error(`묶음에 담을 수 없는 파일이다: ${bad.join(", ")}`);
}

interface AttributionRecord { id: string; aliases?: string[]; database_specific?: { license?: string } }

/** RustSec 에서 CC0 이 아니라 CC BY 4.0 인 항목. 출처 표시에 필요한 원문 위치를 함께 적는다. */
export function ccByRecords(zip: Buffer): string[] {
  return readZip(zip)
    .map((e) => JSON.parse(entryData(e).toString("utf8")) as AttributionRecord)
    .filter((r) => r.id.startsWith("RUSTSEC-") && r.database_specific?.license === "CC-BY-4.0")
    .sort((a, b) => a.id.localeCompare(b.id, "en"))
    .map((r) => [r.id, `https://rustsec.org/advisories/${r.id}.html`, ...(r.aliases ?? []).filter((a) => a.startsWith("GHSA-")).map((a) => `https://github.com/advisories/${a}`)].join(" "));
}

function notice(spec: BundleSpec, round: string, date: string, kept: Record<string, number>, excluded: FilterResult["excluded"], ccBy: string[]): string {
  const sources = REVIEWED_SOURCES.filter((s) => kept[s.prefix]).map((s) => `- ${s.name}\n  ids: ${s.prefix}-* (${kept[s.prefix]} records in the OSV files)\n  license: ${s.license}\n  origin: ${s.origin}`);
  if (spec.paths.includes(GO_VULNDB)) sources.push("- Go Vulnerability Database (go-vulndb/vulndb.zip)\n  license: CC-BY 4.0\n  origin: https://vuln.go.dev/vulndb.zip");
  const changes = excluded.length
    ? `We selected records: ${excluded.length} records from sources outside the redistribution review were removed; they are listed in EXCLUDED.txt. Records that are kept are unchanged (their compressed bytes are copied as downloaded). Files with removed records are therefore not byte-identical to the downloaded ones.`
    : "We made no change: the files are byte for byte what was downloaded.";
  const out = [
    `SCA Bench vulnerability database snapshot, round ${round}`,
    spec.title,
    "",
    `Frozen (downloaded) on ${date}. OSV files come from https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip (data sources: https://google.github.io/osv.dev/data/).`,
    "",
    "Conversion by OSV.dev: OSV.dev collects the records of the sources below and publishes them in the OSV format. Where a source does not publish that format, OSV.dev converts its data.",
    `Changes by SCA Bench (${date} snapshot): ${changes}`,
    "",
    "Sources and licenses:",
    ...sources,
    "",
  ];
  if (kept.PYSEC) out.push("PyPI Advisory Database states that much of its data is collected from the National Vulnerability Database (NVD) CVE feed. Source of that data: National Vulnerability Database, National Institute of Standards and Technology (NIST), https://nvd.nist.gov/ (terms: https://www.nist.gov/open/license).", "");
  if (ccBy.length) out.push(`RustSec records under CC-BY 4.0 instead of CC0 1.0 (${ccBy.length}). RustSec page and related GitHub advisory of each; the source links are also in the references of each record:`, ...ccBy.map((l) => `- ${l}`), "");
  if (spec.paths.includes(osvPath("Alpine"))) out.push("Alpine SecDB license as published by the source: https://secdb.alpinelinux.org/license.txt", "");
  else out.push("Not included: the OSV Debian file. The terms of its original data have not been confirmed.", "");
  out.push(
    "No provider of the original data (including NIST, GitHub and OSV.dev) endorses or guarantees this bundle. The data is provided as is, without warranty.",
    "",
    `License texts: https://creativecommons.org/licenses/by/4.0/ https://creativecommons.org/licenses/by-sa/4.0/ https://creativecommons.org/publicdomain/zero/1.0/ https://www.apache.org/licenses/LICENSE-2.0${kept.MAL ? ` (full text of Apache-2.0 in ${APACHE})` : ""}`,
    "",
  );
  return out.join("\n");
}

export interface BuiltBundle { file: string; bytes: number; sha256: string; license: string }

export interface BuildResult {
  bundles: BuiltBundle[];
  counts: Record<string, Record<string, number>>;
  excluded: { ecosystem: string; id: string; origin: string }[];
}

/** 동결 때 적은 파일 해시(snapshot.json 의 tools.<도구>.files, 있으면 FILES.sha256). 없는 파일은 대조하지 못한다. */
async function frozenHashes(dir: string, tools: Record<string, { files?: Record<string, string> }> = {}): Promise<Map<string, string>> {
  const hashes = new Map<string, string>();
  const list = await readFile(path.join(dir, "FILES.sha256"), "utf8").catch(() => "");
  for (const line of list.split("\n").filter(Boolean)) hashes.set(line.slice(66), line.slice(0, 64));
  for (const t of Object.values(tools)) for (const [rel, hash] of Object.entries(t.files ?? {})) hashes.set(rel, hash);
  return hashes;
}

/** go-vulndb 의 zip 에는 Go 취약점 항목(ID/GO-*.json)과 색인만 있어야 한다. */
export function assertGoVulndb(zip: Buffer): void {
  for (const e of readZip(zip)) {
    if (/^index\/(db|modules|vulns)\.json$/.test(e.name)) continue;
    const id = e.name.match(/^ID\/(GO-\d{4}-\d+)\.json$/)?.[1];
    if (!id || (JSON.parse(entryData(e).toString("utf8")) as { id?: string }).id !== id) throw new Error(`go-vulndb 에 식별자를 확인할 수 없는 항목이 있다: ${e.name}`);
  }
}

/** 스냅샷 폴더(snapshot.json 이 있는 곳)에서 보관 묶음을 만든다. */
export async function buildBundles(snapshotDir: string, outDir: string, round: string): Promise<BuildResult> {
  const { date, tools } = JSON.parse(await readFile(path.join(snapshotDir, "snapshot.json"), "utf8")) as { date: string; tools?: Record<string, { files?: Record<string, string> }> };
  const frozen = await frozenHashes(snapshotDir, tools);
  await mkdir(outDir, { recursive: true });
  const result: BuildResult = { bundles: [], counts: {}, excluded: [] };
  for (const spec of BUNDLES) {
    assertBundlePaths(spec.paths);
    const files: { name: string; data: Buffer }[] = [];
    const kept: Record<string, number> = {};
    const excluded: BuildResult["excluded"] = [];
    const ccBy: string[] = [];
    for (const rel of [...spec.paths].sort()) {
      const original = await readFile(path.join(snapshotDir, rel));
      const expected = frozen.get(rel);
      if (expected && sha256(original) !== expected) throw new Error(`동결 때의 해시와 다르다: ${rel}`);
      const ecosystem = OSV_ECOSYSTEMS.find((e) => osvPath(e) === rel);
      if (!ecosystem) {
        assertGoVulndb(original);
        files.push({ name: rel, data: original });
        continue;
      }
      const filtered = filterOsvZip(original);
      files.push({ name: rel, data: filtered.data });
      if (ecosystem === "crates.io") ccBy.push(...ccByRecords(filtered.data));
      result.counts[ecosystem] = filtered.kept;
      for (const [k, n] of Object.entries(filtered.kept)) kept[k] = (kept[k] ?? 0) + n;
      excluded.push(...filtered.excluded.map((x) => ({ ecosystem, ...x })));
    }
    const docs = [{ name: "NOTICE", data: Buffer.from(notice(spec, round, date, kept, excluded, ccBy)) }];
    if (kept.MAL) docs.push({ name: APACHE, data: await readFile(APACHE_SOURCE) });
    if (excluded.length) docs.push({ name: "EXCLUDED.txt", data: Buffer.from(excluded.map((x) => `${x.ecosystem}\t${x.id}\t${x.origin}\n`).sort().join("")) });
    const all = [...docs, ...files];
    const sums = all.map((f) => `${sha256(f.data)}  ${f.name}\n`).sort((a, b) => a.slice(66).localeCompare(b.slice(66), "en")).join("");
    const zip = writeZip([storedEntry("SHA256SUMS", Buffer.from(sums)), ...all.map((f) => storedEntry(f.name, f.data))]);
    const file = `sca-bench-vuln-db-${round}-${spec.suffix}.zip`;
    await writeFile(path.join(outDir, file), zip);
    result.bundles.push({ file, bytes: zip.length, sha256: sha256(zip), license: spec.license });
    result.excluded.push(...excluded);
  }
  return result;
}

/** 묶음을 열어 항목 이름과 파일별 해시를 확인하고 자료 파일을 돌려준다. */
export function openBundle(buf: Buffer): { data: Map<string, Buffer>; notice: string; license?: Buffer } {
  const entries = readZip(buf);
  const files = new Map<string, Buffer>();
  for (const e of entries) {
    // 허용 목록과 정확히 같은 이름만 받는다. 절대 경로, "..", 역슬래시가 든 이름은 여기서 모두 걸린다.
    if (!DATA_PATHS.includes(e.name) && !DOC_PATHS.includes(e.name)) throw new Error(`unexpected entry in the bundle: ${e.name}`);
    if (files.has(e.name)) throw new Error(`duplicate entry in the bundle: ${e.name}`);
    files.set(e.name, entryData(e));
  }
  const sums = new Map((files.get("SHA256SUMS")?.toString("utf8") ?? "").split("\n").filter(Boolean).map((l) => [l.slice(66), l.slice(0, 64)]));
  for (const [name, data] of files) {
    if (name === "SHA256SUMS") continue;
    if (sums.get(name) !== sha256(data)) throw new Error(`hash mismatch inside the bundle: ${name}`);
    sums.delete(name);
  }
  if (sums.size) throw new Error(`files missing from the bundle: ${[...sums.keys()].join(", ")}`);
  const noticeText = files.get("NOTICE")?.toString("utf8");
  if (!noticeText) throw new Error("the bundle has no NOTICE");
  return { data: new Map([...files].filter(([n]) => DATA_PATHS.includes(n))), notice: noticeText, license: files.get(APACHE) };
}

interface RemoteFile { file: string; url: string; sha256: string }

export interface RoundArchive {
  dbSnapshot: string;
  bundles: (RemoteFile & { bytes?: number; license?: string })[];
  /** 배포하지 않는 자료 파일. 원본을 가진 사람이 --from 에 같은 경로로 두면 해시를 대조해 놓는다. */
  withheld?: WithheldFile[];
  grype?: RemoteFile;
  /** trivy 와 Java DB: OCI 해시로 원 배포처에서 받고, 받은 파일의 해시를 대조한다. */
  trivy?: { db: OciFile; javaDb: OciFile };
  unavailable: { db: string; tools: string[]; reason: string; files?: Record<string, string> }[];
}

export interface WithheldFile { db: string; path: string; sha256: string; tools: string[]; fixtures: string[]; reason: string }

/** metadataSha256 은 metadata.json 에서 받은 시각(DownloadedAt)을 뺀 내용의 해시(trivyMetadataHash). */
export interface OciFile { ref: string; path: string; sha256: string; metadataSha256: string }

/** trivy 의 metadata.json 은 받을 때마다 DownloadedAt 이 달라진다. 그 값을 빼고 판을 가리키는 값만 해시한다. */
export function trivyMetadataHash(text: string): string {
  const m = JSON.parse(text) as { Version?: number; NextUpdate?: string; UpdatedAt?: string };
  return sha256(JSON.stringify({ Version: m.Version, NextUpdate: m.NextUpdate, UpdatedAt: m.UpdatedAt }));
}

export async function loadArchiveList(file: string): Promise<Record<string, RoundArchive>> {
  return (JSON.parse(await readFile(file, "utf8")) as { rounds: Record<string, RoundArchive> }).rounds;
}

async function download(url: string, dest: string): Promise<void> {
  const res = await fetch(url).catch((e: Error & { cause?: Error }) => {
    throw new Error(`download failed (${e.cause?.message ?? e.message}): ${url}. Behind a proxy that intercepts TLS, set NODE_EXTRA_CA_CERTS to its CA certificate`);
  });
  if (!res.ok || !res.body) throw new Error(`download failed (HTTP ${res.status}): ${url}`);
  await pipeline(Readable.fromWeb(res.body as import("node:stream/web").ReadableStream<Uint8Array>), createWriteStream(dest));
}

export interface RestoreDeps {
  download: (url: string, dest: string) => Promise<void>;
  /** 외부 도구가 설치돼 있는가 */
  has: (cmd: string) => Promise<boolean>;
  /** 외부 도구 실행(grype db, trivy). 실패하면 던진다 */
  exec: (cmd: string, args: string[], env?: Record<string, string>) => Promise<void>;
}

const realDeps: RestoreDeps = {
  download,
  has: which,
  exec: async (cmd, args, env) => {
    await run(cmd, args, { env: { ...process.env, ...env } });
  },
};

interface DbState { db: string; tools: string[] }

export interface RestoreReport {
  restored: DbState[];
  /** 복원 대상이 아니거나 조건(설치, 원본 파일)이 없어 놓지 못한 것 */
  missing: (DbState & { reason: string; excluded: boolean })[];
  /** 복원하다 실패한 것. 하나라도 있으면 명령은 실패로 끝낸다 */
  failed: (DbState & { reason: string })[];
}

/** 이미 같은 파일이 있으면 두고, 내용이 다른 파일은 덮어쓰지 않는다(운영자의 동결본 보호). */
async function place(target: string, rel: string, data: Buffer): Promise<void> {
  const dest = path.join(target, rel);
  if (existsSync(dest)) {
    if ((await sha256File(dest)) === sha256(data)) return;
    throw new Error(`a different file already exists, restore into an empty folder: ${dest}`);
  }
  await mkdir(path.dirname(dest), { recursive: true });
  await writeFile(`${dest}.partial`, data);
  await rename(`${dest}.partial`, dest);
}

/** 임시 이름으로 복사한 뒤 바꾼다. 중간에 끊겨도 dest 에는 불완전한 파일이 남지 않는다. */
async function copyAtomic(source: string, dest: string): Promise<void> {
  await mkdir(path.dirname(dest), { recursive: true });
  await copyFile(source, `${dest}.partial`);
  await rename(`${dest}.partial`, dest);
}

type FetchFile = (f: RemoteFile) => Promise<string>;

async function restoreBundles(bundles: RoundArchive["bundles"], target: string, fetchFile: FetchFile): Promise<void> {
  const opened: { name: string; bundle: ReturnType<typeof openBundle> }[] = [];
  for (const b of bundles) opened.push({ name: path.basename(b.file, ".zip"), bundle: openBundle(await readFile(await fetchFile(b))) });
  // 목록에서 묶음이 빠지거나 묶음에서 자료와 해시 목록이 함께 빠져도 성공으로 적지 않는다.
  const absent = DATA_PATHS.filter((p) => !opened.some((o) => o.bundle.data.has(p)));
  if (absent.length) throw new Error(`the bundles lack required files: ${absent.join(", ")}`);
  for (const { name, bundle } of opened) {
    for (const [rel, content] of bundle.data) await place(target, rel, content);
    await place(target, `${name}.NOTICE`, Buffer.from(bundle.notice));
    if (bundle.license) await place(target, `${name}.${APACHE}`, bundle.license);
  }
}

/** 놓았으면 true, 원본 파일이 없으면 false */
async function restoreWithheld(spec: WithheldFile, target: string, from: string | undefined): Promise<boolean> {
  const dest = path.join(target, spec.path);
  const source = from ? path.join(from, spec.path) : undefined;
  const file = existsSync(dest) ? dest : source && existsSync(source) ? source : undefined;
  if (!file) return false;
  const actual = await sha256File(file);
  if (actual !== spec.sha256) throw new Error(`hash mismatch: ${file} (expected ${spec.sha256}, got ${actual})`);
  if (file !== dest) await copyAtomic(file, dest);
  return true;
}

/** 놓았으면 true, grype 가 없으면 false */
async function restoreGrype(spec: RemoteFile, target: string, fetchFile: FetchFile, deps: RestoreDeps): Promise<boolean> {
  const cache = path.join(target, "grype");
  const staging = `${cache}.partial`;
  const database = path.join("6", "vulnerability.db");
  // import 한 DB 는 색인을 새로 만들어 바이트가 매번 다를 수 있다. 표시 파일에 원본의 해시와 가져온 DB 의 해시를 남긴다.
  const marker = "restored-from.sha256";
  const env = (dir: string) => ({ GRYPE_DB_CACHE_DIR: dir, GRYPE_DB_VALIDATE_AGE: "false", GRYPE_DB_AUTO_UPDATE: "false" });
  const installed = await deps.has("grype");
  if (existsSync(path.join(cache, database))) {
    const [origin, imported] = (await readFile(path.join(cache, marker), "utf8").catch(() => "")).split("\n");
    if (origin !== spec.sha256) throw new Error(`a grype DB of unknown origin already exists, restore into an empty folder: ${cache}`);
    if ((await sha256File(path.join(cache, database))) !== imported) throw new Error(`the grype DB changed after it was imported; delete ${cache} and run again`);
    if (installed) await deps.exec("grype", ["db", "status"], env(cache));
    return true;
  }
  if (!installed) return false;
  // 임시 폴더에 가져와 확인한 뒤 이름을 바꾼다. 중간에 끊기면 임시 폴더만 남고 다음 실행이 지우고 다시 한다.
  await rm(staging, { recursive: true, force: true });
  await deps.exec("grype", ["db", "import", await fetchFile(spec)], env(staging));
  if (!existsSync(path.join(staging, database))) throw new Error("vulnerability.db is missing after grype db import");
  await deps.exec("grype", ["db", "status"], env(staging));
  await writeFile(path.join(staging, marker), `${spec.sha256}\n${await sha256File(path.join(staging, database))}\n`);
  await rename(staging, cache);
  return true;
}

/** 놓인 파일이 기대와 같으면 true, 없으면 false. 내용이 다르면 던진다. */
async function hasTrivyFiles(target: string, spec: OciFile): Promise<{ db: boolean; metadata: boolean }> {
  const db = path.join(target, spec.path);
  const metadata = path.join(path.dirname(db), "metadata.json");
  const conflict = (file: string) => new Error(`a different file already exists, restore into an empty folder: ${file}`);
  if (existsSync(db) && (await sha256File(db)) !== spec.sha256) throw conflict(db);
  if (existsSync(metadata) && trivyMetadataHash(await readFile(metadata, "utf8")) !== spec.metadataSha256) throw conflict(metadata);
  return { db: existsSync(db), metadata: existsSync(metadata) };
}

/** 놓았으면 true, 받아야 하는데 trivy 가 없으면 false */
async function restoreTrivy(specs: NonNullable<RoundArchive["trivy"]>, target: string, tmp: string, from: string | undefined, deps: RestoreDeps): Promise<boolean> {
  for (const [kind, spec] of Object.entries(specs) as [keyof typeof specs, OciFile][]) {
    const present = await hasTrivyFiles(target, spec);
    if (present.db && present.metadata) continue;
    const sub = path.dirname(spec.path);
    const local = from ? path.join(from, spec.path) : undefined;
    let source: string;
    if (local && existsSync(local)) source = path.dirname(local);
    else {
      if (!(await deps.has("trivy"))) return false;
      const cache = path.join(tmp, "trivy-cache");
      const args = kind === "db"
        ? ["image", "--download-db-only", "--cache-dir", cache, "--db-repository", spec.ref]
        : ["image", "--download-java-db-only", "--cache-dir", cache, "--java-db-repository", spec.ref];
      logger.info(`  downloading: ${spec.ref}`);
      await deps.exec("trivy", args);
      source = path.join(cache, path.relative("trivy", sub));
    }
    const file = path.join(source, path.basename(spec.path));
    const actual = await sha256File(file);
    if (actual !== spec.sha256) throw new Error(`hash mismatch: ${spec.path} (expected ${spec.sha256}, got ${actual})`);
    const metadata = path.join(source, "metadata.json");
    if (trivyMetadataHash(await readFile(metadata, "utf8")) !== spec.metadataSha256) throw new Error(`hash mismatch: ${sub}/metadata.json`);
    if (!present.db) await copyAtomic(file, path.join(target, spec.path));
    if (!present.metadata) await copyAtomic(metadata, path.join(target, sub, "metadata.json"));
  }
  return true;
}

/**
 * 러너가 데이터 날짜를 읽는 snapshot.json. 복원이 만든 것은 다시 실행할 때 적재 상태를 갱신하고,
 * vuln-db refresh 가 만든 원래 snapshot.json 은 덮어쓰지 않는다.
 */
async function writeSnapshot(target: string, round: string, date: string, report: RestoreReport, withheld: WithheldFile[]): Promise<void> {
  const file = path.join(target, "snapshot.json");
  if (existsSync(file) && !(JSON.parse(await readFile(file, "utf8")) as { restoredFrom?: string }).restoredFrom) return;
  const tools: Record<string, unknown> = {};
  for (const r of [...report.missing, ...report.failed]) if (!withheld.some((w) => w.db === r.db)) tools[r.db] = { loaded: false, error: r.reason };
  for (const r of report.restored) tools[r.db] = { loaded: true, meta: { dataDate: date } };
  const absent = withheld.filter((w) => !existsSync(path.join(target, w.path))).map((w) => w.path);
  await mkdir(target, { recursive: true });
  await writeFile(`${file}.partial`, JSON.stringify({ date, restoredFrom: round, root: target, tools, withheld: absent }, null, 2));
  await rename(`${file}.partial`, file);
}

export async function restoreRound(
  list: Record<string, RoundArchive>,
  round: string,
  target: string,
  opts: { from?: string } = {},
  deps: RestoreDeps = realDeps,
): Promise<RestoreReport> {
  const archive = list[round];
  if (!archive) throw new Error(`unknown round: ${round} (listed rounds: ${Object.keys(list).join(", ")})`);
  const tmp = await mkdtemp(path.join(os.tmpdir(), "scab-restore-"));
  const report: RestoreReport = { restored: [], missing: [], failed: [] };
  // --from 폴더에 있으면 그것을, 없으면 주소에서 받는다. 어느 쪽이든 해시가 같아야 한다.
  const fetchFile: FetchFile = async (f) => {
    const local = opts.from ? path.join(opts.from, f.file) : undefined;
    let file: string;
    if (local && existsSync(local)) file = local;
    else {
      if (!f.url) throw new Error(`the download address of ${f.file} is empty in reports/vuln-db-archive.json; get the file and pass --from <folder>`);
      file = path.join(tmp, f.file);
      logger.info(`  downloading: ${f.url}`);
      await deps.download(f.url, file);
    }
    const actual = await sha256File(file);
    if (actual !== f.sha256) throw new Error(`hash mismatch: ${f.file} (expected ${f.sha256}, got ${actual})`);
    return file;
  };
  // 한 DB 가 실패해도 나머지를 계속한다.
  const attempt = async (state: DbState[], restore: () => Promise<boolean>, unmet: string, excluded = false): Promise<void> => {
    try {
      if (await restore()) report.restored.push(...state);
      else report.missing.push(...state.map((s) => ({ ...s, reason: unmet, excluded })));
    } catch (e) {
      report.failed.push(...state.map((s) => ({ ...s, reason: (e as Error).message })));
    }
  };
  try {
    // 받기 전에 먼저 알린다.
    for (const cmd of [archive.grype ? "grype" : "", archive.trivy ? "trivy" : ""].filter(Boolean)) {
      if (!(await deps.has(cmd))) logger.warn(`  ${cmd} is not installed; install it and run again to restore the ${cmd} DB`);
    }
    await attempt([{ db: "osv", tools: ["osv-scanner"] }, { db: "go-vulndb", tools: ["bomlens"] }], async () => {
      await restoreBundles(archive.bundles, target, fetchFile);
      return true;
    }, "");
    for (const w of archive.withheld ?? []) {
      const state = [{ db: w.db, tools: w.tools }];
      const unmet = `${w.reason}. Fixtures that cannot be measured again: ${w.fixtures.join(", ")}. If you hold the original file, put it at ${w.path} under the --from folder`;
      await attempt(state, () => restoreWithheld(w, target, opts.from), unmet, true);
    }
    if (archive.grype) {
      await attempt([{ db: "grype", tools: ["grype"] }], () => restoreGrype(archive.grype!, target, fetchFile, deps), "grype is not installed, so its DB was not imported; install grype and run again");
    }
    if (archive.trivy) {
      await attempt([{ db: "trivy", tools: ["trivy", "bomlens"] }], () => restoreTrivy(archive.trivy!, target, tmp, opts.from, deps), "trivy is not installed, so its DB was not downloaded; install trivy and run again");
    }
    report.missing.push(...archive.unavailable.map((u) => ({ ...u, excluded: true })));
    await writeSnapshot(target, round, archive.dbSnapshot, report, archive.withheld ?? []);
    return report;
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
}
