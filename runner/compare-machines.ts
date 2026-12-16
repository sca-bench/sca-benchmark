#!/usr/bin/env -S npx tsx
// 두 머신(예: macOS, Windows)에서 bomlens 로 만든 raw SBOM 을 결정적으로 대조한다.
// 벤치마크가 채점에 쓰는 것과 같은 ToolOutput 을 bomlensAdapter.parseRaw 로 복원해
// 컴포넌트·라이선스·취약점 3평가 항목을 대칭 diff(A=기준, B=대상) 한다. 차이는 비결정 요소별로 태그해
// "OS 종속 진짜 차이(os-real)"와 "알려진 비결정(license-fetch·vuln-db-time·platform-arch·version-drift)"을 가른다.
//
// 사용법: tsx runner/compare-machines.ts <rawDirA> <rawDirB> [--fixture <name>] [--json] [--only-diffs]
//   rawDirA 기본값 results/public/raw(기준 머신), rawDirB 필수(대상 머신 raw 를 꺼내둔 디렉토리).
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readdir, readFile } from "node:fs/promises";
import { bomlensAdapter } from "../adapters/bomlens.js";
import { componentKey, licenseFamily, normalizeLicense, normalizeVulnId, matchSets } from "../core/normalize.js";
import { binaryKey } from "../core/score.js";
import { logger } from "../core/log.js";
import type { ToolOutput } from "../core/schema.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const RAW_SUFFIX = "__bomlens.rawbom.json";

// 차이의 성격(태그). os-real 만 진짜 OS 종속 차이로 보고 나머지는 알려진 비결정 요소다.
type Bucket = "os-real" | "license-fetch" | "vuln-db-time" | "platform-arch" | "version-drift";

interface DiffItem {
  value: string; // 원본 purl/CVE 문자열(사람이 arch qualifier 등을 눈으로 확인)
  side: "removed" | "added"; // removed=A(기준)에만, added=B(대상)에만
  bucket: Bucket;
}

interface AxisResult {
  removed: number;
  added: number;
  items: DiffItem[];
}

interface FixtureResult {
  fixture: string;
  category?: string;
  present: "both" | "a-only" | "b-only";
  component: AxisResult;
  license: AxisResult;
  vuln: AxisResult;
  verdict: "PASS" | "PASS*" | "DIFF";
}

function emptyAxis(): AxisResult {
  return { removed: 0, added: 0, items: [] };
}

async function loadOutput(dir: string, fixture: string): Promise<ToolOutput> {
  const content = await readFile(path.join(dir, `${fixture}${RAW_SUFFIX}`), "utf8");
  return bomlensAdapter.parseRaw!(content, fixture);
}

async function loadCategory(fixture: string): Promise<string | undefined> {
  try {
    const j = JSON.parse(await readFile(path.join(ROOT, "expected", `${fixture}.json`), "utf8")) as { category?: string };
    return j.category;
  } catch {
    return undefined; // holdout 등 정답이 없으면 category 미상(source 로 취급)
  }
}

async function fixturesIn(dir: string): Promise<Set<string>> {
  const out = new Set<string>();
  for (const f of await readdir(dir)) {
    if (f.endsWith(RAW_SUFFIX)) out.add(f.slice(0, -RAW_SUFFIX.length));
  }
  return out;
}

// 컴포넌트 대칭 diff. firmware 는 binaryKey(name@version)로, 그 외는 componentKey 로 매칭한다.
// exact 와 name-only 두 해상도를 병행해, exact 에만 잡히는 항목은 순수 버전 드리프트로 분류한다.
function diffComponents(a: ToolOutput, b: ToolOutput, category?: string): AxisResult {
  const res = emptyAxis();
  if (category === "firmware") {
    const keyOf = (c: ToolOutput["components"][number]): string | null => binaryKey(c.purl, c.version);
    const aKeys = new Map<string, string>();
    const bKeys = new Map<string, string>();
    for (const c of a.components) { const k = keyOf(c); if (k) aKeys.set(k, c.purl); }
    for (const c of b.components) { const k = keyOf(c); if (k) bKeys.set(k, c.purl); }
    for (const [k, purl] of aKeys) if (!bKeys.has(k)) { res.removed++; res.items.push({ value: purl, side: "removed", bucket: "os-real" }); }
    for (const [k, purl] of bKeys) if (!aKeys.has(k)) { res.added++; res.items.push({ value: purl, side: "added", bucket: "os-real" }); }
    return res;
  }
  const aPurls = a.components.map((c) => c.purl);
  const bPurls = b.components.map((c) => c.purl);
  // matchSets(A, B): falseNegatives=A에만(removed), falsePositives=B에만(added).
  const exact = matchSets(aPurls, bPurls, {});
  const nameOnly = matchSets(aPurls, bPurls, { ignoreVersion: true });
  const nameRemoved = new Set(nameOnly.falseNegatives.map((p) => componentKey(p, { ignoreVersion: true })));
  const nameAdded = new Set(nameOnly.falsePositives.map((p) => componentKey(p, { ignoreVersion: true })));
  const bucketFor = (purl: string, inNameDiff: boolean): Bucket => {
    if (!inNameDiff) return "version-drift"; // exact 엔 있으나 name-only 엔 없음 = 버전만 다름
    if (category === "image" || category === "binary") return "platform-arch"; // arm64 vs amd64 미고정
    return "os-real";
  };
  for (const purl of exact.falseNegatives) {
    const k = componentKey(purl, { ignoreVersion: true });
    res.removed++;
    res.items.push({ value: purl, side: "removed", bucket: bucketFor(purl, !!k && nameRemoved.has(k)) });
  }
  for (const purl of exact.falsePositives) {
    const k = componentKey(purl, { ignoreVersion: true });
    res.added++;
    res.items.push({ value: purl, side: "added", bucket: bucketFor(purl, !!k && nameAdded.has(k)) });
  }
  return res;
}

// 라이선스 대칭 diff. 공통 컴포넌트 키의 라이선스 패밀리 집합 차이만 본다(패키지 자체 유무는 컴포넌트 평가 항목에서 잡힘).
// FETCH_LICENSE 네트워크 조회 탓에 라이선스 차이는 전부 license-fetch 버킷으로 태그한다.
function diffLicenses(a: ToolOutput, b: ToolOutput): AxisResult {
  const res = emptyAxis();
  const mapOf = (o: ToolOutput): Map<string, Set<string>> => {
    const m = new Map<string, Set<string>>();
    for (const c of o.components) {
      const k = componentKey(c.purl, { ignoreVersion: true });
      if (!k) continue;
      const set = m.get(k) ?? new Set<string>();
      for (const l of c.licenses) set.add(licenseFamily(l));
      m.set(k, set);
    }
    return m;
  };
  const rawOf = (o: ToolOutput): Map<string, Set<string>> => {
    const m = new Map<string, Set<string>>();
    for (const c of o.components) {
      const k = componentKey(c.purl, { ignoreVersion: true });
      if (!k) continue;
      const set = m.get(k) ?? new Set<string>();
      for (const l of c.licenses) set.add(normalizeLicense(l));
      m.set(k, set);
    }
    return m;
  };
  const aFam = mapOf(a);
  const bFam = mapOf(b);
  const aRaw = rawOf(a);
  const bRaw = rawOf(b);
  for (const [k, af] of aFam) {
    const bf = bFam.get(k);
    if (!bf) continue; // 공통 키만
    const removed = [...af].filter((x) => !bf.has(x));
    const added = [...(bf)].filter((x) => !af.has(x));
    if (!removed.length && !added.length) continue;
    const aStr = [...(aRaw.get(k) ?? [])].join(",") || "없음";
    const bStr = [...(bRaw.get(k) ?? [])].join(",") || "없음";
    if (removed.length) { res.removed++; res.items.push({ value: `${k} A[${aStr}] vs B[${bStr}]`, side: "removed", bucket: "license-fetch" }); }
    if (added.length) { res.added++; res.items.push({ value: `${k} A[${aStr}] vs B[${bStr}]`, side: "added", bucket: "license-fetch" }); }
  }
  return res;
}

// 취약점 대칭 diff. CVE ID 집합과 (CVE|purl) 페어 집합 두 해상도. Trivy DB 시점 의존이라 vuln-db-time 버킷.
function diffVulns(a: ToolOutput, b: ToolOutput): AxisResult {
  const res = emptyAxis();
  const idSet = (o: ToolOutput): Set<string> => new Set(o.vulnerabilities.map((v) => normalizeVulnId(v.cve)));
  const aIds = idSet(a);
  const bIds = idSet(b);
  for (const id of aIds) if (!bIds.has(id)) { res.removed++; res.items.push({ value: id, side: "removed", bucket: "vuln-db-time" }); }
  for (const id of bIds) if (!aIds.has(id)) { res.added++; res.items.push({ value: id, side: "added", bucket: "vuln-db-time" }); }
  return res;
}

function verdictOf(fr: Omit<FixtureResult, "verdict">): FixtureResult["verdict"] {
  if (fr.present !== "both") return "DIFF";
  const all = [...fr.component.items, ...fr.license.items, ...fr.vuln.items];
  if (all.length === 0) return "PASS";
  return all.some((i) => i.bucket === "os-real") ? "DIFF" : "PASS*";
}

function axisCell(ax: AxisResult): string {
  if (ax.removed === 0 && ax.added === 0) return "=";
  return `+${ax.added}/-${ax.removed}`;
}

function pad(s: string, n: number): string {
  return s.length >= n ? s : s + " ".repeat(n - s.length);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const flags = new Set(argv.filter((a) => a.startsWith("--")));
  const fixtureFlagIdx = argv.indexOf("--fixture");
  const onlyFixture = fixtureFlagIdx >= 0 ? argv[fixtureFlagIdx + 1] : undefined;
  const positional = argv.filter((a, i) => !a.startsWith("--") && argv[i - 1] !== "--fixture");
  const rawDirA = positional[0] ? path.resolve(positional[0]) : path.join(ROOT, "results", "public", "raw");
  const rawDirB = positional[1] ? path.resolve(positional[1]) : undefined;
  if (!rawDirB) {
    logger.error("사용법: tsx runner/compare-machines.ts <rawDirA> <rawDirB> [--fixture <name>] [--json] [--only-diffs]");
    logger.error("  rawDirA 기본값 results/public/raw. rawDirB(대상 머신 raw 디렉토리)는 필수.");
    process.exitCode = 2;
    return;
  }
  const asJson = flags.has("--json");
  const onlyDiffs = flags.has("--only-diffs");

  const setA = await fixturesIn(rawDirA);
  const setB = await fixturesIn(rawDirB);
  let names = [...new Set([...setA, ...setB])].sort();
  if (onlyFixture) names = names.filter((n) => n === onlyFixture);

  const results: FixtureResult[] = [];
  for (const fixture of names) {
    const inA = setA.has(fixture);
    const inB = setB.has(fixture);
    const category = await loadCategory(fixture);
    if (!inA || !inB) {
      const base = { fixture, category, present: (inA ? "a-only" : "b-only") as "a-only" | "b-only", component: emptyAxis(), license: emptyAxis(), vuln: emptyAxis() };
      results.push({ ...base, verdict: "DIFF" });
      continue;
    }
    const a = await loadOutput(rawDirA, fixture);
    const b = await loadOutput(rawDirB, fixture);
    const base = {
      fixture, category, present: "both" as const,
      component: diffComponents(a, b, category),
      license: diffLicenses(a, b),
      vuln: diffVulns(a, b),
    };
    results.push({ ...base, verdict: verdictOf(base) });
  }

  if (asJson) {
    const hasOsReal = results.some((r) => [...r.component.items, ...r.license.items, ...r.vuln.items].some((i) => i.bucket === "os-real") || r.present !== "both");
    logger.info(JSON.stringify({ verdict: hasOsReal ? "DIFF" : results.every((r) => r.verdict === "PASS") ? "ALL PASS" : "PASS*", rawDirA, rawDirB, fixtures: results }, null, 2));
    process.exitCode = hasOsReal ? 1 : 0;
    return;
  }

  // 요약 표
  logger.info(`bomlens 머신 대조  A=${rawDirA}  B=${rawDirB}`);
  logger.info("");
  logger.info(`${pad("FIXTURE", 24)}${pad("CAT", 12)}${pad("COMP", 12)}${pad("LIC", 10)}${pad("VULN", 10)}VERDICT`);
  for (const r of results) {
    if (onlyDiffs && r.verdict === "PASS") continue;
    logger.info(`${pad(r.fixture, 24)}${pad(r.category ?? "-", 12)}${pad(axisCell(r.component), 12)}${pad(axisCell(r.license), 10)}${pad(axisCell(r.vuln), 10)}${r.verdict}${r.present !== "both" ? ` (${r.present})` : ""}`);
  }

  // 상세(PASS 아닌 fixture 만)
  const detailed = results.filter((r) => r.verdict !== "PASS");
  if (detailed.length) {
    logger.info("");
    logger.info("상세(A=기준에만=removed, B=대상에만=added):");
    for (const r of detailed) {
      logger.info(`  [${r.fixture}] ${r.verdict}${r.present !== "both" ? ` — 한쪽에만 존재(${r.present})` : ""}`);
      for (const [axis, ax] of [["comp", r.component], ["lic", r.license], ["vuln", r.vuln]] as const) {
        for (const it of ax.items) {
          logger.info(`    ${axis} ${it.side === "removed" ? "-" : "+"} ${it.value} [${it.bucket}]`);
        }
      }
    }
  }

  // 판정 요약
  const nPass = results.filter((r) => r.verdict === "PASS").length;
  const nStar = results.filter((r) => r.verdict === "PASS*").length;
  const nDiff = results.filter((r) => r.verdict === "DIFF").length;
  logger.info("");
  logger.info(`판정: PASS ${nPass} / PASS*(비결정만) ${nStar} / DIFF(OS 종속) ${nDiff}  총 ${results.length}`);
  if (nStar || nDiff) {
    logger.info("");
    logger.info("비결정 버킷 해소 가이드: 두 머신에서 (1) 같은 날/핀된 Trivy DB, (2) FETCH_LICENSE 동일 설정,");
    logger.info("(3) DOCKER_DEFAULT_PLATFORM 을 image/binary 에도 명시하면 각 버킷이 사라지고 남는 것이 순수 OS 차이다.");
    logger.info("한계: raw 에는 DB 시점·env 가 기록되지 않아 vuln-db-time·license-fetch 는 자동 태그일 뿐 실제 원인은 실행 조건으로 확인해야 한다.");
  }
  process.exitCode = nDiff > 0 ? 1 : 0;
}

main().catch((e) => {
  logger.error(`compare-machines 실패: ${(e as Error).message}`);
  process.exitCode = 2;
});
