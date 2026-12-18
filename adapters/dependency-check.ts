// OWASP dependency-check 어댑터 — NVD 를 CPE 매칭으로 취약점 탐지(purl 매칭과 다른 패러다임, 오탐 비교에 유용).
// NVD 데이터는 미리 받아둔다(.dc-data, --noupdate). Python 은 실험 분석기 필요(--enableExperimental).
// 바이너리 입력은 Java 아카이브(JAR, WAR, EAR) 하나를 그대로 스캔한다. 아카이브 분석은 dependency-check 의 기본 기능이다
// (Archive Analyzer, JAR Analyzer). uber JAR 안의 META-INF/maven/*/pom.properties 는 "app.jar (shaded: g:a:v)" 항목으로 나온다.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readFile, rm, mkdir, access } from "node:fs/promises";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput, NormalizedVuln } from "../core/schema.js";
import { runTolerant, which, saveRaw, errorSummary, errorDetail, requireJavaArchive } from "./util.js";
import { dcDataDir } from "./vulndb.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
// 동결 설정 시(SCAB_VULN_DB_DIR) 데이터 경로를 $DIR/dc 로 통일한다. 미설정이면 기존 SCAB_DC_DATA/.dc-data 유지.
const DATA_DIR = dcDataDir(process.env.SCAB_DC_DATA ?? path.join(ROOT, ".dc-data"));

/** Maven 프로젝트면 의존성 JAR 를 임시 디렉토리로 해석한다. dependency-check 는 매니페스트가 아니라
 *  실제 JAR 파일을 스캔해야 CVE 를 매칭하므로(홈그라운드인 Java도 pom.xml 만으론 못 찾음). 실패하면 null. */
async function resolveMavenJars(srcDir: string, jarDir: string): Promise<boolean> {
  try {
    await access(path.join(srcDir, "pom.xml"));
  } catch {
    return false; // pom.xml 없음 — Maven 프로젝트 아님
  }
  if (!(await which("mvn"))) return false;
  await mkdir(jarDir, { recursive: true });
  await runTolerant("mvn", ["-q", "-f", path.join(srcDir, "pom.xml"), "dependency:copy-dependencies", `-DoutputDirectory=${jarDir}`, "-DincludeScope=runtime"], { timeoutMs: 10 * 60 * 1000 });
  // JAR 가 하나라도 받아졌는지 확인.
  try {
    const { readdir } = await import("node:fs/promises");
    return (await readdir(jarDir)).some((f) => f.endsWith(".jar"));
  } catch {
    return false;
  }
}

interface DcException { message?: string; cause?: DcException }

interface DcVuln { name?: string; severity?: string; cvssv3?: { baseScore?: number } }
interface DcDependency {
  fileName?: string;
  packages?: { id?: string }[];
  vulnerabilities?: DcVuln[];
  // 같은 라이브러리 묶음으로 본 다른 JAR(예: grpc-api, grpc-context 를 grpc-core 아래로)를 접어 넣는다.
  // 접힌 항목은 packages 대신 packageIds 로 식별자를 준다.
  relatedDependencies?: { fileName?: string; packageIds?: { id?: string }[]; packages?: { id?: string }[]; vulnerabilities?: DcVuln[] }[];
}
interface DcReport {
  scanInfo?: { analysisExceptions?: { exception?: DcException }[] };
  dependencies?: DcDependency[];
}

/** 온라인 분석기(NPM Audit 등)가 네트워크 실패로 꺼졌으면 그 사유를 돌려준다.
 *  dependency-check 는 분석기를 끄고도 정상 종료해, 그대로 채점하면 측정 환경의 실패가 도구의 미탐으로 기록된다. */
export function networkAnalysisFailure(rawContent: string): string | undefined {
  const j = JSON.parse(rawContent) as DcReport;
  for (const x of j.scanInfo?.analysisExceptions ?? []) {
    const msgs: string[] = [];
    for (let e = x.exception; e; e = e.cause) msgs.push(e.message ?? "");
    if (msgs.some((m) => /Could not connect|Download failed|Connection reset|UnknownHost|timed out/i.test(m))) {
      const first = msgs[0] ?? "", last = msgs[msgs.length - 1] ?? "";
      return `analyzer network failure: ${first.replace(/^.*AnalysisException:\s*/, "").slice(0, 120)} (${last.slice(0, 60)})`;
    }
  }
  return undefined;
}

// raw(dependency-check json)에서 ToolOutput 을 복원한다. run 과 score 가 공유한다.
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "dependency-check", toolVersion: "unknown", fixture, axis: "vulnerability", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const j = JSON.parse(rawContent) as DcReport;
  const seen = new Set<string>();
  const compSeen = new Set<string>();
  const comps: ToolOutput["components"] = [];
  const vulns: NormalizedVuln[] = [];
  // relatedDependencies 로 접힌 JAR 도 독립된 컴포넌트다. 접힌 쪽을 버리면 실제로 식별한 라이브러리가
  // 미탐으로 채점된다(maven-shaded-dependency 에서 grpc-api, grpc-context, grpc-util, grpc-netty-shaded 가 grpc-core 아래로 접힘).
  const entries: { fileName?: string; ids: (string | undefined)[]; vulns: DcVuln[] }[] = [];
  for (const d of j.dependencies ?? []) {
    entries.push({ fileName: d.fileName, ids: (d.packages ?? []).map((p) => p.id), vulns: d.vulnerabilities ?? [] });
    for (const r of d.relatedDependencies ?? []) {
      entries.push({ fileName: r.fileName, ids: [...(r.packageIds ?? []), ...(r.packages ?? [])].map((p) => p.id), vulns: r.vulnerabilities ?? [] });
    }
  }
  for (const d of entries) {
    const purl = d.ids.find((id) => id?.startsWith("pkg:"));
    if (purl && !compSeen.has(purl)) {
      compSeen.add(purl);
      // purl 에서 name@version 추출(pkg:type/namespace/name@version).
      const m = purl.match(/\/([^/@]+)@([^?#]+)/);
      comps.push({ purl, name: m?.[1] ?? "", version: m?.[2] ?? "", licenses: [], scope: "unknown" });
    }
    for (const v of d.vulns) {
      const id = (v.name ?? "").toUpperCase();
      if (!id) continue;
      // 비CVE 식별자(NPM Audit 의 GHSA 등)도 그대로 통과시킨다. vulnComplete fixture 에서
      // 과탐(FP)으로 채점되는 것이 정책이며(bomlens 의 NSWG 와 동일 취급),
      // 이전처럼 조용히 버리면 실제로 찾은 취약점이 "0건 검출"로 보인다(채점 감사에서 실측).
      const key = `${id}|${purl ?? d.fileName ?? ""}`;
      if (seen.has(key)) continue;
      seen.add(key);
      // dependency-check 는 고칠 버전을 주지 않는다(대응 0).
      vulns.push({ cve: id, affectedPurl: purl, severity: v.severity });
    }
  }
  base.components = comps;
  base.vulnerabilities = vulns;
  return base;
}

export const dependencyCheckAdapter: Adapter = {
  tool: "dependency-check",
  grade: 1,
  // 매니페스트에서 패키지를 식별하므로 컴포넌트도 낸다(다만 전이는 해석 안 함). 취약점은 NVD/CPE 매칭.
  produces: ["component", "vulnerability"],
  supports: (kind: InputKind) => kind === "source" || kind === "binary",
  available: () => which("dependency-check"),
  parseRaw,

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const ver = await runTolerant("dependency-check", ["--version"]).then((r) => (r.stdout + r.stderr).match(/version\s+(\S+)/i)?.[1] ?? "unknown").catch(() => "unknown");
    const base: ToolOutput = {
      tool: "dependency-check",
      toolVersion: ver,
      fixture: input.fixture,
      axis: "vulnerability",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };
    const outDir = path.join(ctx.rawDir, `${input.fixture}__dc-out`);
    const jarDir = path.join(ctx.rawDir, `${input.fixture}__dc-jars`);
    try {
      // 바이너리 입력은 Java 아카이브 하나만 받는다(그 밖의 바이너리는 미지원).
      if (input.kind === "binary") requireJavaArchive("dependency-check", input.path);
      await mkdir(outDir, { recursive: true });
      // 바이너리(JAR)는 그대로, Maven 프로젝트면 JAR 로 해석해 그걸 스캔한다(아니면 소스 디렉토리 직접 스캔).
      const scanPath = input.kind === "binary" ? input.path : (await resolveMavenJars(input.path, jarDir)) ? jarDir : input.path;
      const r = await runTolerant("dependency-check", [
        "--scan", scanPath,
        "--format", "JSON",
        "--out", outDir,
        "--data", DATA_DIR,
        "--noupdate",
        "--enableExperimental",
        // 이 두 분석기는 외부 도구(cargo-audit, pnpm)가 있어야 돌고, 없으면 초기화에 실패한 채 정상 종료해
        // "0건"으로 채점된다. pnpm audit 는 실시간 조회라 동결 DB 원칙과도 맞지 않아 명시적으로 끈다.
        "--disableCargoAudit",
        "--disablePnpmAudit",
        "--project", input.fixture,
      ]);
      base.durationMs = r.durationMs;
      const content = await readFile(path.join(outDir, "dependency-check-report.json"), "utf8");
      // 네트워크 실패로 분석기가 꺼진 보고서는 일시 오류로 돌린다(점수를 남기지 않는다).
      // 이전 실행의 raw 가 남아 있으면 score 재채점이 그 점수를 되살리므로 지운다.
      const netFail = networkAnalysisFailure(content);
      if (netFail) {
        await rm(path.join(ctx.rawDir, `${input.fixture}__dependency-check.rawbom.json`), { force: true });
        throw new Error(netFail);
      }
      base.rawPath = await saveRaw(ctx.rawDir, "dependency-check", input.fixture, content);
      const parsed = parseRaw(content, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
    } catch (e) {
      base.error = errorSummary(e);
      base.errorDetail = errorDetail(e);
    } finally {
      await rm(outDir, { recursive: true, force: true });
      await rm(jarDir, { recursive: true, force: true });
    }
    return base;
  },
};
