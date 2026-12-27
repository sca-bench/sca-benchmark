// osv-scanner v2 어댑터 — OSV.dev DB 로 취약점을 매칭한다(lockfile/매니페스트 입력). 매처라 취약 패키지만 보고.
import path from "node:path";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput, NormalizedVuln, ToolIssue } from "../core/schema.js";
import { runTolerant, which, saveRaw, isJavaArchive, isGoBinary } from "./util.js";
import { executionDiagnostics, formatIssue, issue, mergeDiagnostics } from "./diagnostics.js";
import { osvFreezeEnv, osvFreezeArgs, isFrozen } from "./vulndb.js";

// OSV 생태계명을 purl 타입으로.
const ECO: Record<string, string> = { PyPI: "pypi", npm: "npm", Go: "golang", Maven: "maven", "crates.io": "cargo", RubyGems: "gem", NuGet: "nuget", Packagist: "composer", Pub: "pub", Hex: "hex" };

interface OsvVuln {
  id?: string;
  aliases?: string[];
  // 배포판 권고 레코드(DSA 등)는 aliases 대신 upstream/related 로 CVE 를 연결한다.
  upstream?: string[];
  related?: string[];
  affected?: { package?: { name?: string; ecosystem?: string }; ranges?: { events?: { fixed?: string }[] }[] }[];
  database_specific?: { severity?: string };
}
interface OsvPkg {
  package?: { name?: string; version?: string; ecosystem?: string; os_package_name?: string };
  vulnerabilities?: OsvVuln[];
  groups?: { ids?: string[]; max_severity?: string; experimental_analysis?: Record<string, { called?: boolean }> }[];
}

/**
 * 레코드가 가리키는 CVE 들. aliases 의 CVE 는 모두 취한다 — OSV 가 서로 다른 GHSA 를 별칭으로 묶어
 * (예: GHSA-35jh 와 GHSA-r5fr 가 CVE-2021-23337 과 CVE-2026-4800 을 함께 담음) 첫 CVE 만 쓰면
 * 도구가 실제로 보고한 CVE 하나가 사라진다. aliases 에 CVE 가 없을 때만 upstream/related 의 첫 CVE 로 환원한다.
 */
function cvesOf(v: OsvVuln): string[] {
  const own = (v.aliases ?? []).filter((a) => /^CVE-/i.test(a)).map((a) => a.toUpperCase());
  if (own.length) return [...new Set(own)];
  return [cveOf(v)];
}

function cveOf(v: OsvVuln): string {
  // aliases 우선, 없으면 upstream/related(배포판 권고 레코드가 CVE 를 연결하는 필드)에서 찾는다.
  // 권고 하나가 여러 CVE 를 묶는 경우(DSA 등) 첫 CVE 로 환원한다 — 나머지 CVE 는 개별
  // 레코드(DEBIAN-CVE-* 등)로 따로 보고되므로 중복 제거로 흡수된다.
  const pools = [v.aliases, v.upstream, v.related];
  for (const pool of pools) {
    const cve = (pool ?? []).find((a) => /^CVE-/i.test(a));
    if (cve) return cve.toUpperCase();
  }
  return (v.id ?? "").toUpperCase();
}

function fixedFor(v: OsvVuln, name?: string): string | undefined {
  for (const aff of v.affected ?? []) {
    if (name && aff.package?.name && aff.package.name.toLowerCase() !== name.toLowerCase()) continue;
    for (const r of aff.ranges ?? []) {
      const fixed = (r.events ?? []).map((e) => e.fixed).filter(Boolean);
      if (fixed.length) return fixed[fixed.length - 1];
    }
  }
  return undefined;
}

/** PATH 의 go 버전(예: go1.25.5). 없으면 "absent". osv-scanner 의 Go 호출 분석이 이것에 달려 있다. */
export async function hostGoVersion(): Promise<string> {
  if (!(await which("go"))) return "absent";
  return runTolerant("go", ["env", "GOVERSION"]).then((r) => r.stdout.trim() || "unknown").catch(() => "unknown");
}

/** osv-scanner 표준 오류의 실패 줄. 전이 해석 포기(failed resolution)는 결과가 일부라는 뜻이라 ERROR 다. */
export function osvStderrIssues(stderr: string): ToolIssue[] {
  return stderr.split("\n").map((l) => l.trim()).filter((l) => /fail|error|warn/i.test(l))
    .map((l) => issue(/failed( to)? resol|resolution failed|\bERROR\b/i.test(l) ? "error" : "warning", "stderr", l));
}

/**
 * 동결 DB 에 Debian 생태계 파일이 없으면 osv-scanner 는 Debian 패키지만 취약점 없이 내고 나머지 결과를 그대로 쓴다.
 * 공개 보관 묶음에서 복원한 DB 가 그런 상태라(Debian 제외), 빈 결과가 점수가 되지 않게 실패로 돌린다.
 */
export function missingDebianDb(stderr: string): string | undefined {
  return /could not load db for Debian\b/i.test(stderr)
    ? "동결 DB 에 Debian 생태계 파일이 없어 Debian 패키지를 매칭하지 못했다(docs/methodology.md, Restoring a round's databases)"
    : undefined;
}

// raw(osv-scanner json)에서 ToolOutput 을 복원한다. run 과 score 가 공유한다.
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "osv-scanner", toolVersion: "unknown", fixture, axis: "vulnerability", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const j = JSON.parse(rawContent) as { results?: { packages?: OsvPkg[] }[] };
  const seen = new Set<string>();
  const compSeen = new Set<string>();
  const comps: ToolOutput["components"] = [];
  const vulns: NormalizedVuln[] = [];
  for (const res of j.results ?? []) {
    for (const p of res.packages ?? []) {
      const rawEco = p.package?.ecosystem ?? "";
      let eco = ECO[rawEco] ?? rawEco.toLowerCase();
      let ns = "";
      // osv 는 OS 패키지를 "Alpine:v3.18"/"Debian:12" 같은 생태계로 준다. 표준 apk/deb purl 로 변환한다.
      if (/^alpine/i.test(rawEco)) { eco = "apk"; ns = "alpine/"; }
      else if (/^debian/i.test(rawEco)) { eco = "deb"; ns = "debian/"; }
      else if (/^ubuntu/i.test(rawEco)) { eco = "deb"; ns = "ubuntu/"; }
      // maven 은 osv 가 "group:artifact" 로 주므로 purl 네임스페이스(group/artifact)로 바꾼다.
      // OS 패키지의 name 은 소스 패키지(openssl, glibc)라 바이너리 패키지(libcrypto3, libssl3)가 하나로 합쳐진다.
      // 설치된 패키지 이름인 os_package_name 을 쓴다.
      const pname = eco === "maven" ? (p.package?.name ?? "").replace(":", "/") : ns ? (p.package?.os_package_name ?? p.package?.name) : p.package?.name;
      const purl = pname ? `pkg:${eco}/${ns}${pname}@${p.package?.version ?? ""}` : undefined;
      if (purl && !compSeen.has(purl)) {
        compSeen.add(purl);
        comps.push({ purl, name: (ns ? pname : p.package?.name) ?? "", version: p.package?.version ?? "", licenses: [], scope: "unknown" });
      }
      // 호출 분석(--call-analysis) 결과: 그룹의 experimental_analysis 가 식별자별 called 를 준다.
      const called = new Map<string, boolean>();
      for (const g of p.groups ?? []) {
        for (const [id, a] of Object.entries(g.experimental_analysis ?? {})) {
          if (typeof a?.called === "boolean") for (const gid of [id, ...(g.ids ?? [])]) called.set(gid.toUpperCase(), a.called);
        }
      }
      for (const v of p.vulnerabilities ?? []) {
        const reach = called.get((v.id ?? "").toUpperCase());
        for (const cve of cvesOf(v)) {
          if (!cve) continue;
          const key = `${cve}|${purl ?? ""}`;
          if (seen.has(key)) continue;
          seen.add(key);
          vulns.push({ cve, affectedPurl: purl, fixedVersion: fixedFor(v, p.package?.name), severity: p.groups?.[0]?.max_severity, ...(reach === undefined ? {} : { reachable: reach }) });
        }
      }
    }
  }
  base.components = comps;
  base.vulnerabilities = vulns;
  base.diagnostics = mergeDiagnostics({ toolIssues: formatIssue(Array.isArray(j.results), "results") }, undefined);
  return base;
}

export const osvAdapter: Adapter = {
  tool: "osv-scanner",
  grade: 1,
  // OSV-SCALIBR 엔진이 lockfile/매니페스트를 읽어 패키지를 추출하므로 컴포넌트도 낸다(--all-packages).
  produces: ["component", "vulnerability"],
  supports: (kind: InputKind) => kind === "source" || kind === "sbom" || kind === "image" || kind === "binary",
  available: () => which("osv-scanner"),
  parseRaw,

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const ver = await runTolerant("osv-scanner", ["--version"]).then((r) => (r.stdout + r.stderr).match(/version:?\s*(\S+)/i)?.[1] ?? "unknown").catch(() => "unknown");
    const base: ToolOutput = {
      tool: "osv-scanner",
      toolVersion: ver,
      fixture: input.fixture,
      axis: "vulnerability",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };
    // --all-packages: 취약점 없는 패키지까지 전부 출력(컴포넌트 평가 항목 평가용).
    // 동결 설정 시 --offline-vulnerabilities 로 취약점 DB 조회만 오프라인으로 고정한다(전이 해석 네트워크는 허용).
    const freeze = osvFreezeArgs();
    // 비공개 검증 fixture 는 저장소 .gitignore(fixtures/holdout/)에 걸려 있는데, osv-scanner 는
    // gitignore 를 존중해 내용을 통째로 건너뛴다. 비공개 검증 경로에서만 --no-ignore 로 푼다.
    // Go 호출 분석은 osv-scanner 의 기본 동작이다(docs/scan-source.md "By default, call analysis in Go is enabled",
    // 끄려면 --no-call-analysis=go). 그래서 --call-analysis=go 는 기본값을 명시할 뿐 결과를 바꾸지 않는다.
    // 결과를 바꾸는 것은 --all-vulns 다. 이것이 없으면 호출되지 않는 취약점이 출력에서 빠진다(도달성 fixture 가
    // 아닌 Go fixture 에서도 마찬가지다). 도달성 fixture 에서만 --all-vulns 로 판정과 함께 전부 받는다.
    // 호출 분석은 PATH 의 go 컴파일러가 있어야 돈다(같은 문서). 없으면 분석 없이 다른 결과가 나오므로
    // 실행 호스트의 go 유무와 버전을 settings.hostGo 에 남긴다.
    const reachArgs = input.axes?.includes("reachability") ? ["--call-analysis=go", "--all-vulns"] : [];
    const noIgnore = input.path.includes(`${path.sep}holdout${path.sep}`) ? ["--no-ignore"] : [];
    // 바이너리(uber JAR 같은 배포물): scan source 의 기본 플러그인(lockfile, sbom, directory)은 JAR 를 읽지 않는다
    // ("No package sources found"). 이미지 스캔의 기본 프리셋인 artifact 를 --x-plugins 로 더해 파일 하나를 스캔한다
    // (docs/manual-plugin-selection.md 의 프리셋 표, docs/supported_languages_and_lockfiles.md 의 Supported Artifacts:
    // Java uber jar, Go 바이너리 등). x 접두 옵션은 실험 기능이라 판이 바뀌면 다시 확인한다.
    // 바이너리 입력은 문서의 Supported Artifacts 가운데 Java 아카이브와 Go 바이너리만 받는다. 그 밖의 바이너리는 미지원이다.
    const artifactArgs = input.kind === "binary" ? ["--x-plugins", "artifact"] : [];
    const args = input.kind === "sbom"
      ? ["scan", "--sbom", input.path, "--all-packages", "--format", "json", ...freeze]
      : input.kind === "image"
        ? ["scan", "image", "--all-packages", "--format", "json", ...freeze, input.path]
        : ["scan", "source", "--all-packages", "--format", "json", ...freeze, ...noIgnore, ...artifactArgs, ...reachArgs, input.path];
    try {
      if (input.kind === "binary" && !isJavaArchive(input.path) && !isGoBinary(input.path)) {
        throw new Error(`unsupported input: osv-scanner 는 바이너리 입력 가운데 Java 아카이브(JAR, WAR, EAR)와 Go 바이너리만 스캔한다 (${path.basename(input.path)})`);
      }
      // 취약점 발견 시 osv-scanner 는 exit 1 — runTolerant 로 stdout 을 받는다.
      // 동결 설정 시 OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY 를 동결 캐시로 돌린다(미설정이면 env 그대로).
      if (input.kind === "source") base.settings = { hostGo: await hostGoVersion() };
      const r = await runTolerant("osv-scanner", args, { env: osvFreezeEnv(process.env) });
      base.durationMs = r.durationMs;
      // 종료 코드 1 은 취약점 발견, 128 은 패키지 없음(아래에서 오류나 빈 출력으로 드러난다)이라 정상으로 본다.
      base.diagnostics = executionDiagnostics(r, osvStderrIssues(r.stderr), [0, 1, 128]);
      // 이미지 스캔은 docker pull, docker save 를 부른다. docker 가 없으면 빈 결과나 모호한 오류가 되므로 이유를 먼저 적는다.
      if (input.kind === "image" && ![0, 1].includes(r.exitCode ?? -1) && !(await which("docker"))) {
        throw new Error("osv-scanner image scan needs the docker command (it runs docker pull and docker save), and docker was not found on PATH");
      }
      if (!r.stdout.trim()) throw new Error(r.stderr.split("\n").slice(-2).join(" ").slice(0, 200) || "빈 출력");
      base.rawPath = await saveRaw(ctx.rawDir, "osv-scanner", input.fixture, r.stdout);
      const parsed = parseRaw(r.stdout, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
      base.diagnostics = mergeDiagnostics(parsed.diagnostics, base.diagnostics);
      const missing = isFrozen() ? missingDebianDb(r.stderr) : undefined;
      if (missing) {
        base.vulnerabilities = [];
        base.error = missing;
      }
    } catch (e) {
      base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
    }
    return base;
  },
};
