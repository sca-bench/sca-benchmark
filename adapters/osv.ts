// osv-scanner v2 어댑터 — OSV.dev DB 로 취약점을 매칭한다(lockfile/매니페스트 입력). 매처라 취약 패키지만 보고.
import path from "node:path";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput, NormalizedVuln } from "../core/schema.js";
import { runTolerant, which, saveRaw } from "./util.js";
import { osvFreezeEnv, osvFreezeArgs } from "./vulndb.js";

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
  package?: { name?: string; version?: string; ecosystem?: string };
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
      const pname = eco === "maven" ? (p.package?.name ?? "").replace(":", "/") : p.package?.name;
      const purl = pname ? `pkg:${eco}/${ns}${pname}@${p.package?.version ?? ""}` : undefined;
      if (purl && !compSeen.has(purl)) {
        compSeen.add(purl);
        comps.push({ purl, name: p.package?.name ?? "", version: p.package?.version ?? "", licenses: [], scope: "unknown" });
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
  return base;
}

export const osvAdapter: Adapter = {
  tool: "osv-scanner",
  grade: 1,
  // OSV-SCALIBR 엔진이 lockfile/매니페스트를 읽어 패키지를 추출하므로 컴포넌트도 낸다(--all-packages).
  produces: ["component", "vulnerability"],
  supports: (kind: InputKind) => kind === "source" || kind === "sbom" || kind === "image",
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
    // --all-packages: 취약점 없는 패키지까지 전부 출력(컴포넌트 축 평가용).
    // 동결 설정 시 --offline-vulnerabilities 로 취약점 DB 조회만 오프라인으로 고정한다(전이 해석 네트워크는 허용).
    const freeze = osvFreezeArgs();
    // 비공개 검증 fixture 는 저장소 .gitignore(fixtures/holdout/)에 걸려 있는데, osv-scanner 는
    // gitignore 를 존중해 내용을 통째로 건너뛴다. 비공개 검증 경로에서만 --no-ignore 로 푼다.
    // 도달성 fixture 에서는 Go 호출 분석을 켜고, 호출되지 않는 취약점도 숨기지 않고 판정과 함께 받는다
    // (--all-vulns). 기본 동작을 바꾸면 다른 fixture 의 결과가 달라지므로 도달성 축에서만 켠다.
    const reachArgs = input.axes?.includes("reachability") ? ["--call-analysis=go", "--all-vulns"] : [];
    const noIgnore = input.path.includes(`${path.sep}holdout${path.sep}`) ? ["--no-ignore"] : [];
    const args = input.kind === "sbom"
      ? ["scan", "--sbom", input.path, "--all-packages", "--format", "json", ...freeze]
      : input.kind === "image"
        ? ["scan", "image", "--all-packages", "--format", "json", ...freeze, input.path]
        : ["scan", "source", "--all-packages", "--format", "json", ...freeze, ...noIgnore, ...reachArgs, input.path];
    try {
      // 취약점 발견 시 osv-scanner 는 exit 1 — runTolerant 로 stdout 을 받는다.
      // 동결 설정 시 OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY 를 동결 캐시로 돌린다(미설정이면 env 그대로).
      const r = await runTolerant("osv-scanner", args, { env: osvFreezeEnv(process.env) });
      base.durationMs = r.durationMs;
      if (!r.stdout.trim()) throw new Error(r.stderr.split("\n").slice(-2).join(" ").slice(0, 200) || "빈 출력");
      base.rawPath = await saveRaw(ctx.rawDir, "osv-scanner", input.fixture, r.stdout);
      const parsed = parseRaw(r.stdout, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
    } catch (e) {
      base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
    }
    return base;
  },
};
