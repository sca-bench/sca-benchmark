// grype 어댑터 — 소스/SBOM/바이너리에서 취약점을 매칭한다(매칭 도구). 고칠 버전(remediation)도 추출.
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput, NormalizedVuln } from "../core/schema.js";
import { run, which, saveRaw } from "./util.js";
import { executionDiagnostics, exitInfo, formatIssue, logIssues, mergeDiagnostics } from "./diagnostics.js";
import { grypeFreezeEnv } from "./vulndb.js";

interface GrypeVulnRef {
  id?: string;
}
interface GrypeMatch {
  vulnerability?: { id?: string; severity?: string; fix?: { versions?: string[]; state?: string } };
  relatedVulnerabilities?: GrypeVulnRef[];
  artifact?: { purl?: string; name?: string; version?: string };
}
interface GrypeJson {
  matches?: GrypeMatch[];
}

function grypeTarget(input: FixtureInput): string {
  switch (input.kind) {
    case "source":
      return `dir:${input.path}`;
    case "sbom":
      return `sbom:${input.path}`;
    case "binary":
    case "firmware":
      return `file:${input.path}`;
    case "image":
      return input.path;
    default:
      return input.path;
  }
}

// raw(grype json)에서 ToolOutput 을 복원한다. run 과 score 가 공유한다.
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "grype", toolVersion: "unknown", fixture, axis: "vulnerability", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  // 도달성 fixture 의 raw 는 {grype, inventory} 합본이다. inventory 는 grype 가 카탈로깅한 전체 패키지(purl)로,
  // 취약점을 걸러 낸 패키지도 들어 있어 "걸러 냄"과 "못 봄"을 가른다. 그 경우만 컴포넌트에 전체를 담는다.
  const parsedAny = JSON.parse(rawContent) as GrypeJson & { grype?: GrypeJson; inventory?: string[] };
  const j: GrypeJson = parsedAny.grype ?? parsedAny;
  const inventory = parsedAny.grype ? parsedAny.inventory ?? [] : [];
  const seen = new Set<string>();
  const vulns: NormalizedVuln[] = [];
  // 컴포넌트는 grype 내장 syft 가 카탈로깅한 패키지(artifact)다. 단 grype 출력(matches)은 취약 패키지만 담아,
  // 전체 인벤토리가 아니라 취약 패키지에 한정된다(출처는 syft, 범위는 취약분뿐).
  const compSeen = new Set<string>();
  const comps: ToolOutput["components"] = [];
  for (const m of j.matches ?? []) {
    const a = m.artifact;
    if (a?.purl && !compSeen.has(a.purl)) {
      compSeen.add(a.purl);
      comps.push({ purl: a.purl, name: a.name ?? "", version: a.version ?? "", licenses: [], scope: "unknown" });
    }
    const primary = m.vulnerability?.id;
    if (!primary) continue;
    // grype 는 Python 등에서 GHSA 를 1차 id 로 보고하고 CVE 는 relatedVulnerabilities 에 둔다.
    // 정답이 CVE 기준이라, related 에서 CVE 를 찾아 우선 사용한다.
    const ids = [primary, ...(m.relatedVulnerabilities ?? []).map((v) => v.id ?? "")].filter(Boolean);
    const cve = ids.find((x) => /^CVE-/i.test(x)) ?? primary;
    const key = `${cve}|${m.artifact?.purl ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    vulns.push({
      cve,
      affectedPurl: m.artifact?.purl,
      fixedVersion: m.vulnerability?.fix?.versions?.[0],
      severity: m.vulnerability?.severity,
    });
  }
  for (const purl of inventory) {
    if (compSeen.has(purl)) continue;
    compSeen.add(purl);
    comps.push({ purl, name: "", version: "", licenses: [], scope: "unknown" });
  }
  base.components = comps;
  base.vulnerabilities = vulns;
  base.diagnostics = mergeDiagnostics({ toolIssues: formatIssue(Array.isArray(j.matches), "matches") }, undefined);
  return base;
}

export const grypeAdapter: Adapter = {
  tool: "grype",
  grade: 1,
  // 컴포넌트 평가 항목은 채점하지 않는다. grype 출력은 취약점이 매칭된 패키지만 담아 전체 구성 목록이 아니다
  // (2026-12-14 결정, 다음 회차부터). 컴포넌트는 취약점의 affectedPurl 과 도달성 판정을 위해 계속 파싱한다.
  produces: ["vulnerability"],
  supports: (kind: InputKind) => true,
  available: () => which("grype"),
  parseRaw,

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const ver = await run("grype", ["version"]).then((r) => {
      const m = r.stdout.match(/Version:\s*(\S+)/i);
      return m?.[1] ?? "unknown";
    }).catch(() => "unknown");

    const base: ToolOutput = {
      tool: "grype",
      toolVersion: ver,
      fixture: input.fixture,
      axis: "vulnerability",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };
    try {
      // 동결 설정 시(SCAB_VULN_DB_DIR) 자동 업데이트를 끄고 동결 캐시를 쓴다. 미설정이면 현행대로.
      const r = await run("grype", [grypeTarget(input), "-o", "json", "-q"], { env: grypeFreezeEnv(process.env) });
      base.durationMs = r.durationMs;
      let raw = r.stdout;
      let stderr = r.stderr;
      if (input.axes?.includes("reachability")) {
        // grype 의 기본 출력은 취약 패키지만 담는다. 도달성 채점은 패키지를 찾았는지 알아야 하므로
        // CycloneDX 출력에서 전체 패키지 목록을 함께 받아 합본으로 저장한다.
        const c = await run("grype", [grypeTarget(input), "-o", "cyclonedx-json", "-q"], { env: grypeFreezeEnv(process.env) });
        stderr += c.stderr;
        const inv = ((JSON.parse(c.stdout) as { components?: { purl?: string }[] }).components ?? []).map((x) => x.purl).filter((x): x is string => !!x);
        raw = JSON.stringify({ grype: JSON.parse(r.stdout), inventory: inv });
      }
      base.rawPath = await saveRaw(ctx.rawDir, "grype", input.fixture, raw);
      const out = parseRaw(raw, input.fixture);
      base.components = out.components;
      base.vulnerabilities = out.vulnerabilities;
      base.diagnostics = mergeDiagnostics(out.diagnostics, executionDiagnostics({ stderr }, logIssues(stderr, "stderr")));
    } catch (e) {
      base.diagnostics = executionDiagnostics(exitInfo(e));
      base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
    }
    return base;
  },
};
