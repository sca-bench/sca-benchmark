// syft 어댑터 — 소스/바이너리/이미지에서 CycloneDX SBOM(컴포넌트 + 선언 라이선스)을 생성한다.
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { run, which, saveRaw } from "./util.js";
import { executionDiagnostics, exitInfo, cycloneDxIssues, logIssues, mergeDiagnostics } from "./diagnostics.js";
import { runProfile, type Profile } from "./profile.js";

function syftTarget(input: FixtureInput): string {
  switch (input.kind) {
    case "source":
      return `dir:${input.path}`;
    case "binary":
    case "firmware":
      return `file:${input.path}`;
    case "image":
      return input.path;
    default:
      return input.path;
  }
}

/**
 * syft 실행 인자. recommended 프로필은 --enrich all 로 레지스트리(Maven Central, npm, PyPI, Go 프록시)에서
 * 라이선스 등 메타데이터를 보강한다(syft scan --help, syft config 의 enrich 설명: 기본은 전부 꺼짐).
 * cdxgen 과 BomLens 에 켜 둔 레지스트리 라이선스 조회(FETCH_LICENSE=true)와 같은 성격이다.
 * Java 전이 해석(SYFT_JAVA_RESOLVE_TRANSITIVE_DEPENDENCIES)은 문서가 아카이브 안 패키지용으로 설명하고
 * test, optional 의존성까지 끌어와 배포물 기준에서 벗어나므로 켜지 않는다.
 */
export function syftArgs(input: FixtureInput, profile: Profile = runProfile()): string[] {
  // 보고서와 문서 근거는 소스 입력에 한정한다. 이미지, 바이너리는 기본값이 이미 권장 방식이라 바꾸지 않는다.
  const enrich = profile === "recommended" && input.kind === "source" ? ["--enrich", "all"] : [];
  return [syftTarget(input), "-o", "cyclonedx-json", "-q", ...enrich];
}

// raw(CycloneDX json)에서 ToolOutput 을 복원한다. run 과 score 가 공유한다.
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "syft", toolVersion: "unknown", fixture, axis: "component", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const parsed = parseCycloneDX(JSON.parse(rawContent));
  base.components = parsed.components;
  base.vulnerabilities = parsed.vulnerabilities;
  base.diagnostics = mergeDiagnostics({ toolIssues: cycloneDxIssues(JSON.parse(rawContent)) }, undefined);
  return base;
}

export const syftAdapter: Adapter = {
  tool: "syft",
  grade: 1,
  produces: ["component", "license", "binary-firmware"],
  supports: (kind: InputKind) => kind !== "sbom",
  available: () => which("syft"),
  parseRaw,

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const ver = await run("syft", ["version"]).then((r) => {
      const m = r.stdout.match(/Version:\s*(\S+)/i) ?? r.stdout.match(/syft\s+(\S+)/i);
      return m?.[1] ?? "unknown";
    }).catch(() => "unknown");

    const base: ToolOutput = {
      tool: "syft",
      toolVersion: ver,
      fixture: input.fixture,
      axis: "component",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };
    try {
      const args = syftArgs(input);
      if (args.includes("--enrich")) base.settings = { enrich: "all" };
      const r = await run("syft", args);
      base.durationMs = r.durationMs;
      base.rawPath = await saveRaw(ctx.rawDir, "syft", input.fixture, r.stdout);
      const parsed = parseRaw(r.stdout, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
      base.diagnostics = mergeDiagnostics(parsed.diagnostics, executionDiagnostics(r, logIssues(r.stderr, "stderr")));
    } catch (e) {
      base.diagnostics = executionDiagnostics(exitInfo(e));
      base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
    }
    return base;
  },
};
