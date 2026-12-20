// trivy 어댑터 — 소스/이미지/파일에서 CycloneDX SBOM(컴포넌트 + 라이선스 + 취약점)을 낸다. 생성과 매칭 둘 다.
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { run, which, saveRaw } from "./util.js";
import { executionDiagnostics, exitInfo, cycloneDxIssues, logIssues, mergeDiagnostics } from "./diagnostics.js";
import { trivyFreezeEnv, trivyFreezeArgs } from "./vulndb.js";

export function trivyArgs(input: FixtureInput): string[] {
  // 동결 설정 시 DB 다운로드를 막는 인자를 더한다(미설정이면 빈 배열이라 현행대로).
  const common = ["--format", "cyclonedx", "--scanners", "vuln,license", "--no-progress", ...trivyFreezeArgs()];
  switch (input.kind) {
    case "image":
      return ["image", ...common, input.path];
    case "sbom":
      return ["sbom", ...common, input.path];
    case "binary":
      // 바이너리는 rootfs 로 스캔한다. trivy 언어별 지원표에서 "Binaries built by Go" 등 바이너리 분석은
      // Image 와 Rootfs 대상에서만 되고 Filesystem(fs) 대상은 "-" 다(https://trivy.dev/latest/docs/coverage/language/).
      // fs 로 돌리면 Go 바이너리에서 컴포넌트가 0개가 된다. 실행 방식의 오류라 프로필과 무관하게 고친다.
      return ["rootfs", ...common, input.path];
    default:
      // source 는 fs(trivy 가 로컬 프로젝트용으로 권장하는 대상). firmware(squashfs 등 압축된 파일시스템 이미지)는
      // 문서상 어느 대상도 압축을 풀지 않으므로(rootfs 는 "unpacked filesystem" 대상) 권장 방식이 없어 fs 를 유지한다.
      return ["fs", ...common, input.path];
  }
}

// raw(CycloneDX json)에서 ToolOutput 을 복원한다. run 과 score 가 공유한다.
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "trivy", toolVersion: "unknown", fixture, axis: "component", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const parsed = parseCycloneDX(JSON.parse(rawContent));
  base.components = parsed.components;
  base.vulnerabilities = parsed.vulnerabilities;
  base.diagnostics = mergeDiagnostics({ toolIssues: cycloneDxIssues(JSON.parse(rawContent)) }, undefined);
  return base;
}

export const trivyAdapter: Adapter = {
  tool: "trivy",
  grade: 1,
  produces: ["component", "license", "vulnerability"],
  supports: () => true,
  available: () => which("trivy"),
  parseRaw,

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const ver = await run("trivy", ["--version"]).then((r) => r.stdout.match(/Version:\s*(\S+)/i)?.[1] ?? "unknown").catch(() => "unknown");
    const base: ToolOutput = {
      tool: "trivy",
      toolVersion: ver,
      fixture: input.fixture,
      axis: "component",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };
    try {
      // 동결 설정 시 TRIVY_CACHE_DIR 을 동결 캐시로 돌린다(미설정이면 env 그대로).
      const r = await run("trivy", trivyArgs(input), { env: trivyFreezeEnv({ ...process.env, TRIVY_DISABLE_VEX_NOTICE: "true" }) });
      base.durationMs = r.durationMs;
      base.rawPath = await saveRaw(ctx.rawDir, "trivy", input.fixture, r.stdout);
      const parsed = parseRaw(r.stdout, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
      // --quiet 를 쓰지 않는다. 로그를 끄면 경고가 남지 않는다(결과는 표준 출력이라 로그와 섞이지 않는다).
      base.diagnostics = mergeDiagnostics(parsed.diagnostics, executionDiagnostics(r, logIssues(r.stderr, "stderr")));
    } catch (e) {
      base.diagnostics = executionDiagnostics(exitInfo(e));
      base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
    }
    return base;
  },
};
