// syft 어댑터 — 소스/바이너리/이미지에서 CycloneDX SBOM(컴포넌트 + 선언 라이선스)을 생성한다.
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { run, which, saveRaw } from "./util.js";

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

// raw(CycloneDX json)에서 ToolOutput 을 복원한다. run 과 score 가 공유한다.
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "syft", toolVersion: "unknown", fixture, axis: "component", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const parsed = parseCycloneDX(JSON.parse(rawContent));
  base.components = parsed.components;
  base.vulnerabilities = parsed.vulnerabilities;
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
      const r = await run("syft", [syftTarget(input), "-o", "cyclonedx-json", "-q"]);
      base.durationMs = r.durationMs;
      base.rawPath = await saveRaw(ctx.rawDir, "syft", input.fixture, r.stdout);
      const parsed = parseRaw(r.stdout, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
    } catch (e) {
      base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
    }
    return base;
  },
};
