// cdxgen 어댑터 — 소스에서 CycloneDX SBOM(컴포넌트 + 라이선스)을 생성한다.
// maven 등에선 cdxgen 이 실제 빌드를 유발해 원본에 산출물(target 등)을 남기므로 사본에서 실행한다(원본 보존).
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readFile, rm, cp, mkdir } from "node:fs/promises";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { run, which, saveRaw, parseCdxgenVersion } from "./util.js";

// 사본 작업 디렉토리(원본 보존). bomlens 와 동일 방침.
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WORK = path.join(ROOT, ".cdxgen-work");

// raw(CycloneDX json)에서 ToolOutput 을 복원한다. cdxgen 은 컴포넌트·라이선스만 낸다(취약점 없음).
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "cdxgen", toolVersion: "unknown", fixture, axis: "component", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const parsed = parseCycloneDX(JSON.parse(rawContent));
  base.components = parsed.components;
  base.models = parsed.models;
  return base;
}

export const cdxgenAdapter: Adapter = {
  tool: "cdxgen",
  grade: 1,
  produces: ["component", "license", "aibom"],
  supports: (kind: InputKind) => kind === "source" || kind === "image",
  available: () => which("cdxgen"),
  parseRaw,

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const ver = await run("cdxgen", ["--version"]).then((r) => parseCdxgenVersion(r.stdout)).catch(() => "unknown");
    const base: ToolOutput = {
      tool: "cdxgen",
      toolVersion: ver,
      fixture: input.fixture,
      axis: "component",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };
    // cdxgen 은 파일로 출력하므로 임시 파일에 받아 읽는다.
    const outFile = path.join(ctx.rawDir, `${input.fixture}__cdxgen.tmp.json`);
    // 빌드 산출물이 원본을 더럽히지 않게 사본에서 스캔한다.
    const work = path.join(WORK, `${input.fixture}-${Date.now()}`);
    const src = path.join(work, "src");
    try {
      let scanArgs: string[];
      if (input.kind === "image") {
        // 컨테이너 이미지: cdxgen -t oci <image>. 사본 불필요(이미지 참조를 그대로 스캔).
        scanArgs = ["-t", "oci", "--spec-version", "1.6", "-o", outFile, input.path];
      } else {
        // 소스: 빌드 산출물이 원본을 더럽히지 않게 사본에서 스캔한다.
        await mkdir(work, { recursive: true });
        await cp(input.path, src, { recursive: true });
        // AI 모델 파일 fixture 는 AI 유형(-t ai)으로 돌린다. 이 유형이 모델 파일 인벤토리를 만든다.
        const ai = input.axes?.includes("aibom") ? ["-t", "ai"] : [];
        scanArgs = [...ai, "-r", "--spec-version", "1.6", "-o", outFile, src];
      }
      // 라이선스는 가져온다. maven 등에선 cdxgen 이 빌드를 유발하므로 사본에서 돈다.
      const r = await run("cdxgen", scanArgs, { env: { ...process.env, FETCH_LICENSE: "true", CDXGEN_DEBUG_MODE: "quiet" } });
      base.durationMs = r.durationMs;
      const content = await readFile(outFile, "utf8");
      base.rawPath = await saveRaw(ctx.rawDir, "cdxgen", input.fixture, content);
      const parsedRaw = parseRaw(content, input.fixture);
      base.components = parsedRaw.components;
      base.models = parsedRaw.models;
    } catch (e) {
      base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
    } finally {
      await rm(outFile, { force: true });
      await rm(work, { recursive: true, force: true });
    }
    return base;
  },
};
