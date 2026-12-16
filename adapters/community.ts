// 커뮤니티 도구 어댑터 — CycloneDX 를 내는 CLI 도구를 코드 없이 manifest 한 항목으로 등재한다.
// "명령 실행 → CycloneDX(stdout 또는 파일) → parseCycloneDX" 공통 흐름을 config 로 채우는 팩토리와,
// adapters/community-tools.json 을 읽어 어댑터 배열로 바꾸는 로더를 제공한다.
// CycloneDX 가 아니거나 특수한 빌드 준비가 필요한 도구는 기존처럼 전용 어댑터(adapters/<tool>.ts)를 쓴다.
import path from "node:path";
import os from "node:os";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput, Grade, Axis } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { run, runTolerant, which, saveRaw } from "./util.js";
import { logger } from "../core/log.js";

export interface CyclonedxToolConfig {
  tool: string;
  binary?: string; // 실행 파일 이름(기본 tool). available=which(binary).
  grade?: Grade; // 기본 1(자동 재현)
  produces?: Axis[]; // 기본 ["component","license"] — 생성 도구는 취약점 평가 항목에서 채점하지 않는다.
  supportedKinds: InputKind[];
  // 실행 인자(실행 파일 제외). output=file 이면 outFile(임시 출력 경로)이 넘어온다.
  args: (input: FixtureInput, outFile?: string) => string[];
  output?: "stdout" | "file"; // 기본 stdout. file 이면 임시 디렉토리에 출력을 받게 하고 읽는다.
  versionArgs?: string[]; // 기본 ["--version"]
  versionRegex?: RegExp; // 기본 첫 x.y.z
  env?: NodeJS.ProcessEnv;
  tolerant?: boolean; // 비정상 종료라도 stdout 을 쓰는 도구(runTolerant)
}

/** "명령 실행 → CycloneDX → parseCycloneDX" 형태의 어댑터를 config 로 만든다. */
export function makeCyclonedxAdapter(cfg: CyclonedxToolConfig): Adapter {
  const binary = cfg.binary ?? cfg.tool;
  const grade: Grade = cfg.grade ?? 1;
  const output = cfg.output ?? "stdout";
  const exec = cfg.tolerant ? runTolerant : run;

  // raw(CycloneDX json)에서 ToolOutput 을 복원한다. run 과 score(재채점)가 공유한다.
  const parseRaw = (rawContent: string, fixture: string): ToolOutput => {
    const base: ToolOutput = {
      tool: cfg.tool, toolVersion: "unknown", fixture, axis: "component", grade,
      components: [], vulnerabilities: [], durationMs: 0,
    };
    const parsed = parseCycloneDX(JSON.parse(rawContent));
    base.components = parsed.components;
    base.vulnerabilities = parsed.vulnerabilities;
    return base;
  };

  return {
    tool: cfg.tool,
    grade,
    produces: cfg.produces ?? ["component", "license"],
    supports: (kind: InputKind) => cfg.supportedKinds.includes(kind),
    available: () => which(binary),
    parseRaw,

    async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
      const ver = await runTolerant(binary, cfg.versionArgs ?? ["--version"], { env: cfg.env })
        .then((r) => `${r.stdout} ${r.stderr}`.match(cfg.versionRegex ?? /v?(\d+\.\d+\.\d+)/)?.[1] ?? "unknown")
        .catch(() => "unknown");
      const base: ToolOutput = {
        tool: cfg.tool,
        toolVersion: ver,
        fixture: input.fixture,
        axis: "component",
        grade,
        components: [],
        vulnerabilities: [],
        durationMs: 0,
      };
      let tmp: string | undefined;
      try {
        let content: string;
        if (output === "file") {
          tmp = await mkdtemp(path.join(os.tmpdir(), `scab-${cfg.tool}-`));
          const outFile = path.join(tmp, "bom.cdx.json");
          const r = await exec(binary, cfg.args(input, outFile), { env: cfg.env });
          base.durationMs = r.durationMs;
          content = await readFile(outFile, "utf8");
        } else {
          const r = await exec(binary, cfg.args(input), { env: cfg.env });
          base.durationMs = r.durationMs;
          content = r.stdout;
        }
        if (!content.trim()) throw new Error("빈 출력");
        base.rawPath = await saveRaw(ctx.rawDir, cfg.tool, input.fixture, content);
        const parsed = parseRaw(content, input.fixture);
        base.components = parsed.components;
        base.vulnerabilities = parsed.vulnerabilities;
      } catch (e) {
        base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
      } finally {
        if (tmp) await rm(tmp, { recursive: true, force: true });
      }
      return base;
    },
  };
}

// manifest 항목 — 메인테이너가 adapters/community-tools.json 에 추가하는 형식(CONTRIBUTING.md 참조).
// install 은 러너가 쓰지 않고 PR 미리보기 CI 만 사용한다(러너에 도구 설치).
interface CommunityToolEntry {
  tool: string;
  kinds: InputKind[];
  produces?: Axis[];
  install?: string;
  cmd: string; // 첫 토큰 = 실행 파일. {src}=스캔 대상 경로, {out}=출력 파일 경로(output=file).
  cmdByKind?: Partial<Record<InputKind, string>>; // 입력 종류별 명령(없으면 cmd)
  output?: "stdout" | "file";
}

const TOOL_NAME = /^[a-z0-9][a-z0-9._-]*$/; // CI 셸 안전과 raw 파일명 안전을 위한 이름 제한

/** manifest(community-tools.json)를 읽어 어댑터 배열로 바꾼다. 파일이 없거나 비어 있으면 빈 배열. */
export async function loadManifestAdapters(manifestPath: string): Promise<Adapter[]> {
  let entries: unknown;
  try {
    entries = JSON.parse(await readFile(manifestPath, "utf8"));
  } catch {
    return []; // manifest 없음 — 커뮤니티 도구 미등재
  }
  if (!Array.isArray(entries)) return [];
  const adapters: Adapter[] = [];
  for (const raw of entries as CommunityToolEntry[]) {
    const bad = (why: string): void => logger.warn(`community-tools: ${why} — 항목을 건너뜁니다: ${JSON.stringify(raw?.tool ?? raw)}`);
    if (!raw?.tool || !TOOL_NAME.test(raw.tool)) { bad("tool 이름이 없거나 형식([a-z0-9._-]) 위반"); continue; }
    if (!Array.isArray(raw.kinds) || raw.kinds.length === 0) { bad("kinds 가 비어 있음"); continue; }
    if (typeof raw.cmd !== "string" || !raw.cmd.trim()) { bad("cmd 가 없음"); continue; }
    const output = raw.output ?? "stdout";
    const templates = [raw.cmd, ...Object.values(raw.cmdByKind ?? {})].filter((t): t is string => typeof t === "string");
    if (output === "file" && templates.some((t) => !t.includes("{out}"))) { bad("output=file 인데 {out} 이 없는 명령이 있음"); continue; }
    if (templates.some((t) => !t.includes("{src}"))) { bad("{src} 가 없는 명령이 있음"); continue; }
    const binary = raw.cmd.trim().split(/\s+/)[0]!;
    adapters.push(makeCyclonedxAdapter({
      tool: raw.tool,
      binary,
      supportedKinds: raw.kinds,
      produces: raw.produces,
      output,
      args: (input, outFile) => {
        const tpl = raw.cmdByKind?.[input.kind] ?? raw.cmd;
        const tokens = tpl.trim().split(/\s+/);
        // 첫 토큰은 실행 파일(binary 와 같아야 한다) — 인자만 치환해 돌려준다.
        return tokens.slice(1).map((t) => t.replaceAll("{src}", input.path).replaceAll("{out}", outFile ?? ""));
      },
    }));
  }
  return adapters;
}
