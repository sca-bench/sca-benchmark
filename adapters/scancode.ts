// ScanCode Toolkit 어댑터 — 소스 파일을 직접 읽어 라이선스를 검출(파일 단위, 라이선스 평가 항목의 권위 도구).
// 검출된 파일별 SPDX 표현식을 모아 합성 컴포넌트 하나로 만들어 기대 라이선스 집합과 비교한다.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readFile, rm, mkdir, access } from "node:fs/promises";
import { constants as FS } from "node:fs";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput } from "../core/schema.js";
import { normalizeLicense } from "../core/normalize.js";
import { runTolerant, saveRaw } from "./util.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const VENV_BIN = process.env.SCAB_TOOLS_VENV ?? path.join(ROOT, ".tools-venv", "bin");
const SCANCODE = path.join(VENV_BIN, "scancode");
const LIBMAGIC = process.env.SCAB_LIBMAGIC ?? "/opt/homebrew/opt/libmagic/lib";

// SPDX 표현식에서 라이선스 식별자만 뽑는다(연산자와 scancode 전용 LicenseRef 는 버린다).
function spdxIds(expr: string | undefined | null, into: Set<string>): void {
  if (!expr) return;
  for (const tok of expr.split(/\s+|\(|\)/)) {
    const t = tok.trim();
    if (!t || /^(AND|OR|WITH)$/i.test(t)) continue;
    if (/^LicenseRef-/i.test(t)) continue; // scancode 전용 참조(표준 SPDX 아님)
    into.add(normalizeLicense(t));
  }
}

// raw(scancode json)에서 ToolOutput 을 복원한다. 검출 라이선스를 합성 컴포넌트 하나에 담는다.
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "scancode", toolVersion: "unknown", fixture, axis: "license", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const j = JSON.parse(rawContent) as { files?: { type?: string; detected_license_expression_spdx?: string }[] };
  const lic = new Set<string>();
  for (const f of j.files ?? []) {
    if (f.type !== "file") continue;
    spdxIds(f.detected_license_expression_spdx, lic);
  }
  // 검출된 라이선스 집합을 합성 컴포넌트 하나에 담는다(fixture 단위 라이선스 검출 평가).
  base.components = [{ purl: `pkg:generic/${fixture}@1.0.0`, name: fixture, version: "1.0.0", licenses: [...lic], scope: "direct" }];
  return base;
}

export const scancodeAdapter: Adapter = {
  tool: "scancode",
  grade: 1,
  produces: ["license"],
  optIn: true, // 파일 단위 라이선스 fixture(tools 로 명시)에서만 실행.
  supports: (kind: InputKind) => kind === "source",
  parseRaw,
  async available(): Promise<boolean> {
    try {
      await access(SCANCODE, FS.X_OK);
      return true;
    } catch {
      return false;
    }
  },

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const env = { ...process.env, DYLD_LIBRARY_PATH: LIBMAGIC };
    const ver = await runTolerant(SCANCODE, ["--version"], { env }).then((r) => r.stdout.match(/ScanCode version:?\s+(\S+)/i)?.[1] ?? "unknown").catch(() => "unknown");
    const base: ToolOutput = {
      tool: "scancode",
      toolVersion: ver,
      fixture: input.fixture,
      axis: "license",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };
    const outFile = path.join(ctx.rawDir, `${input.fixture}__scancode.tmp.json`);
    try {
      await mkdir(ctx.rawDir, { recursive: true });
      const r = await runTolerant(SCANCODE, ["--license", "--json-pp", outFile, input.path], { env, timeoutMs: 15 * 60 * 1000 });
      base.durationMs = r.durationMs;
      const content = await readFile(outFile, "utf8");
      base.rawPath = await saveRaw(ctx.rawDir, "scancode", input.fixture, content);
      base.components = parseRaw(content, input.fixture).components;
    } catch (e) {
      base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
    } finally {
      await rm(outFile, { force: true });
    }
    return base;
  },
};
