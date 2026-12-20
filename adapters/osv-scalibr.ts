// OSV-SCALIBR 어댑터 — Google 의 인벤토리 추출 엔진(osv-scanner v2 의 백엔드). 소스 매니페스트,
// 설치본, 바이너리(Go buildinfo 등), 컨테이너 이미지(apk/deb/rpm)에서 컴포넌트를 추출해 CycloneDX 로 낸다.
// 취약점 매칭은 기본 실행에서 하지 않아 생성기로 둔다(vulnerability 평가 항목 채점 제외).
import os from "node:os";
import path from "node:path";
import { mkdtemp, mkdir, cp, readFile, rm } from "node:fs/promises";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { runTolerant, which, saveRaw, type RunResult } from "./util.js";
import { executionDiagnostics, cycloneDxIssues, logIssues, mergeDiagnostics } from "./diagnostics.js";
import { runProfile, type Profile } from "./profile.js";

/**
 * recommended 프로필의 플러그인 인자(소스 입력만). OSV-SCALIBR README 는 기본으로 "recommended" 플러그인만 돌고
 * --plugins= 로 더 켤 수 있다고 하고, docs/supported_inventory_types.md 의 Enrichers 표가 pom.xml 과
 * requirements.txt 의 전이 의존성 해석 플러그인을 싣는다(pomxml 은 unsafe 표시라 --allow-unsafe-plugins 가 필요하다).
 * "default" 는 플래그 없이 도는 기본 세트와 같다(0.5.4 에서 py-pinned, java-maven, go-mod, node-lock 결과가 같음을 확인).
 * 같은 엔진을 쓰는 osv-scanner 가 Maven 전이 해석을 기본으로 켜는 것과 조건을 맞춘다. 네트워크(deps.dev)가 필요하다.
 */
export const SCALIBR_RECOMMENDED_PLUGINS = "default,transitivedependency/pomxml,transitivedependency/requirements";
export function scalibrPluginArgs(input: FixtureInput, profile: Profile = runProfile()): string[] {
  if (profile !== "recommended" || input.kind !== "source") return [];
  return [`--plugins=${SCALIBR_RECOMMENDED_PLUGINS}`, "--allow-unsafe-plugins"];
}

// raw(CycloneDX json)에서 ToolOutput 을 복원한다. run 과 score 가 공유한다.
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "osv-scalibr", toolVersion: "unknown", fixture, axis: "component", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const parsed = parseCycloneDX(JSON.parse(rawContent));
  base.components = parsed.components;
  base.vulnerabilities = parsed.vulnerabilities;
  base.diagnostics = mergeDiagnostics({ toolIssues: cycloneDxIssues(JSON.parse(rawContent)) }, undefined);
  return base;
}

export const osvScalibrAdapter: Adapter = {
  tool: "osv-scalibr",
  grade: 1,
  produces: ["component", "binary-firmware"],
  supports: (kind: InputKind) => kind !== "sbom",
  available: () => which("scalibr"),
  parseRaw,

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const ver = await runTolerant("scalibr", ["--version"])
      .then((r) => (r.stdout + r.stderr).match(/v?(\d+\.\d+\.\d+)/)?.[1] ?? "unknown")
      .catch(() => "unknown");

    const base: ToolOutput = {
      tool: "osv-scalibr",
      toolVersion: ver,
      fixture: input.fixture,
      axis: "component",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };

    // scalibr 는 결과를 stdout 이 아니라 -o 로 지정한 파일에 쓴다. 임시 디렉토리에 받아 읽는다.
    const tmp = await mkdtemp(path.join(os.tmpdir(), "scalibr-"));
    const outFile = path.join(tmp, "out.cdx.json");
    // 추출 오류가 있어도 부분 결과를 파일에 쓸 수 있어 runTolerant 로 받고 파일로 판정한다.
    const scan = async (args: string[]): Promise<RunResult & { content: string }> => {
      const r = await runTolerant("scalibr", [...args, "-o", `cdx-json=${outFile}`]);
      return { ...r, content: await readFile(outFile, "utf8").catch(() => "") };
    };
    try {
      let res: RunResult & { content: string };
      if (input.kind === "image") {
        // 원격 이미지를 직접 받아 스캔한다(go-containerregistry, docker 데몬 불필요).
        res = await scan(["--remote-image", input.path]);
        // 멀티 아키텍처 인덱스나 비공개 이미지는 원격 조회가 실패할 수 있다. 로컬 docker 에 있으면
        // docker save 타르볼로 폴백해 실제 로컬 이미지를 스캔한다(배포물 기준 유지).
        if (!res.content.trim() && (await which("docker"))) {
          const tar = path.join(tmp, "image.tar");
          const t0 = Date.now();
          await runTolerant("docker", ["save", input.path, "-o", tar]);
          const fb = await scan(["--image-tarball", tar]);
          res = { ...fb, durationMs: res.durationMs + (Date.now() - t0) };
        }
      } else if (input.kind === "binary" || input.kind === "firmware") {
        // --root 는 디렉토리만 받는다. 단일 파일은 격리 디렉토리로 복사해 스캔한다
        // (바이너리 fixture 의 go.mod 등 소스 파일과 섞이지 않게).
        const iso = path.join(tmp, "iso");
        await mkdir(iso, { recursive: true });
        await cp(input.path, path.join(iso, path.basename(input.path)));
        res = await scan(["--root", iso]);
      } else {
        const plugins = scalibrPluginArgs(input);
        if (plugins.length) base.settings = { plugins: SCALIBR_RECOMMENDED_PLUGINS, allowUnsafePlugins: "true" };
        res = await scan(["--root", input.path, ...plugins]);
      }
      base.durationMs = res.durationMs;
      // scalibr 의 로그는 [WARN], [ERROR] 표시 없이 나올 수 있어 종료 상태와 표준 오류 끝부분도 남긴다.
      base.diagnostics = executionDiagnostics(res, logIssues(res.stderr, "stderr"));
      const content = res.content;
      if (!content.trim()) throw new Error(res.stderr.split("\n").slice(-2).join(" ").slice(0, 200) || "빈 출력");
      base.rawPath = await saveRaw(ctx.rawDir, "osv-scalibr", input.fixture, content);
      const parsed = parseRaw(content, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
      base.diagnostics = mergeDiagnostics(parsed.diagnostics, base.diagnostics);
    } catch (e) {
      base.error = (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
    } finally {
      await rm(tmp, { recursive: true, force: true }).catch(() => {});
    }
    return base;
  },
};
