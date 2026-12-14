// ORT(OSS Review Toolkit, Linux Foundation) 어댑터 — analyze 로 빌드 시스템 의존성을 해석하고
// report 로 CycloneDX SBOM(컴포넌트 + 선언 라이선스)을 낸다. ORT 를 독립 도구로 직접
// 실행해 측정한다.
// analyzer 는 매니페스트/lockfile 을 빌드 도구(mvn, go, npm 등)로 해석하므로 빌드 부산물 대비 사본에서 실행한다.
// 라이선스 스캔(ort scan, ScanCode 백엔드)은 소스 다운로드가 필요하고 매우 느려 v1 에서는 쓰지 않는다
// (선언 라이선스만 낸다). 취약점(ort advise)도 v1 범위 밖이라 produces 에 vulnerability 를 넣지 않는다.
//
// 호스트 도구 사전조건: ORT 는 bomlens 처럼 Docker 를 쓰지 않고 호스트의 빌드 도구를 그대로 실행한다.
// 그래서 각 생태계의 표준 도구가 호스트 PATH 에 있어야 그 fixture 를 해석한다 — node/npm, mvn, gradle,
// go, cargo, 그리고 PIP 해석용 python-inspector(pipx 로 설치, requirements 를 푸는 ORT 의 보조 도구).
// 도구가 없으면 해당 fixture 만 오류로 건너뛴다(다른 호스트 실행 도구와 같은 조건). 사전조건은 docs/roadmap-tools.md 참조.
import path from "node:path";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { cp, rm, mkdir, readFile, writeFile, access } from "node:fs/promises";
import { constants as FS } from "node:fs";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { run, runTolerant, saveRaw, toolsBin, which } from "./util.js";
import { runProfile, requiredJdk, ortRepositoryConfig, type Profile } from "./profile.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
// ORT 바이너리: SCAB_ORT_BIN > 고정 버전 설치 경로(install-tools.sh) > PATH 의 ort 순으로 찾는다.
const ORT_BIN = process.env.SCAB_ORT_BIN ?? (toolsBin() ? path.join(toolsBin()!, "ort") : "ort");
// ORT 94 부터 Java 25 로 컴파일돼 나온다(class 69). 있으면 25 를, 없으면 옛 기본값 21 을 쓴다.
const JAVA_HOME = process.env.SCAB_ORT_JAVA_HOME ?? ["/opt/homebrew/opt/openjdk@25", "/opt/homebrew/opt/openjdk@21"].find((p) => existsSync(p)) ?? "/opt/homebrew/opt/openjdk@21";
// ORT 가 Gradle 프로젝트를 분석할 때 띄우는 Gradle 은 ORT 자신의 JVM(Java 25)을 쓰는데, Gradle 8.x 는
// Java 25 를 지원하지 않는다(class file major version 69). GradleInspector 에 별도 JDK 를 준다.
const GRADLE_JAVA_HOME = process.env.SCAB_ORT_GRADLE_JAVA_HOME ?? ["/opt/homebrew/opt/openjdk@17", "/opt/homebrew/opt/openjdk@21"].find((p) => existsSync(p));
// CycloneDX 리포터는 비표준 라이선스 이름을 만나면 라이선스 텍스트를 채우려 scancode-license-data 를
// 실행한다. 이 스크립트는 scancode 어댑터의 venv(.tools-venv/bin)에 이미 있어 PATH 에 얹어 재사용한다.
const TOOLS_VENV_BIN = process.env.SCAB_TOOLS_VENV ?? path.join(ROOT, ".tools-venv", "bin");
const WORK = path.join(ROOT, ".ort-work");

/**
 * analyze 인자. recommended 프로필은 두 가지를 더한다(scanner 단계는 소스 다운로드와 ScanCode 로 매우 느려 넣지 않는다).
 *  - 저장소 설정의 범위(scope) 제외: ORT 문서(Repository Configuration, "Excluding Scopes")와 ORT 101.0.0 examples/*.ort.yml 의
 *    패턴을 합친 설정 파일을 fixture 밖(작업 디렉토리)에 만들어 --repository-configuration-file 로 넘긴다.
 *    CycloneDX 리포터는 제외된 패키지를 리포트에서 뺀다(excluded 로 표시된 것도 채점에서 빠진다).
 *  - GradleInspector 의 javaVersion: 빌드가 요구하는 JDK(profile.ts requiredJdk)가 있으면 그 판을 준다.
 *    GradleInspector.kt(101.0.0) 설명대로 javaHome 보다 우선하며, 해당 Temurin 을 내려받아 쓴다.
 */
export async function ortAnalyzeArgs(src: string, out: string, repoConfig: string | undefined, profile: Profile = runProfile()): Promise<{ args: string[]; settings?: Record<string, string> }> {
  const props = ["-P", "ort.analyzer.allowDynamicVersions=true"];
  if (GRADLE_JAVA_HOME) props.push("-P", `ort.analyzer.packageManagers.GradleInspector.options.javaHome=${GRADLE_JAVA_HOME}`);
  const tail = ["-i", src, "-o", out, "-f", "JSON"];
  if (profile !== "recommended") return { args: [...props, "analyze", ...tail] };
  const settings: Record<string, string> = {};
  const jdk = await requiredJdk(src);
  if (jdk) {
    props.push("-P", `ort.analyzer.packageManagers.GradleInspector.options.javaVersion=${jdk.version}`);
    settings.gradleJavaVersion = String(jdk.version);
    settings.gradleJavaWhy = jdk.why;
  }
  const repo = repoConfig ? ["--repository-configuration-file", repoConfig] : [];
  if (repoConfig) settings.repositoryConfiguration = "scope excludes from ORT examples/*.ort.yml";
  return { args: [...props, "analyze", ...tail, ...repo], settings };
}

// raw(ORT CycloneDX report)에서 ToolOutput 을 복원한다. run 과 score 가 공유한다.
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "ort", toolVersion: "unknown", fixture, axis: "component", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const parsed = parseCycloneDX(JSON.parse(rawContent));
  base.components = parsed.components;
  base.vulnerabilities = parsed.vulnerabilities;
  return base;
}

/** ORT 가 이슈 때문에 종료 코드 2 로 끝났는가(실행 자체의 실패와 구분한다). */
export function isOrtIssueExit(e: unknown): boolean {
  return (e as { code?: unknown }).code === 2;
}

/** 오류 문구에서 JVM 경고 줄을 빼고 마지막 줄들을 남긴다(경고만 남으면 원인이 보이지 않는다). */
export function ortErrorMessage(e: unknown): string {
  const lines = (e as Error).message.split("\n").map((l) => l.trim()).filter((l) => l && !/^WARNING:/.test(l));
  return lines.slice(-3).join(" ").slice(0, 200);
}

export const ortAdapter: Adapter = {
  tool: "ort",
  grade: 1,
  produces: ["component", "license"],
  supports: (kind: InputKind) => kind === "source",
  parseRaw,
  async available(): Promise<boolean> {
    try {
      if (path.isAbsolute(ORT_BIN)) await access(ORT_BIN, FS.X_OK);
      else if (!(await which(ORT_BIN))) return false;
      await access(path.join(JAVA_HOME, "bin", "java"), FS.X_OK);
      return true;
    } catch {
      return false;
    }
  },

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const env = { ...process.env, JAVA_HOME, PATH: `${path.join(JAVA_HOME, "bin")}:${TOOLS_VENV_BIN}:${process.env.PATH ?? ""}` };
    const ver = await runTolerant(ORT_BIN, ["--version"], { env })
      .then((r) => r.stdout.trim().split("\n").pop()?.trim() ?? "unknown")
      .catch(() => "unknown");
    const base: ToolOutput = {
      tool: "ort",
      toolVersion: ver,
      fixture: input.fixture,
      axis: "component",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };
    const work = path.join(WORK, `${input.fixture}-${input.fixture.length}`);
    const src = path.join(work, "src");
    const out = path.join(work, "out");
    const rep = path.join(work, "report");
    try {
      await rm(work, { recursive: true, force: true });
      await mkdir(work, { recursive: true });
      await cp(input.path, src, { recursive: true });
      const started = Date.now();
      // analyze: 빌드 시스템에서 의존성 그래프와 선언 라이선스를 해석 → analyzer-result.json
      // allowDynamicVersions: lockfile 이 없는 입력(npm-nolock 등)에서 ORT 는 기본적으로 해석을 거부한다.
      // 이를 켜야 빌드 도구로 전이까지 해석한다(cdxgen/bomlens 가 nolock 을 해석하는 것과 같은 조건).
      // lockfile 이 있으면 버전이 이미 고정돼 이 옵션은 결과에 영향을 주지 않는다.
      let repoConfig: string | undefined;
      if (runProfile() === "recommended") {
        repoConfig = path.join(work, "ort-repository-config.yml");
        await writeFile(repoConfig, ortRepositoryConfig());
      }
      const analyze = await ortAnalyzeArgs(src, out, repoConfig);
      if (analyze.settings && Object.keys(analyze.settings).length) base.settings = analyze.settings;
      try {
        await run(ORT_BIN, analyze.args, { env, cwd: work, timeoutMs: 20 * 60 * 1000 });
      } catch (e) {
        // 종료 코드 2 는 해석하지 못한 의존성 같은 이슈가 기준 심각도를 넘었다는 뜻이고, 결과 파일은 정상으로 쓴다.
        // 그 결과가 도구의 실제 출력이므로 채점한다(일부 의존성을 놓친 것은 미탐으로 드러난다).
        if (!(isOrtIssueExit(e) && existsSync(path.join(out, "analyzer-result.json")))) throw e;
      }
      // report: analyzer 결과를 CycloneDX 로 표현 → report/bom.cyclonedx.json
      await run(ORT_BIN, ["report", "-i", path.join(out, "analyzer-result.json"), "-o", rep, "-f", "CycloneDX"], { env, cwd: work, timeoutMs: 10 * 60 * 1000 });
      base.durationMs = Date.now() - started;
      const content = await readFile(path.join(rep, "bom.cyclonedx.json"), "utf8");
      base.rawPath = await saveRaw(ctx.rawDir, "ort", input.fixture, content);
      const parsed = parseRaw(content, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
    } catch (e) {
      base.error = ortErrorMessage(e);
    } finally {
      await rm(work, { recursive: true, force: true });
    }
    return base;
  },
};
