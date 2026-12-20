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
import os from "node:os";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { cp, rm, mkdir, readFile, writeFile, access } from "node:fs/promises";
import { constants as FS } from "node:fs";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput, ToolIssue } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { run, runTolerant, saveRaw, toolsBin, which, errorDetail } from "./util.js";
import { combineDiagnostics, executionDiagnostics, exitInfo, cycloneDxIssues, issue, mergeDiagnostics } from "./diagnostics.js";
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
// Go 모듈 캐시. 실행 사이에 유지해 같은 모듈을 다시 받지 않는다(아래 ortGoEnv 참조).
const GO_MODCACHE = process.env.SCAB_ORT_GOMODCACHE ?? path.join(os.homedir(), ".cache", "scab-ort-gomod");

/**
 * ORT GoMod 가 실행하는 go 명령의 환경.
 * ORT 101.0.0 GoMod 는 기본값(forceDirectGoProxy=true)에서 실행마다 빈 GOPATH 를 새로 만들고 GOPROXY=direct 로
 * 모든 모듈을 각 저장소(git)에서 직접 받는다(GoMod.kt GoModConfig 설명: 모듈 프록시가 .info 의 Origin 을 주지 않을 때를
 * 대비해 VCS 정보를 정확히 얻으려는 선택). 이 방식은 실제 애플리케이션 규모에서 감당하기 어렵다. app-caddy(모듈 그래프 595개)는
 * 20분 제한에 두 번 걸렸고, go-midsize 는 저장소 연결 끊김(git fetch 의 RPC failed)이나 직접 받은 압축본이 go.sum 과
 * 다르다는 검증 실패로 해석이 매번 실패해 컴포넌트를 하나도 내지 못했다.
 *
 * 그래서 forceDirectGoProxy=false 로 끄고 Go 의 기본 모듈 프록시와 체크섬 데이터베이스를 쓴다(GOPROXY, GOSUMDB 는 Go 기본값,
 * go.dev/ref/mod "Module proxies", "Checksum database"). 정답 도출(truth/_lib/go.sh)도 같은 프록시를 쓴다. 결과에는 영향이
 * 없다. ORT 가 내는 모듈과 버전은 go mod graph, go mod why, go list 가 go.mod 와 go.sum 만으로 정하고, 받은 내용은 어느
 * 경로로 받든 go.sum 해시로 검증된다. 달라질 수 있는 것은 패키지의 VCS 정보(.info 의 Origin)뿐이고 채점은 이를 쓰지 않는다.
 * Go 모듈은 선언 라이선스를 내지 않아(GoMod.kt declaredLicenses = emptySet) 라이선스 평가 항목도 같다.
 * 모듈 캐시(GOMODCACHE)는 이 어댑터 전용 경로에 두고 실행 사이에 유지한다. 캐시 내용도 go.sum 으로 검증되므로 결과에
 * 영향이 없고, -modcacherw 로 쓰기 가능하게 둬 rm -rf 로 지울 수 있다.
 * TLS: macOS 의 go 는 시스템 키체인을 신뢰하고, 그 밖의 OS 에서는 SSL_CERT_FILE(측정 환경의 CA 묶음)을 읽는다. 따로 넘길 것은 없다.
 */
export function ortGoEnv(modcache: string = GO_MODCACHE): Record<string, string> {
  return {
    GOPROXY: "https://proxy.golang.org",
    GOSUMDB: "sum.golang.org",
    GONOSUMDB: "",
    GONOPROXY: "",
    GOPRIVATE: "",
    GOMODCACHE: modcache,
    GOFLAGS: "-modcacherw",
  };
}

/**
 * analyze 인자. recommended 프로필은 두 가지를 더한다(scanner 단계는 소스 다운로드와 ScanCode 로 매우 느려 넣지 않는다).
 *  - 저장소 설정의 범위(scope) 제외: ORT 문서(Repository Configuration, "Excluding Scopes")와 ORT 101.0.0 examples/*.ort.yml 의
 *    패턴을 합친 설정 파일을 fixture 밖(작업 디렉토리)에 만들어 --repository-configuration-file 로 넘긴다.
 *    CycloneDX 리포터는 제외된 패키지를 리포트에서 뺀다(excluded 로 표시된 것도 채점에서 빠진다).
 *  - GradleInspector 의 javaVersion: 빌드가 요구하는 JDK(profile.ts requiredJdk)가 있으면 그 판을 준다.
 *    GradleInspector.kt(101.0.0) 설명대로 javaHome 보다 우선하며, 해당 Temurin 을 내려받아 쓴다.
 */
export async function ortAnalyzeArgs(src: string, out: string, repoConfig: string | undefined, profile: Profile = runProfile()): Promise<{ args: string[]; settings?: Record<string, string> }> {
  // forceDirectGoProxy=false: GOPROXY=direct 와 빈 GOPATH 를 쓰지 않고 ortGoEnv 의 환경을 그대로 쓴다(ortGoEnv 설명 참조).
  const props = ["-P", "ort.analyzer.allowDynamicVersions=true", "-P", "ort.analyzer.packageManagers.GoMod.options.forceDirectGoProxy=false"];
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
  base.diagnostics = mergeDiagnostics({ toolIssues: cycloneDxIssues(JSON.parse(rawContent)) }, undefined);
  return base;
}

/**
 * analyzer-result.json 의 issues 요약. 위치(프로젝트, 패키지, 의존성 그래프)가 판마다 달라 issues 키를 모두 찾는다.
 * severity 가 없으면 ORT 의 기본값 ERROR 로 본다. HINT 는 뺀다.
 */
export function ortResultIssues(result: unknown): ToolIssue[] {
  const out: ToolIssue[] = [];
  const add = (v: unknown): void => {
    if (Array.isArray(v)) return v.forEach(add);
    if (!v || typeof v !== "object") return;
    const o = v as { message?: unknown; severity?: unknown; source?: unknown };
    if (typeof o.message !== "string") return Object.values(v).forEach(add);
    const severity = String(o.severity ?? "ERROR").toUpperCase();
    if (severity === "HINT") return;
    // 예외 전문이 붙은 메시지는 첫 줄만 남긴다.
    out.push(issue(severity === "WARNING" ? "warning" : "error", "analyzer", `${typeof o.source === "string" ? `${o.source}: ` : ""}${o.message.split("\n")[0]}`));
  };
  const walk = (v: unknown): void => {
    if (!v || typeof v !== "object") return;
    for (const [k, child] of Object.entries(v)) (k === "issues" ? add : walk)(child);
  };
  walk(result);
  return out;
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
    const env = { ...process.env, ...ortGoEnv(), JAVA_HOME, PATH: `${path.join(JAVA_HOME, "bin")}:${TOOLS_VENV_BIN}:${process.env.PATH ?? ""}` };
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
      let exit: ReturnType<typeof exitInfo> = {};
      try {
        exit = { stderr: (await run(ORT_BIN, analyze.args, { env, cwd: work, timeoutMs: 20 * 60 * 1000 })).stderr };
      } catch (e) {
        exit = exitInfo(e);
        // 종료 코드 2 는 해석하지 못한 의존성 같은 이슈가 기준 심각도를 넘었다는 뜻이고, 결과 파일은 정상으로 쓴다.
        // 그 결과가 도구의 실제 출력이므로 채점한다(일부 의존성을 놓친 것은 미탐으로 드러난다).
        if (!(isOrtIssueExit(e) && existsSync(path.join(out, "analyzer-result.json")))) throw e;
      }
      // 작업 디렉토리를 지우기 전에 analyzer 가 보고한 이슈를 읽는다(CycloneDX 리포트에는 없다).
      const issues = await readFile(path.join(out, "analyzer-result.json"), "utf8")
        .then((s) => ortResultIssues(JSON.parse(s)))
        .catch(() => [issue("warning", "analyzer", "analyzer-result.json 의 issues 를 읽지 못했다")]);
      // 종료 코드 2 는 이슈 요약이 대신하므로, 이슈를 못 읽은 때도 남도록 ERROR 로 둔다.
      base.diagnostics = executionDiagnostics(exit, issues);
      // report: analyzer 결과를 CycloneDX 로 표현 → report/bom.cyclonedx.json
      await run(ORT_BIN, ["report", "-i", path.join(out, "analyzer-result.json"), "-o", rep, "-f", "CycloneDX"], { env, cwd: work, timeoutMs: 10 * 60 * 1000 });
      base.durationMs = Date.now() - started;
      const content = await readFile(path.join(rep, "bom.cyclonedx.json"), "utf8");
      base.rawPath = await saveRaw(ctx.rawDir, "ort", input.fixture, content);
      const parsed = parseRaw(content, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
      base.diagnostics = mergeDiagnostics(parsed.diagnostics, base.diagnostics);
    } catch (e) {
      // analyze 의 이슈를 두고 실패한 단계(report 등)의 종료 상태를 더한다.
      base.diagnostics = combineDiagnostics(base.diagnostics, executionDiagnostics(exitInfo(e)));
      base.error = ortErrorMessage(e);
      base.errorDetail = errorDetail(e);
    } finally {
      await rm(work, { recursive: true, force: true });
    }
    return base;
  },
};
