// cdxgen 어댑터 — 소스에서 CycloneDX SBOM(컴포넌트 + 라이선스)을 생성한다.
// maven 등에선 cdxgen 이 실제 빌드를 유발해 원본에 산출물(target 등)을 남기므로 사본에서 실행한다(원본 보존).
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readFile, rm, cp, mkdir } from "node:fs/promises";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { run, which, saveRaw, parseCdxgenVersion, errorSummary, errorDetail, requireJavaArchive } from "./util.js";
import { executionDiagnostics, exitInfo, cycloneDxIssues, logIssues, mergeDiagnostics } from "./diagnostics.js";
import { runProfile, requiredJdk, CDXGEN_JDK_IMAGES, type Profile } from "./profile.js";

// 사본 작업 디렉토리(원본 보존). bomlens 와 동일 방침.
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WORK = path.join(ROOT, ".cdxgen-work");

/**
 * recommended 프로필에서 쓸 cdxgen 공식 JDK 이미지. 빌드가 특정 JDK 를 요구하는 Gradle 입력(툴체인 선언, 옛 wrapper)이면
 * 그 JDK 를 담은 공식 이미지를 고른다. cdxgen 문서(docs/ADVANCED.md "Legacy dotnet and Java projects",
 * "Scenario B: legacy Java project")가 특정 런타임이 필요한 Java 프로젝트에 권하는 방법이다.
 * 대안인 -t javaNN 은 sdkman 이 필요해 호스트 설치본에서는 쓰지 않는다. 고를 이미지가 없으면 undefined(호스트 실행).
 */
export async function cdxgenJdkImage(input: FixtureInput, profile: Profile = runProfile()): Promise<{ image: string; jdk: number; why: string } | undefined> {
  if (profile !== "recommended" || input.kind !== "source" || input.axes?.includes("aibom")) return undefined;
  const need = await requiredJdk(input.path);
  const image = need ? CDXGEN_JDK_IMAGES[need.version] : undefined;
  return need && image ? { image, jdk: need.version, why: need.why } : undefined;
}

/**
 * 컨테이너 안의 cdxgen 실행 인자(docker run). 작업 디렉토리(사본과 출력)를 /work 로 붙인다.
 * TLS 가로채기 환경: 호스트의 NODE_EXTRA_CA_CERTS(PEM)와 SCAB_JAVA_TRUSTSTORE(JKS)가 있으면 읽기 전용으로 붙여
 * Node 와 JVM(Gradle, Maven)이 신뢰하게 한다. JAVA_TOOL_OPTIONS 는 이미지가 이미 쓰므로 JDK_JAVA_OPTIONS 로 넘긴다.
 */
export function cdxgenDockerArgs(image: string, work: string, env: NodeJS.ProcessEnv = process.env): string[] {
  const args = ["run", "--rm", "-v", `${work}:/work`, "-w", "/work/src", "-e", "FETCH_LICENSE=true", "-e", "CDXGEN_DEBUG_MODE=quiet"];
  const ca = env.NODE_EXTRA_CA_CERTS?.trim();
  if (ca) args.push("-v", `${ca}:/scab-ca/ca.pem:ro`, "-e", "NODE_EXTRA_CA_CERTS=/scab-ca/ca.pem");
  const ts = env.SCAB_JAVA_TRUSTSTORE?.trim();
  if (ts) {
    const pw = env.SCAB_JAVA_TRUSTSTORE_PASSWORD ?? "changeit";
    args.push("-v", `${ts}:/scab-ca/truststore.jks:ro`, "-e", `JDK_JAVA_OPTIONS=-Djavax.net.ssl.trustStore=/scab-ca/truststore.jks -Djavax.net.ssl.trustStorePassword=${pw}`);
  }
  args.push(image, "-r", "--spec-version", "1.6", "-o", "/work/out/bom.json", "/work/src");
  return args;
}

// raw(CycloneDX json)에서 ToolOutput 을 복원한다. cdxgen 은 컴포넌트·라이선스만 낸다(취약점 없음).
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "cdxgen", toolVersion: "unknown", fixture, axis: "component", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const parsed = parseCycloneDX(JSON.parse(rawContent));
  base.components = parsed.components;
  base.models = parsed.models;
  base.diagnostics = mergeDiagnostics({ toolIssues: cycloneDxIssues(JSON.parse(rawContent)) }, undefined);
  return base;
}

export const cdxgenAdapter: Adapter = {
  tool: "cdxgen",
  grade: 1,
  produces: ["component", "license", "aibom"],
  supports: (kind: InputKind) => kind === "source" || kind === "image" || kind === "binary",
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
      } else if (input.kind === "binary") {
        // Java 아카이브: cdxgen 의 jar 유형(-t jar, PROJECT_TYPES 의 "JAR" 행: jar, war, ear)으로 파일 하나를 스캔한다.
        // 빌드를 부르지 않으므로 사본이 필요 없다. 그 밖의 바이너리는 cdxgen 이 다루는 유형이 없어 미지원으로 돌린다.
        requireJavaArchive("cdxgen", input.path);
        scanArgs = ["-t", "jar", "--spec-version", "1.6", "-o", outFile, input.path];
      } else {
        // 소스: 빌드 산출물이 원본을 더럽히지 않게 사본에서 스캔한다.
        await mkdir(work, { recursive: true });
        await cp(input.path, src, { recursive: true });
        // AI 모델 파일 fixture 는 AI 유형(-t ai)으로 돌린다. 이 유형이 모델 파일 인벤토리를 만든다.
        const ai = input.axes?.includes("aibom") ? ["-t", "ai"] : [];
        scanArgs = [...ai, "-r", "--spec-version", "1.6", "-o", outFile, src];
      }
      // recommended 프로필: 빌드가 요구하는 JDK 를 담은 공식 이미지에서 돈다(sha256 고정, 같은 cdxgen 13.9.0).
      const jdk = await cdxgenJdkImage(input);
      let content: string;
      let logs: { stdout: string; stderr: string };
      if (jdk) {
        base.settings = { image: jdk.image, jdk: String(jdk.jdk), why: jdk.why };
        await mkdir(path.join(work, "out"), { recursive: true });
        const r = await run("docker", cdxgenDockerArgs(jdk.image, work), { timeoutMs: 30 * 60 * 1000 });
        base.durationMs = r.durationMs;
        logs = r;
        content = await readFile(path.join(work, "out", "bom.json"), "utf8");
      } else {
        // 라이선스는 가져온다. maven 등에선 cdxgen 이 빌드를 유발하므로 사본에서 돈다.
        const r = await run("cdxgen", scanArgs, { env: { ...process.env, FETCH_LICENSE: "true", CDXGEN_DEBUG_MODE: "quiet" } });
        base.durationMs = r.durationMs;
        logs = r;
        content = await readFile(outFile, "utf8");
      }
      base.rawPath = await saveRaw(ctx.rawDir, "cdxgen", input.fixture, content);
      const parsedRaw = parseRaw(content, input.fixture);
      base.components = parsedRaw.components;
      base.models = parsedRaw.models;
      // cdxgen 은 SBOM 을 파일로 쓰므로 경고는 표준 출력과 표준 오류 어디에나 나올 수 있다.
      base.diagnostics = mergeDiagnostics(parsedRaw.diagnostics, executionDiagnostics({ stderr: logs.stderr }, logIssues(`${logs.stdout}\n${logs.stderr}`)));
    } catch (e) {
      base.diagnostics = executionDiagnostics(exitInfo(e));
      base.error = errorSummary(e);
      base.errorDetail = errorDetail(e);
    } finally {
      await rm(outFile, { force: true });
      await rm(work, { recursive: true, force: true });
    }
    return base;
  },
};
