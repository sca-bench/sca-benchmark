// BomLens 어댑터 — sbom-tools scan-sbom.sh(OSS). cdxgen + build-prep 로 빌드 환경을 구성해 전이까지 해석.
// Docker 필요. build-prep 가 소스에 설치 부산물을 만들므로 사본을 만들어 스캔한다(원본 보존).
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { cp, rm, mkdir, readFile, access, readdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import type { Adapter, FixtureInput, AdapterCtx, InputKind } from "./types.js";
import type { ToolOutput, NormalizedVuln } from "../core/schema.js";
import { parseCycloneDX } from "../core/cyclonedx.js";
import { normalizeLicense } from "../core/normalize.js";
import { run, which, saveRaw, errorSummary, errorDetail, type RunResult } from "./util.js";
import { combineDiagnostics, executionDiagnostics, exitInfo, cycloneDxIssues, logIssues, mergeDiagnostics, rawIssue, safeIssues } from "./diagnostics.js";
import { bomlensFreezeEnv } from "./vulndb.js";
import { runProfile, type Profile } from "./profile.js";

/** Android Gradle 프로젝트인가(루트나 한 단계 아래 모듈의 빌드 스크립트가 com.android 플러그인을 쓰는가). */
export async function isAndroidProject(dir: string): Promise<boolean> {
  const scripts = ["build.gradle", "build.gradle.kts"];
  const dirs = [dir, ...(await readdir(dir, { withFileTypes: true }).catch(() => [])).filter((d) => d.isDirectory() && !d.name.startsWith(".")).map((d) => path.join(dir, d.name))];
  for (const d of dirs) {
    for (const s of scripts) {
      const text = await readFile(path.join(d, s), "utf8").catch(() => "");
      if (/com\.android\.(application|library)/.test(text)) return true;
    }
  }
  return false;
}

/**
 * recommended 프로필의 BomLens 환경 변수. Android 소스 스캔에 BOMLENS_ANDROID_R8=1 을 준다: R8 로 축소한 릴리스
 * 변형을 빌드해 R8 이 클래스를 하나도 남기지 않은 라이브러리를 뺀다(docs/reference/docker-image.md 의 opt-in 스위치).
 * 이 스위치를 모르는 판은 변수를 무시한다. R8 빌드가 실패하거나 시간을 넘기면 BomLens 가 기본 동작으로 돌아간다(같은 문서).
 */
export async function bomlensProfileEnv(input: FixtureInput, profile: Profile = runProfile()): Promise<Record<string, string>> {
  if (profile !== "recommended" || input.kind !== "source") return {};
  return (await isAndroidProject(input.path)) ? { BOMLENS_ANDROID_R8: "1" } : {};
}

// BomLens 보안 리포트(--security)는 Trivy sbom 결과(json)다. 취약점과 고칠 버전을 뽑는다.
// --reachability(1.13.3 부터)를 켜면 finding 마다 bomlens:reachability 객체가 붙는다
// ({state, justification, ...}). state 가 not_affected 면 호출되지 않음, exploitable 이면 호출됨이다.
interface BomlensReachability { state?: string; justification?: string }
export function parseSecurity(json: unknown): NormalizedVuln[] {
  const j = (json ?? {}) as {
    Results?: { Vulnerabilities?: { VulnerabilityID?: string; FixedVersion?: string; Severity?: string; PkgIdentifier?: { PURL?: string }; "bomlens:reachability"?: BomlensReachability }[] }[];
  };
  const out: NormalizedVuln[] = [];
  const seen = new Set<string>();
  for (const res of j.Results ?? []) {
    for (const v of res.Vulnerabilities ?? []) {
      const cve = v.VulnerabilityID;
      if (!cve) continue;
      const key = `${cve}|${v.PkgIdentifier?.PURL ?? ""}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const r = v["bomlens:reachability"]?.state;
      const reachable = r === "not_affected" ? false : r === "exploitable" ? true : undefined;
      out.push({ cve: cve.toUpperCase(), affectedPurl: v.PkgIdentifier?.PURL, fixedVersion: v.FixedVersion || undefined, severity: v.Severity, ...(reachable === undefined ? {} : { reachable }) });
    }
  }
  return out;
}

// bomlens opt-in 이미지의 _scancode.json(scancode --license 형식)에서 파일 라이선스 SPDX 를 모은다.
// 내부 엔진은 ScanCode 지만, bomlens 를 통해 나온 결과를 실측해 통합 과정의 이상까지 벤치마크한다.
function scancodeLicenses(rawContent: string): string[] {
  const j = JSON.parse(rawContent) as { files?: { type?: string; detected_license_expression_spdx?: string }[] };
  const lic = new Set<string>();
  for (const f of j.files ?? []) {
    if (f.type !== "file") continue;
    for (const tok of (f.detected_license_expression_spdx ?? "").split(/\s+|\(|\)/)) {
      const t = tok.trim();
      if (!t || /^(AND|OR|WITH)$/i.test(t) || /^LicenseRef-/i.test(t)) continue;
      lic.add(normalizeLicense(t));
    }
  }
  return [...lic];
}

const IS_WIN = process.platform === "win32";
// Windows 순정 셸엔 HOME 이 없어 USERPROFILE·homedir 로 폴백한다. macOS/Linux 는 HOME 이 항상 있어 기존 경로 불변.
const HOME = process.env.HOME ?? process.env.USERPROFILE ?? os.homedir();
// 저장소가 sbom-tools 에서 bomlens 로 개명됐다. 새 이름을 먼저 찾고 옛 이름은 하위호환으로 남긴다.
// 둘 다 없으면 새 이름을 돌려준다(available 이 false 가 되고 오류 메시지도 새 경로를 가리킨다).
function defaultScanSh(): string {
  const candidates = ["bomlens", "sbom-tools"].map((repo) => path.join(HOME, "projects", repo, "scripts", "scan-sbom.sh"));
  return candidates.find((p) => existsSync(p)) ?? candidates[0]!;
}
const SCAN_SH = process.env.SCAB_BOMLENS_SCAN_SH ?? defaultScanSh();
const SBOM_TOOLS_DIR = path.dirname(path.dirname(SCAN_SH));
// Docker Desktop 파일 공유 경로(/Users 하위)여야 컨테이너가 마운트할 수 있다. 프로젝트 안에 작업 디렉토리를 둔다.
// new URL(...).pathname 은 Windows 에서 /C:/... 로 깨져 fileURLToPath 를 쓴다(POSIX 결과는 동일).
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
// Windows Docker Desktop 은 공유 드라이브가 달라, 작업 디렉토리를 SCAB_BOMLENS_WORK 로 옮길 수 있게 한다.
const WORK = process.env.SCAB_BOMLENS_WORK ?? path.join(ROOT, ".bomlens-work");
const VERSION = "1.0.0";

// Windows 에서 scan-sbom.sh(bash 스크립트)를 돌릴 Git bash 를 찾는다(IS_WIN 일 때만 호출됨).
// 우선순위: SCAB_BOMLENS_BASH → where bash(WSL·앱별칭 제외) → where git 으로 유도 → 알려진 설치 위치.
// where bash 첫 항목을 그대로 쓰면 C:\Windows\System32\bash.exe(WSL 런처)나 WindowsApps(앱 별칭)를
// 잡아, WSL bash 가 scan-sbom.sh 의 C:\ 경로를 자기 파일시스템으로 읽어 실패한다. 그 둘을 걸러낸다.
// execFile 은 Windows 에서 확장자 없는 "bash" 를 PATH 해석하지 못할 수 있어, 전체 경로를 얻는다.
async function resolveBash(): Promise<string> {
  if (process.env.SCAB_BOMLENS_BASH) return process.env.SCAB_BOMLENS_BASH;
  try {
    const r = await run("where", ["bash"]);
    const c = r.stdout.split(/\r?\n/).map((s) => s.trim())
      .filter((p) => p && !/\\System32\\/i.test(p) && !/\\WindowsApps\\/i.test(p))[0];
    if (c) return c; // WSL·앱별칭을 뺀 첫 Git bash(예: C:\Program Files\Git\bin\bash.exe)
  } catch { /* PATH 에 bash 없음 → git 유도로 */ }
  try {
    // Git for Windows 는 설치 시 <root>\cmd 를 PATH 에 넣어 where git 이 성공한다. 거기서 bash 를 유도한다.
    const r = await run("where", ["git"]);
    const git = r.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0];
    if (git) {
      const root = path.dirname(path.dirname(git)); // <root>\cmd\git.exe → <root>
      for (const rel of [["bin", "bash.exe"], ["usr", "bin", "bash.exe"]]) {
        const cand = path.join(root, ...rel);
        try { await access(cand); return cand; } catch { /* 다음 후보 */ }
      }
    }
  } catch { /* git 없음 → 알려진 위치로 */ }
  for (const c of ["C:\\Program Files\\Git\\bin\\bash.exe", "C:\\Program Files (x86)\\Git\\bin\\bash.exe"]) {
    try { await access(c); return c; } catch { /* 다음 후보 */ }
  }
  return "bash.exe"; // 마지막 시도(실패 시 run 이 던지고 base.error 로 흡수)
}

// scan-sbom.sh 를 실행한다. Windows 는 bash.exe 경유, 그 외(macOS/Linux)는 직접 실행(기존과 동일).
async function runScan(args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv; timeoutMs?: number }): Promise<RunResult> {
  if (IS_WIN) {
    const bash = await resolveBash();
    // Git bash 는 정슬래시 경로를 받는다(백슬래시는 이스케이프로 오인될 수 있어 정규화).
    // 스크립트 경로뿐 아니라 경로 인자(--output-dir, --target 값)도 정규화한다. 플래그·fixture 이름·버전엔
    // 백슬래시가 없어 무영향이므로 인자 전체에 일괄 적용해도 안전하다. cwd 는 문자열로 bash 에 전달되지 않고
    // Node spawn 이 OS 레벨에서 처리하므로(Windows 는 정/백슬래시 모두 허용) 원형을 유지한다.
    const norm = (s: string): string => s.replace(/\\/g, "/");
    return run(bash, [norm(SCAN_SH), ...args.map(norm)], opts);
  }
  return run(SCAN_SH, args, opts);
}

// 측정할 BomLens 릴리스. SCAB_BOMLENS_TAG(예: 1.13.2)를 주면 본 이미지와 opt-in 이미지(펌웨어, deep-license)를
// 모두 그 태그로 고정한다. scan-sbom.sh 기본값은 :latest 라, 고정하지 않으면 기록한 버전과 실제로 돈 이미지가 어긋난다.
// SCAB_BOMLENS_IMAGE 는 본 이미지만 바꾸는 옛 방식으로 남긴다(태그가 있으면 태그가 우선).
const TAG = process.env.SCAB_BOMLENS_TAG?.trim() || undefined;
const REGISTRY = "ghcr.io/sktelecom";

/** scan-sbom.sh 에 넘길 이미지 환경변수. 태그 고정이면 opt-in 이미지까지 같은 태그로 묶는다. */
export function bomlensImageEnv(tag = TAG, legacyImage = process.env.SCAB_BOMLENS_IMAGE): Record<string, string> {
  if (tag) {
    return {
      SBOM_SCANNER_IMAGE: `${REGISTRY}/bomlens:${tag}`,
      SBOM_FIRMWARE_IMAGE: `${REGISTRY}/bomlens-firmware:${tag}`,
      // scan-sbom.sh 는 SBOM_DEEP_LICENSE_IMAGE 가 없으면 SBOM_SCANNER_IMAGE 로 떨어진다. 본 이미지에는
      // ScanCode 가 없으므로(1.13.2 부터 분리) 명시해야 한다.
      SBOM_DEEP_LICENSE_IMAGE: `${REGISTRY}/bomlens-deep-license:${tag}`,
    };
  }
  return legacyImage ? { SBOM_SCANNER_IMAGE: legacyImage } : {};
}

/** scan-sbom.sh 가 옵션을 아는지 본다(인자 처리 case 문에 그 옵션이 있는가). */
async function scanShSupports(flag: string): Promise<boolean> {
  try {
    return (await readFile(SCAN_SH, "utf8")).includes(`${flag})`);
  } catch {
    return false;
  }
}

/** 실행한 본 이미지의 digest(앞 12자리). 없으면 undefined. */
async function imageDigest(image: string): Promise<string | undefined> {
  try {
    const r = await run("docker", ["image", "inspect", "--format", "{{index .RepoDigests 0}}", image]);
    return r.stdout.trim().split("@")[1]?.slice(0, 19); // "sha256:" + 12자리
  } catch {
    return undefined;
  }
}

/**
 * BomLens 버전. 태그 고정이면 "태그 (digest)" 를, 아니면 저장소 git 태그를 기록한다
 * (scan-sbom.sh 에 버전 플래그가 없어서). 후자는 실제로 돈 :latest 이미지와 다를 수 있다.
 */
async function bomlensVersion(): Promise<string> {
  if (TAG) {
    const d = await imageDigest(`${REGISTRY}/bomlens:${TAG}`);
    return d ? `${TAG} (${d})` : TAG;
  }
  try {
    const r = await run("git", ["-C", SBOM_TOOLS_DIR, "describe", "--tags", "--always"]);
    return r.stdout.trim() || "unknown";
  } catch {
    return "unknown";
  }
}

// raw 에서 ToolOutput 을 복원한다. 두 형식을 모두 받는다:
//   - 합본 {bom, security}: bom 에서 컴포넌트, security 에서 취약점을 복원한다(현재 run 이 저장하는 형식).
//   - 단독 bom(CycloneDX): 컴포넌트만 복원한다. 옛 raw 는 bom 만 저장해 취약점은 복원할 수 없다(빈 배열).
function parseRaw(rawContent: string, fixture: string): ToolOutput {
  const base: ToolOutput = {
    tool: "bomlens", toolVersion: "unknown", fixture, axis: "component", grade: 1,
    components: [], vulnerabilities: [], durationMs: 0,
  };
  const j = JSON.parse(rawContent) as Record<string, unknown>;
  const isCombined = j && typeof j === "object" && "bom" in j;
  const bom = isCombined ? j.bom : j;
  const parsedBom = parseCycloneDX(bom);
  base.components = parsedBom.components;
  base.models = parsedBom.models;
  if (isCombined && j.security) base.vulnerabilities = parseSecurity(j.security);
  // opt-in 이미지의 --deep-license 는 _scancode.json(파일 단위 라이선스)을 낸다. 합본에 있으면 합성 컴포넌트로
  // 담아 파일 라이선스를 채점한다(scancode 어댑터와 같은 형식이지만 bomlens 통합 결과를 실측).
  if (isCombined && j.scancode) {
    const lic = scancodeLicenses(JSON.stringify(j.scancode));
    if (lic.length) base.components.push({ purl: `pkg:generic/${fixture}@1.0.0`, name: fixture, version: "1.0.0", licenses: lic, scope: "direct" });
  }
  // 요청한 보조 결과가 없거나 깨졌으면 run 이 auxiliary 에 적는다. 정상 실행의 raw 에는 이 키가 없다.
  const aux = (j as { auxiliary?: unknown } | null)?.auxiliary;
  base.diagnostics = mergeDiagnostics({
    toolIssues: safeIssues(() => [
      ...cycloneDxIssues(bom),
      ...Object.entries(aux && typeof aux === "object" && !Array.isArray(aux) ? aux : {})
        .filter(([, state]) => state === "missing" || state === "invalid")
        .map(([name, state]) => rawIssue("error", "auxiliary", `${name} 결과 ${state === "invalid" ? "파싱 실패" : "누락"}`)),
    ]),
  }, undefined);
  return base;
}

/** 보조 결과를 읽는다. 파일이 없는 것(missing)과 JSON 이 깨진 것(invalid)을 구분한다. */
export async function readAuxiliary(file: string): Promise<{ value: unknown; state?: "missing" | "invalid" }> {
  const text = await readFile(file, "utf8").catch(() => undefined);
  if (text === undefined) return { value: null, state: "missing" };
  try {
    return { value: JSON.parse(text) };
  } catch {
    return { value: null, state: "invalid" };
  }
}

export const bomlensAdapter: Adapter = {
  tool: "bomlens",
  grade: 1,
  produces: ["component", "license", "vulnerability", "aibom"],
  supports: (kind: InputKind) => kind === "source" || kind === "image" || kind === "binary" || kind === "firmware",
  parseRaw,
  async available(): Promise<boolean> {
    if (!(await which("docker"))) return false;
    try {
      await access(SCAN_SH); // 파일 존재 = test -f 와 동의, 크로스플랫폼(외부 spawn 없음).
      return true;
    } catch {
      return false;
    }
  },

  async run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput> {
    const base: ToolOutput = {
      tool: "bomlens",
      toolVersion: await bomlensVersion(),
      fixture: input.fixture,
      axis: "component",
      grade: 1,
      components: [],
      vulnerabilities: [],
      durationMs: 0,
    };
    const work = path.join(WORK, `${input.fixture}-${Date.now()}`);
    const src = path.join(work, "src");
    const out = path.join(work, "out");
    // 스캔 실행의 로그. 뒤의 파일이나 단계가 실패해도 앞선 실행의 경고를 남기려고 밖에 둔다.
    const logs = { stdout: "", stderr: "" };
    const record = (r: RunResult): void => {
      logs.stdout += `${r.stdout}\n`;
      logs.stderr += `${r.stderr}\n`;
    };
    const logDiagnostics = () => executionDiagnostics({ stderr: logs.stderr }, logIssues(`${logs.stdout}\n${logs.stderr}`));
    try {
      await mkdir(out, { recursive: true });
      const started = Date.now();
      // SCAB_BOMLENS_DEEP_LICENSE 를 켜면 --deep-license(ScanCode 파일 단위 라이선스)를 추가한다(source 전용).
      const deepLicense = process.env.SCAB_BOMLENS_DEEP_LICENSE ? ["--deep-license"] : [];
      // 펌웨어 opt-in 이미지(bomlens-firmware)는 v1.12.0 부터 arm64 로도 발행되므로 호스트 아키텍처 그대로 돈다.
      // (예전에는 amd64 를 강제했는데, arm64 호스트에서 에뮬레이션으로 돌아 이미지 안의 syft 가 비정상 종료했다.)
      // Windows 의 docker 마운트 경로 변환(MSYS)은 scan-sbom.sh 가 MSYS 감지로 docker 호출마다 자체 처리하므로
      // (bomlens 쪽 수정, main 3a35d27) 어댑터에서 MSYS_NO_PATHCONV 를 주입하지 않는다.
      // 재현성: 1.15.1 부터 BomLens 는 호스트의 Maven(~/.m2)과 Gradle 캐시를 읽기 전용으로 쓰고, 1.13.7 부터 Trivy DB 를
      // 호스트 폴더(~/.cache/bomlens/trivy)에 캐시한다. 기계마다 결과와 DB 날짜가 달라지지 않게 둘 다 끄거나 고정한다.
      // SCAB_BOMLENS_TRIVY_CACHE 를 주면 그 폴더를, 없으면 작업 디렉토리 안의 폴더를 Trivy 캐시로 쓴다(회차 단위로 비운다).
      const profileEnv = await bomlensProfileEnv(input);
      if (Object.keys(profileEnv).length) base.settings = { ...profileEnv };
      const env = {
        ...process.env,
        FETCH_LICENSE: "true",
        BOMLENS_MAVEN_USER_REPOSITORY: "false",
        BOMLENS_GRADLE_USER_CACHE: "false",
        SBOM_TRIVY_CACHE: process.env.SCAB_BOMLENS_TRIVY_CACHE ?? path.join(WORK, ".trivy-cache"),
        // 동결(SCAB_VULN_DB_DIR) 중이면 다른 취약점 도구와 같은 날의 Trivy DB 사본을 갱신 없이 쓴다(위 캐시 설정을 덮어쓴다).
        ...(await bomlensFreezeEnv(WORK)),
        ...bomlensImageEnv(),
        ...profileEnv,
      };
      // 도달성 fixture 에서는 판정을 켠다. 이 옵션을 모르는 판(1.13.2 이하)에 넘기면 스캔이 실패하므로,
      // 실행할 scan-sbom.sh 가 옵션을 아는 경우에만 넘긴다.
      const reach = input.axes?.includes("reachability") && (await scanShSupports("--reachability")) ? ["--reachability"] : [];
      const common = ["--project", input.fixture, "--version", VERSION, "--generate-only", "--security", ...deepLicense, ...reach, "--output-dir", out];
      if (input.axes?.includes("aibom")) {
        // AI 모델 파일 fixture: --model-file 은 파일 하나씩 받는다. 파일마다 실행해 구성요소를 한 CycloneDX 로 모은다.
        const files = (await readdir(input.path)).filter((f) => !f.startsWith(".")).sort();
        // 문서 수준 정보(metadata, version, serialNumber)는 첫 파일의 결과를 쓴다. 버리면 SBOM 품질에서
        // 도구가 내는 타임스탬프와 도구 정보까지 없는 것으로 잡힌다. 루트 구성요소는 파일마다 달라 뺀다.
        let merged: { bomFormat: string; specVersion: string; metadata?: Record<string, unknown>; components: unknown[]; dependencies: unknown[] } | undefined;
        for (const f of files) {
          const proj = `${input.fixture}-${f.replace(/[^A-Za-z0-9]+/g, "-")}`;
          const r = await runScan(["--model-file", path.join(input.path, f), "--project", proj, "--version", VERSION, "--generate-only", "--output-dir", out], { env, timeoutMs: 10 * 60 * 1000 });
          record(r);
          const one = JSON.parse(await readFile(path.join(out, `${proj}_${VERSION}`, `${proj}_${VERSION}_bom.json`), "utf8")) as { specVersion?: string; metadata?: Record<string, unknown>; components?: unknown[]; dependencies?: unknown[] };
          if (!merged) {
            const { component: _root, ...metadata } = one.metadata ?? {};
            merged = { ...one, bomFormat: "CycloneDX", specVersion: one.specVersion ?? "1.6", metadata, components: [], dependencies: [] };
          }
          merged.components.push(...(one.components ?? []));
          merged.dependencies.push(...(one.dependencies ?? []));
        }
        merged ??= { bomFormat: "CycloneDX", specVersion: "1.6", components: [], dependencies: [] };
        base.durationMs = Date.now() - started;
        const combined = JSON.stringify({ bom: merged, security: null, scancode: null });
        base.rawPath = await saveRaw(ctx.rawDir, "bomlens", input.fixture, combined);
        const parsed = parseRaw(combined, input.fixture);
        base.components = parsed.components;
        base.models = parsed.models;
        base.diagnostics = mergeDiagnostics(parsed.diagnostics, logDiagnostics());
        return base;
      }
      if (input.kind === "image" || input.kind === "binary" || input.kind === "firmware") {
        // 이미지·바이너리·펌웨어: --target <path>. image=post-process syft, binary(ELF)=BINARY 모드,
        // firmware(.squashfs 등)=FIRMWARE 모드(scan-sbom.sh 가 is_firmware 로 자동 진입, unblob+cve-bin-tool opt-in SBOM_FIRMWARE_IMAGE). 사본 불필요.
        record(await runScan(["--target", input.path, ...common], { env, timeoutMs: 25 * 60 * 1000 }));
      } else {
        // 소스: --target 없이 SOURCE 모드(build-prep + cdxgen). build-prep 가 소스에 부산물을 만들어 사본에서 돈다.
        await cp(input.path, src, { recursive: true });
        record(await runScan(common, { cwd: src, env, timeoutMs: 25 * 60 * 1000 }));
      }
      base.durationMs = Date.now() - started;
      const dir = path.join(out, `${input.fixture}_${VERSION}`);
      const content = await readFile(path.join(dir, `${input.fixture}_${VERSION}_bom.json`), "utf8");
      const bom = JSON.parse(content);
      // 보안 리포트(--security)와 파일 라이선스(_scancode.json, opt-in 이미지)를 함께 읽어 raw 에 합본 저장한다.
      const auxiliary: Record<string, string> = {};
      const sec = await readAuxiliary(path.join(dir, `${input.fixture}_${VERSION}_security.json`));
      const security = sec.value;
      if (sec.state) auxiliary.security = sec.state; // --security 를 늘 주므로 없으면 문제다.
      const sc = await readAuxiliary(path.join(dir, `${input.fixture}_${VERSION}_scancode.json`));
      const scancode = sc.value;
      // 파일 라이선스는 --deep-license 를 준 때만 있어야 한다.
      if (sc.state === "invalid" || (sc.state === "missing" && deepLicense.length)) auxiliary.scancode = sc.state;
      // 해석 품질 정보: 점수 변동의 원인(정적/빌드 경로, 실패한 단계, 결과 완전성 등급)을 가를 수 있게 raw 에 함께 둔다.
      // 1.15.2 부터 {P}_{V}_scan.log 가 생긴다. 오류 메시지는 마지막 세 줄뿐이라 로그 끝부분을 보존한다.
      let completeness: unknown = null;
      try {
        completeness = JSON.parse(await readFile(path.join(dir, `${input.fixture}_${VERSION}_completeness.json`), "utf8"));
      } catch {
        /* 완전성 리포트 없음(옛 판) */
      }
      let scanLogTail: string | null = null;
      try {
        scanLogTail = (await readFile(path.join(dir, `${input.fixture}_${VERSION}_scan.log`), "utf8")).split(/\r?\n/).slice(-80).join("\n");
      } catch {
        /* 스캔 로그 없음(옛 판) */
      }
      const combined = JSON.stringify({ bom, security, scancode, completeness, scanLogTail, ...(Object.keys(auxiliary).length ? { auxiliary } : {}) });
      base.rawPath = await saveRaw(ctx.rawDir, "bomlens", input.fixture, combined);
      const parsed = parseRaw(combined, input.fixture);
      base.components = parsed.components;
      base.vulnerabilities = parsed.vulnerabilities;
      base.models = parsed.models;
      base.diagnostics = mergeDiagnostics(parsed.diagnostics, logDiagnostics());
    } catch (e) {
      base.diagnostics = combineDiagnostics(logDiagnostics(), executionDiagnostics(exitInfo(e)));
      base.error = errorSummary(e);
      base.errorDetail = errorDetail(e);
    } finally {
      await rm(work, { recursive: true, force: true });
    }
    return base;
  },
};
