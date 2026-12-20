// 어댑터 공용 유틸 — 명령 실행, 버전 조회, 원시 출력 저장.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { writeFile, mkdir } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { existsSync, readFileSync } from "node:fs";
import { exitInfo } from "./diagnostics.js";

const pexec = promisify(execFile);

export interface RunResult {
  stdout: string;
  stderr: string;
  durationMs: number;
  // runTolerant 가 채운다. 정상 종료면 exitCode 0.
  exitCode?: number;
  signal?: string;
  timedOut?: boolean;
}

/** 명령을 실행해 stdout 을 돌려준다. 큰 SBOM 대비 버퍼를 넉넉히 둔다. */
export async function run(
  cmd: string,
  args: string[],
  opts: { cwd?: string; env?: NodeJS.ProcessEnv; timeoutMs?: number } = {},
): Promise<RunResult> {
  const started = Date.now();
  const { stdout, stderr } = await pexec(cmd, args, {
    cwd: opts.cwd,
    env: opts.env ?? process.env,
    maxBuffer: 256 * 1024 * 1024,
    timeout: opts.timeoutMs ?? 20 * 60 * 1000,
  });
  return { stdout, stderr, durationMs: Date.now() - started };
}

/** 종료코드가 0이 아니어도 stdout 을 돌려준다(osv-scanner, dependency-check 는 발견 시 비정상 종료).
 * 종료 코드, 신호, 시간 초과를 구별해 함께 돌려준다. */
export async function runTolerant(
  cmd: string,
  args: string[],
  opts: { cwd?: string; env?: NodeJS.ProcessEnv; timeoutMs?: number } = {},
): Promise<RunResult> {
  const started = Date.now();
  const timeout = opts.timeoutMs ?? 20 * 60 * 1000;
  try {
    const { stdout, stderr } = await pexec(cmd, args, {
      cwd: opts.cwd,
      env: opts.env ?? process.env,
      maxBuffer: 256 * 1024 * 1024,
      timeout,
    });
    return { stdout, stderr, durationMs: Date.now() - started, exitCode: 0 };
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string };
    // 비정상 종료라도 stdout 이 있으면(발견 결과) 그대로 쓴다. 정말 실패면 stdout 이 비어 호출부에서 걸린다.
    const durationMs = Date.now() - started;
    return { ...exitInfo(e, durationMs, timeout), stdout: err.stdout ?? "", stderr: err.stderr ?? "", durationMs };
  }
}

/** 명령 존재 여부. Windows 는 where, 그 외는 POSIX command -v. 성공/실패는 종료코드로만 판정. */
export async function which(cmd: string): Promise<boolean> {
  try {
    if (process.platform === "win32") await pexec("where", [cmd]);
    else await pexec("sh", ["-c", `command -v ${cmd}`]);
    return true;
  } catch {
    return false;
  }
}

/** 원시 출력을 results/raw 아래에 저장하고 경로를 돌려준다. */
export async function saveRaw(
  rawDir: string,
  tool: string,
  fixture: string,
  content: string,
): Promise<string> {
  await mkdir(rawDir, { recursive: true });
  const file = path.join(rawDir, `${fixture}__${tool}.rawbom.json`);
  await writeFile(file, content);
  return file;
}

/**
 * cdxgen --version 출력에서 cdxgen 자신의 버전을 읽는다. 출력은 "CycloneDX Generator x.y.z" 줄 뒤에
 * "Runtime: Node.js, Version: a.b.c" 줄이 붙어, 마지막 토큰을 읽으면 Node.js 버전이 잡힌다(1회차 기록 오류의 원인).
 */
export function parseCdxgenVersion(stdout: string): string {
  const plain = stdout.replace(/\x1b\[[0-9;]*m/g, "");
  return plain.match(/CycloneDX Generator\s+v?(\d+\.\d+\.\d+)/)?.[1] ?? "unknown";
}

/**
 * 고정 버전 도구 설치 경로의 bin(scripts/install-tools.sh 가 채운다). 없으면 undefined —
 * 그때는 전역 PATH 의 도구를 그대로 쓴다(기존 동작).
 */
export function toolsBin(): string | undefined {
  const home = process.env.SCAB_TOOLS_HOME ?? path.join(os.homedir(), ".local", "share", "sca-benchmark", "tools");
  const bin = path.join(home, "bin");
  return existsSync(bin) ? bin : undefined;
}

/** 오류 요약(마지막 세 줄, 200자). 리더보드와 outputs.json 에 쓰는 짧은 문구. */
export function errorSummary(e: unknown): string {
  return (e as Error).message.split("\n").slice(-3).join(" ").slice(0, 200);
}

/** 오류 전문. 명령 실패면 stderr 까지 붙이고, 너무 길면 앞뒤만 남긴다(원인은 대개 끝에 있다). */
export function errorDetail(e: unknown, max = 64 * 1024): string {
  const err = e as Error & { stderr?: string; stdout?: string };
  const parts = [err.message ?? String(e)];
  if (err.stderr && !parts[0]!.includes(err.stderr.slice(0, 200))) parts.push(`--- stderr ---\n${err.stderr}`);
  // 오류를 표준 출력으로 내는 도구(예: BomLens 의 scan-sbom.sh)도 원인이 보이도록 표준 출력의 끝부분을 붙인다.
  if (err.stdout) parts.push(`--- stdout(끝 8KB) ---\n${err.stdout.slice(-8 * 1024)}`);
  const text = parts.join("\n");
  return text.length <= max ? text : `${text.slice(0, max / 4)}\n... (${text.length - max} 자 생략) ...\n${text.slice(-(max * 3) / 4)}`;
}

/** Java 아카이브(JAR, WAR, EAR) 파일인지. 바이너리 입력을 Java 아카이브로만 받는 어댑터가 쓴다. */
export function isJavaArchive(p: string): boolean {
  return /\.(jar|war|ear)$/i.test(p);
}

/** 바이너리 입력이 Java 아카이브가 아니면 미지원 입력 오류를 던진다(러너가 미지원으로 분류해 0점으로 채점). */
export function requireJavaArchive(tool: string, p: string): void {
  if (!isJavaArchive(p)) throw new Error(`unsupported input: ${tool} 는 바이너리 입력 가운데 Java 아카이브(JAR, WAR, EAR)만 스캔한다 (${path.basename(p)})`);
}

/** Go 로 빌드한 실행 파일인지. Go 링커가 넣는 buildinfo 표식("\xff Go buildinf:")으로 판정한다(ELF, Mach-O, PE 공통). */
export function isGoBinary(p: string): boolean {
  try {
    return readFileSync(p).includes(Buffer.from("\xff Go buildinf:", "latin1"));
  } catch {
    return false;
  }
}
