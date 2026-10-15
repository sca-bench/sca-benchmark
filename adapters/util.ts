// 어댑터 공용 유틸 — 명령 실행, 버전 조회, 원시 출력 저장.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { writeFile, mkdir } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { existsSync } from "node:fs";

const pexec = promisify(execFile);

export interface RunResult {
  stdout: string;
  stderr: string;
  durationMs: number;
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

/** 종료코드가 0이 아니어도 stdout 을 돌려준다(osv-scanner, dependency-check 는 발견 시 비정상 종료). */
export async function runTolerant(
  cmd: string,
  args: string[],
  opts: { cwd?: string; env?: NodeJS.ProcessEnv; timeoutMs?: number } = {},
): Promise<RunResult> {
  const started = Date.now();
  try {
    const { stdout, stderr } = await pexec(cmd, args, {
      cwd: opts.cwd,
      env: opts.env ?? process.env,
      maxBuffer: 256 * 1024 * 1024,
      timeout: opts.timeoutMs ?? 20 * 60 * 1000,
    });
    return { stdout, stderr, durationMs: Date.now() - started };
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string };
    // 비정상 종료라도 stdout 이 있으면(발견 결과) 그대로 쓴다. 정말 실패면 stdout 이 비어 호출부에서 걸린다.
    return { stdout: err.stdout ?? "", stderr: err.stderr ?? "", durationMs: Date.now() - started };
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
