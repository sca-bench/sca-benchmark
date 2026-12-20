// 측정 환경의 호스트 도구 판을 모은다(run-info.json 의 hostTools). 도구가 의존성을 해석할 때 쓰는 빌드 도구의 판이
// 다르면 결과가 달라질 수 있어 남긴다. 없는 도구는 기록하지 않는다. 판 번호만 뽑아 로컬 경로가 섞이지 않게 한다.
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export type HostTools = Record<string, string>;

const VERSION = /\d+(?:\.\d+)+(?:[_+-][0-9A-Za-z.]+)?/;

interface Probe {
  name: string;
  cmd: string | undefined;
  args: string[];
  /** 판 번호가 있는 행을 고르는 정규식. 없으면 첫 번째 판 번호를 쓴다. */
  line?: RegExp;
}

function javaBin(home: string | undefined): string | undefined {
  return home ? path.join(home, "bin", "java") : undefined;
}

function probes(env: NodeJS.ProcessEnv): Probe[] {
  const venvPython = path.join(env.SCAB_TOOLS_VENV ?? path.join(ROOT, ".tools-venv", "bin"), "python");
  const javaLine = /version "/;
  return [
    { name: "java", cmd: "java", args: ["-version"], line: javaLine },
    { name: "javaHome", cmd: javaBin(env.JAVA_HOME), args: ["-version"], line: javaLine },
    { name: "ortJava", cmd: javaBin(env.SCAB_ORT_JAVA_HOME), args: ["-version"], line: javaLine },
    { name: "ortGradleJava", cmd: javaBin(env.SCAB_ORT_GRADLE_JAVA_HOME), args: ["-version"], line: javaLine },
    { name: "maven", cmd: "mvn", args: ["-v"], line: /^Apache Maven/ },
    { name: "gradle", cmd: "gradle", args: ["-v"], line: /^Gradle / },
    { name: "python", cmd: "python3", args: ["--version"] },
    { name: "toolsVenvPython", cmd: existsSync(venvPython) ? venvPython : undefined, args: ["--version"] },
    { name: "pythonInspector", cmd: "python-inspector", args: ["--version"] },
    { name: "conan", cmd: "conan", args: ["--version"] },
    { name: "npm", cmd: "npm", args: ["--version"] },
    { name: "pnpm", cmd: "pnpm", args: ["--version"] },
    { name: "bun", cmd: "bun", args: ["-v"] },
    { name: "go", cmd: "go", args: ["version"] },
    { name: "cargo", cmd: "cargo", args: ["-V"] },
    { name: "ruby", cmd: "ruby", args: ["-v"] },
    { name: "bundler", cmd: "bundle", args: ["--version"] },
    { name: "composer", cmd: "composer", args: ["--version", "--no-ansi"], line: /^Composer / },
    { name: "dockerServer", cmd: "docker", args: ["version", "--format", "{{.Server.Version}}"] },
  ];
}

export function parseVersion(output: string, line?: RegExp): string | undefined {
  const text = line ? output.split("\n").find((l) => line.test(l)) : output;
  // java 는 openjdk version "25" 처럼 점 없는 판이 있어 따옴표 안을 그대로 쓴다.
  return text?.match(/version "(\d[^"]*)"/)?.[1] ?? text?.match(VERSION)?.[0];
}

/** GitHub 러너 이미지의 판(로컬 실행에는 없다). */
export function runnerImage(env: NodeJS.ProcessEnv): string | undefined {
  return env.ImageVersion ? [env.ImageOS, env.ImageVersion].filter(Boolean).join(" ") : undefined;
}

function probe(p: Probe): Promise<[string, string] | null> {
  const { cmd } = p;
  if (!cmd) return Promise.resolve(null);
  return new Promise((resolve) => {
    // 저장소 설정(packageManager, go.mod 등)에 영향받지 않게 임시 디렉터리에서 실행한다.
    execFile(cmd, p.args, { cwd: os.tmpdir(), timeout: 60_000 }, (err, stdout, stderr) => {
      const v = err ? undefined : parseVersion(`${stdout}\n${stderr}`, p.line);
      resolve(v ? [p.name, v] : null);
    });
  });
}

export async function collectHostTools(env: NodeJS.ProcessEnv = process.env): Promise<HostTools> {
  const found = await Promise.all(probes(env).map(probe));
  const out: HostTools = Object.fromEntries(found.filter((x): x is [string, string] => x !== null));
  const image = runnerImage(env);
  if (image) out.runnerImage = image;
  return out;
}

/** 이번에 돌린 도구의 항목만 바꾸고, 병합 실행이면 다른 도구의 기록은 남긴다. */
export function mergeHostTools(prev: Record<string, HostTools> | undefined, ran: string[], current: HostTools): Record<string, HostTools> {
  return { ...(prev ?? {}), ...Object.fromEntries(ran.map((t) => [t, current])) };
}
