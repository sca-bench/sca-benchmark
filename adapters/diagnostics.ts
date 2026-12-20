// 실행 진단 공용 함수. 도구가 보고한 실패를 결과의 diagnostics 에 남긴다. 채점은 이 값을 읽지 않는다.
import os from "node:os";
import type { Diagnostics, ToolIssue } from "../core/schema.js";

const MAX_ISSUES = 20;
const MAX_MESSAGE = 300;
// 표준 오류는 마지막 몇 줄만 남긴다(결과 파일이 공개되고, 전문은 진단에 필요하지 않다).
const MAX_STDERR_LINES = 5;
const MAX_STDERR_LINE = 200;
// 공개 진단의 메시지 길이.
const MAX_PUBLIC_MESSAGE = 200;
// 주소를 남기는 공개 패키지 저장소와 코드 호스트. 여기의 주소는 사내 정보가 아니고 원인 파악에 필요하다.
const PUBLIC_HOSTS = new Set([
  "github.com", "raw.githubusercontent.com", "codeload.github.com", "repo.maven.apache.org", "repo1.maven.org",
  "plugins.gradle.org", "services.gradle.org", "dl.google.com", "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org",
  "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org", "crates.io", "static.crates.io", "index.crates.io",
  "rubygems.org", "repo.packagist.org", "api.nuget.org", "api.osv.dev", "services.nvd.nist.gov",
]);
// 정리 규칙을 적용할 표준 오류의 최대 길이.
const STDERR_SCAN = 20_000;

/**
 * 공개되는 진단 문자열에서 URL, 홈 경로, 자격증명으로 보이는 값을 지운다. 어느 환경에서 나올지 알 수 없어
 * 과하게 지우는 쪽을 택한다.
 */
export function redactSensitive(text: string, home = os.homedir()): string {
  // 공개 저장소의 주소는 쿼리와 계정 정보 없이 남기고, 그 밖의 URL 은 통째로 지운다. 남긴 주소는 뒤의 규칙에서 빼 둔다.
  const kept: string[] = [];
  const keep = (v: string): string => `\u0000${kept.push(v) - 1}\u0000`;
  let s = text.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>`)\]}]+/gi, (url) => {
    const m = url.match(/^https?:\/\/([^/?#@:]+)(\/[^?#]*)?(?:[?#].*)?$/i);
    return m && PUBLIC_HOSTS.has(m[1]!.toLowerCase()) ? keep(`https://${m[1]}${m[2] ?? ""}`) : "<url>";
  });
  // 알고리즘 이름이 붙은 해시는 식별자다.
  s = s.replace(/\bsha(?:1|256|384|512)[:=-][A-Za-z0-9+/=]{20,}/gi, (h) => keep(h));
  // 스킴 없는 주소: scp 형식(계정@호스트:경로), 계정:비밀번호@호스트, 사설 IP, 호스트:포트.
  s = s.replace(/\b[\w.-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}:(?!\d+\b)[\w./~-]+/g, "<url>");
  s = s.replace(/[^\s/:@"'=]+:[^\s/@"']+@(?=(?:[A-Za-z0-9-]+\.)+[a-z]{2,}(?![\w.-])|\d{1,3}(?:\.\d{1,3}){3})/g, "***@");
  s = s.replace(/\b(?:10(?:\.\d{1,3}){3}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|192\.168(?:\.\d{1,3}){2})(?::\d+)?\b/g, "<host>");
  // 파일 이름 뒤의 줄 번호(Foo.java:213)는 호스트가 아니다.
  s = s.replace(/\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}:\d{2,5}\b/g, (m) => {
    const host = m.slice(0, m.lastIndexOf(":")).toLowerCase();
    return PUBLIC_HOSTS.has(host) || /\.(?:java|kt|kts|go|js|mjs|cjs|ts|py|rb|rs|cs|c|h|cpp|sh|json|xml|toml|yaml|yml|gradle|lock|mod|sum|txt|md|props|targets|csproj|properties)$/.test(host) ? m : "<host>";
  });
  // 스킴 없이 나오는 사내 호스트 이름(DNS 조회 실패 문구, 사내 도메인).
  s = s.replace(/\b(lookup|resolve host:?) [A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/gi, "$1 <host>");
  s = s.replace(/\b(?:[A-Za-z0-9-]+\.)+(?:corp|internal|intranet|local|lan)(?::\d+)?(?![\w.-])/g, "<host>");
  // 홈 경로. 계정 이름에 공백이 있을 수 있어 다음 구분자까지를 이름으로 본다.
  if (home && home !== "/") s = s.split(home).join("~");
  s = s.replace(/(?:[A-Za-z]:)?[\\/]+(?:Users|home)[\\/]+[^\\/\n"':]{1,64}(?=[\\/])/g, "~");
  s = s.replace(/(?:[A-Za-z]:)?[\\/]+(?:Users|home)[\\/]+[^\\/\n"':,()]{1,64}/g, "~");
  // 자격증명. 키워드 뒤의 값, bearer 와 basic 값, 알려진 접두사.
  s = s.replace(/\b(bearer|basic)\s+(?!\*)[A-Za-z0-9._~+/=-]{6,}/gi, "$1 ***");
  s = s.replace(/((?:token|secret|password|passwd|key|authorization)s?["']?\s*[=:]\s*["']?(?:(?:bearer|basic|token)\s+)?)(?!(?:bearer|basic)\b)[^\s"',;&]+/gi, "$1***");
  s = s.replace(/\b((?:token|secret|password|passwd|key)\s+)(?=[^\s"',;&]*\d)[^\s"',;&]{8,}/gi, "$1***");
  s = s.replace(/\b(?:gh[pousr]|github_pat|glpat)[_-][A-Za-z0-9_-]{16,}/g, "***");
  // 홈 밖의 절대 경로는 마지막 두 구성요소만 남긴다.
  s = s.replace(/(?<![\w.~<>\\/-])\/(?:[^/\s"':,()<>]+\/)+([^/\s"':,()<>]+\/[^/\s"':,()<>]+)/g, "<path>/$1");
  // 긴 무작위 문자열: UUID, 16진수, 문자와 숫자가 섞인 영숫자 덩어리, base64.
  s = s.replace(/\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b/gi, "***");
  s = s.replace(/[A-Za-z0-9+/_=-]{20,}/g, (m) => (looksRandom(m) ? "***" : m));
  return s.replace(/\u0000(\d+)\u0000/g, (_, i: string) => kept[Number(i)]!);
}

/** 20자 이상 덩어리가 무작위 값으로 보이는가. 패키지 이름이나 경로처럼 낱말로 된 것은 남긴다. */
function looksRandom(m: string): boolean {
  const mixed = (x: string): boolean => /[a-z]/.test(x) && /[A-Z]/.test(x) && /\d/.test(x);
  // 구분 기호 없이 20자 이상 이어진 영숫자에 문자와 숫자가 함께 있다(16진수 해시, 접근 키).
  if (m.split(/[+/_=-]/).some((x) => x.length >= 20 && /[A-Za-z]/.test(x) && /\d/.test(x))) return true;
  // base64: 대소문자와 숫자가 섞인다. "/" 가 있으면 경로와 구별하려고, 40자 이상이고 base64 에 없는 "-", "_" 가 없을 때만 본다.
  return mixed(m) && (!m.includes("/") || (m.length >= 40 && !/[-_]/.test(m)));
}

function clean(text: unknown): string {
  // eslint-disable-next-line no-control-regex
  return redactSensitive(String(text).replace(/\x1b\[[0-9;]*m/g, "")).trim();
}

export function issue(severity: ToolIssue["severity"], source: string, message: string): ToolIssue {
  return { severity, source, message: clean(message).replace(/\s+/g, " ").slice(0, MAX_MESSAGE) };
}

/** 원시 출력에서 읽은 항목으로 표시한다. */
export function rawIssue(severity: ToolIssue["severity"], source: string, message: string): ToolIssue {
  return { ...issue(severity, source, message), fromRaw: true };
}

/**
 * 원시 출력의 진단 추출. 형식이 예상과 달라 추출이 실패해도 채점 결과를 잃지 않게 진단 경고로만 남긴다.
 */
export function safeIssues(extract: () => ToolIssue[]): ToolIssue[] {
  try {
    return extract();
  } catch (e) {
    return [rawIssue("warning", "diagnostics", `진단을 읽지 못했다(${(e as Error).message})`)];
  }
}

/** 형식이 맞지 않는 원시 출력(예: 빈 객체)의 경고. 채점은 그대로 한다. */
export function formatIssue(ok: boolean, expected: string): ToolIssue[] {
  return ok ? [] : [rawIssue("warning", "format", `원시 출력 형식이 맞지 않는다(${expected} 없음)`)];
}

/** CycloneDX 원시 출력의 형식 경고. */
export function cycloneDxIssues(bom: unknown): ToolIssue[] {
  return formatIssue((bom as { bomFormat?: unknown } | null)?.bomFormat === "CycloneDX", "bomFormat");
}

/** 개수 제한. 생략 건수는 원시 출력 항목과 실행 항목을 따로 세어, 다시 적용해도 같은 값이 나온다. */
function limitIssues(issues: ToolIssue[]): ToolIssue[] {
  const seen = new Set<string>();
  const real = issues.filter((i) => {
    if (i.omitted) return false;
    const key = `${i.severity}|${i.source}|${i.message}`;
    return seen.has(key) ? false : (seen.add(key), true);
  });
  const sorted = [...real.filter((i) => i.severity === "error"), ...real.filter((i) => i.severity !== "error")];
  const kept = sorted.slice(0, MAX_ISSUES);
  const summaries = [true, false].flatMap((fromRaw): ToolIssue[] => {
    const same = (i: ToolIssue): boolean => Boolean(i.fromRaw) === fromRaw;
    const n = sorted.slice(MAX_ISSUES).filter(same).length + issues.filter(same).reduce((a, i) => a + (i.omitted ?? 0), 0);
    return n ? [{ severity: "warning", source: "summary", message: `외 ${n}건 생략`, omitted: n, ...(fromRaw ? { fromRaw: true as const } : {}) }] : [];
  });
  return [...kept, ...summaries];
}

/** 중복을 없애고 ERROR 를 앞에 두어 개수를 제한한 뒤 partial 을 정한다. 남길 것이 없으면 undefined. */
export function finalizeDiagnostics(d: Diagnostics): Diagnostics | undefined {
  const toolIssues = limitIssues(d.toolIssues ?? []);
  const out: Diagnostics = {
    ...(d.exitCode ? { exitCode: d.exitCode } : {}),
    ...(d.signal ? { signal: d.signal } : {}),
    ...(d.timedOut ? { timedOut: true } : {}),
    ...(d.stderrTail ? { stderrTail: d.stderrTail } : {}),
    ...(toolIssues.length ? { toolIssues } : {}),
    ...(d.partial || toolIssues.some((i) => i.severity === "error") ? { partial: true } : {}),
  };
  if (!Object.keys(out).length) return undefined;
  return d.rawSha256 ? { ...out, rawSha256: d.rawSha256 } : out;
}

/** 여러 단계의 실행 진단을 합친다. 종료 상태와 표준 오류는 나중 단계(next) 것을 앞세운다. */
export function combineDiagnostics(prev: Diagnostics | undefined, next: Diagnostics | undefined): Diagnostics | undefined {
  return finalizeDiagnostics({ ...prev, ...next, partial: prev?.partial || next?.partial, toolIssues: [...(prev?.toolIssues ?? []), ...(next?.toolIssues ?? [])] });
}

/** 파일에서 읽은 진단을 형식에 맞는 값만 남겨 돌려준다. 읽을 것이 없으면 undefined. */
export function sanitizeDiagnostics(value: unknown): Diagnostics | undefined {
  if (!value || typeof value !== "object") return undefined;
  const d = value as Record<string, unknown>;
  const toolIssues = (Array.isArray(d.toolIssues) ? (d.toolIssues as unknown[]) : []).filter((i): i is ToolIssue => {
    const x = i as Partial<ToolIssue> | null;
    return !!x && (x.severity === "error" || x.severity === "warning") && typeof x.source === "string" && typeof x.message === "string";
  });
  return finalizeDiagnostics({
    ...(typeof d.exitCode === "number" ? { exitCode: d.exitCode } : {}),
    ...(typeof d.signal === "string" ? { signal: d.signal } : {}),
    ...(d.timedOut === true ? { timedOut: true } : {}),
    ...(d.partial === true ? { partial: true } : {}),
    ...(typeof d.stderrTail === "string" ? { stderrTail: d.stderrTail } : {}),
    ...(typeof d.rawSha256 === "string" ? { rawSha256: d.rawSha256 } : {}),
    toolIssues,
  });
}

/**
 * 원시 출력에서 읽은 진단(parsed)에 실행에서만 알 수 있는 진단(executed)을 더한다. run 과 재채점이 같은 함수를 쓴다.
 * executed 에 든 원시 출력 항목(fromRaw)은 버린다. 그 항목은 parsed 가 지금 코드로 다시 만든다.
 */
export function mergeDiagnostics(parsed: Diagnostics | undefined, executed: Diagnostics | undefined): Diagnostics | undefined {
  // 원시 출력 항목만으로 설명되던 partial 은 parsed 가 다시 정한다.
  const errors = (executed?.toolIssues ?? []).filter((i) => i.severity === "error");
  const onlyFromRaw = errors.length > 0 && errors.every((i) => i.fromRaw);
  return finalizeDiagnostics({
    ...executed,
    partial: executed?.partial && !onlyFromRaw,
    toolIssues: [...(parsed?.toolIssues ?? []), ...(executed?.toolIssues ?? []).filter((i) => !i.fromRaw)],
  });
}

/**
 * 공개 결과에 싣는 진단. 도구가 쓴 원문(표준 오류, 로그, 실행 중에만 읽은 문구)은 싣지 않는다. 종료 상태, partial,
 * 원시 출력에서 구조적으로 뽑은 항목만 남긴다. 이것이 공개물에 내부 정보가 섞이지 않게 하는 주 방어선이다.
 */
export function publicDiagnostics(d: Diagnostics): Diagnostics | undefined {
  const toolIssues = (d.toolIssues ?? []).filter((i) => i.fromRaw)
    .map((i) => ({ ...i, message: redactSensitive(i.message).slice(0, MAX_PUBLIC_MESSAGE) }));
  const out: Diagnostics = {
    ...(d.exitCode ? { exitCode: d.exitCode } : {}),
    ...(d.signal ? { signal: d.signal } : {}),
    ...(d.timedOut ? { timedOut: true } : {}),
    ...(toolIssues.length ? { toolIssues } : {}),
    ...(d.partial ? { partial: true } : {}),
  };
  if (!Object.keys(out).length) return undefined;
  return d.rawSha256 ? { ...out, rawSha256: d.rawSha256 } : out;
}

/** 표준 오류 끝의 몇 줄. JVM 경고 줄은 뺀다. */
export function stderrTail(stderr: string | undefined): string | undefined {
  const lines = clean((stderr ?? "").slice(-STDERR_SCAN)).split("\n").map((l) => l.trim()).filter((l) => l && !/^WARNING: /.test(l));
  const s = lines.slice(-MAX_STDERR_LINES).map((l) => l.slice(0, MAX_STDERR_LINE)).join("\n");
  return s || undefined;
}

/** 로그에서 WARN, ERROR 수준의 줄을 뽑는다(trivy, cdxgen, dependency-check, BomLens 등). */
export function logIssues(log: string, source = "log"): ToolIssue[] {
  const out: ToolIssue[] = [];
  for (const line of log.split("\n")) {
    // eslint-disable-next-line no-control-regex
    const l = line.replace(/\x1b\[[0-9;]*m/g, "").trim();
    if (/^WARNING: /.test(l)) continue; // JVM 경고
    const level = l.match(/(?:^|[\s[|])(WARN|WARNING|ERROR|FATAL)(?=$|[\s\]|:])/)?.[1];
    if (!level) continue;
    // 앞의 시각 표시는 실행마다 달라 뺀다.
    const message = l.replace(/^\d{4}-\d{2}-\d{2}[T ][\d:.,]+(?:Z|[+-]\d{2}:?\d{2})?\s*/, "");
    out.push(issue(level.startsWith("WARN") ? "warning" : "error", source, message));
  }
  return out;
}

export interface ExitInfo {
  exitCode?: number;
  signal?: string;
  timedOut?: boolean;
  stderr?: string;
}

/**
 * 실행 결과의 진단. okExits 는 정상으로 보는 종료 코드(발견이 있으면 1 인 도구 등)다. 그 밖의 비정상 종료,
 * 신호, 시간 초과는 ERROR 이슈로 남긴다.
 */
export function executionDiagnostics(r: ExitInfo, issues: ToolIssue[] = [], okExits: number[] = [0]): Diagnostics | undefined {
  const exit: ToolIssue[] = r.timedOut
    ? [issue("error", "exit", "시간 초과로 중단됐다")]
    : r.signal
      ? [issue("error", "exit", `신호 ${r.signal} 로 종료했다`)]
      : r.exitCode !== undefined && !okExits.includes(r.exitCode) && r.exitCode !== 0
        ? [issue("error", "exit", `종료 코드 ${r.exitCode}`)]
        : [];
  return finalizeDiagnostics({
    exitCode: r.exitCode,
    signal: r.signal,
    timedOut: r.timedOut,
    stderrTail: stderrTail(r.stderr),
    toolIssues: [...exit, ...issues],
  });
}

/** execFile 이 던진 오류에서 종료 상태를 읽는다. */
export function exitInfo(e: unknown, elapsedMs?: number, timeoutMs?: number): ExitInfo {
  const err = e as { code?: unknown; signal?: string | null; killed?: boolean; stderr?: string };
  // 출력 버퍼 초과도 killed 이지만 code 가 문자열이라 시간 초과와 구별된다.
  const timedOut = err.killed === true && typeof err.code !== "string" && (timeoutMs === undefined || elapsedMs === undefined || elapsedMs >= timeoutMs);
  return {
    ...(typeof err.code === "number" ? { exitCode: err.code } : {}),
    ...(err.signal ? { signal: err.signal } : {}),
    ...(timedOut ? { timedOut: true } : {}),
    stderr: err.stderr,
  };
}
