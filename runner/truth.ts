// 정답 재도출 대조(truth-check). docs/fixture-quality-plan.md 2단계.
// expected/<fixture>.json 의 derivation.script(truth/<fixture>/derive.sh)를 실행해 실제 빌드 결과에서
// 정답 목록을 다시 뽑고, 정답 파일과 비교한다. 스크립트 출력 규약:
//   - 컴포넌트 한 줄에 하나: 버전을 포함한 purl(예: pkg:npm/debug@4.3.4). 버전이 없는 줄도 허용한다.
//   - '#' 로 시작하는 줄과 빈 줄은 무시한다(진행 메시지는 stderr 로).
//   - 컴포넌트 정답이 아닌 fixture(라이선스, AI 모델, 도달성 등)는 스크립트가 스스로 대조하고
//     불일치면 0 이 아닌 종료 코드로 끝난다. 이때 출력에 purl 줄이 없으면 종료 코드만으로 판정한다.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { componentKey } from "../core/normalize.js";
import { logger } from "../core/log.js";
import type { Expected } from "../core/schema.js";
import { validateExpected } from "../core/validate.js";
import { NEXT_SEGMENT } from "./next-round.js";

export interface TruthDiff {
  fixture: string;
  status: "match" | "mismatch" | "no-script" | "script-failed";
  onlyExpected: string[];
  onlyDerived: string[];
  versionDiff: { name: string; expected: string; derived: string }[];
  message?: string;
}

const nameKey = (purl: string): string | null => componentKey(purl, { ignoreVersion: true });
const verOf = (purl: string): string => {
  const at = purl.lastIndexOf("@");
  return at > purl.indexOf("/") ? purl.slice(at + 1) : "";
};

/** 재도출 결과(버전 포함 purl 목록)를 정답 컴포넌트와 비교한다. 정답 버전이 빈 문자열이면 이름만 본다. */
export function compareTruth(exp: Expected, derived: string[]): Omit<TruthDiff, "fixture" | "status"> {
  const derivedByName = new Map<string, string[]>();
  for (const p of derived) {
    const k = nameKey(p);
    if (!k) continue;
    const list = derivedByName.get(k) ?? [];
    list.push(verOf(p));
    derivedByName.set(k, list);
  }
  const onlyExpected: string[] = [];
  const versionDiff: TruthDiff["versionDiff"] = [];
  const usedNames = new Set<string>();
  for (const c of exp.components) {
    const k = nameKey(c.purl);
    if (!k) continue;
    const vers = derivedByName.get(k);
    if (!vers) { onlyExpected.push(c.version ? `${c.purl}@${c.version}` : c.purl); continue; }
    usedNames.add(k);
    if (!c.version) continue;
    const want = componentKey(`${c.purl}@${c.version}`);
    const hit = vers.some((v) => v && componentKey(`${c.purl}@${v}`) === want);
    if (!hit) versionDiff.push({ name: c.purl, expected: c.version, derived: vers.filter(Boolean).join(",") || "(버전 없음)" });
  }
  const onlyDerived = derived.filter((p) => {
    const k = nameKey(p);
    return k && !usedNames.has(k) && !exp.components.some((c) => nameKey(c.purl) === k);
  });
  return { onlyExpected, onlyDerived, versionDiff };
}

// group 은 truth/ 아래 하위 폴더다(비공개 검증은 holdout, 다음 회차 fixture 는 next, 나머지는 없음).
export function runDerive(root: string, exp: Expected, group = ""): TruthDiff {
  const base = { fixture: exp.fixture, onlyExpected: [], onlyDerived: [], versionDiff: [] };
  // 정답에 경로가 없으면 관례 경로(truth/<fixture>/derive.sh)를 쓴다(정답에 기록하기 전 시험 실행용).
  // 비공개 검증 fixture 의 스크립트는 입력 내용을 드러내므로 gitignore 된 truth/holdout/ 아래에 둔다.
  const conventional = path.join("truth", group, exp.fixture, "derive.sh");
  const script = exp.derivation?.script ?? (existsSync(path.join(root, conventional)) ? conventional : undefined);
  if (!script) return { ...base, status: "no-script" };
  const r = spawnSync("sh", [path.join(root, script)], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  const lines = (r.stdout ?? "").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const purls = lines.filter((l) => l.startsWith("pkg:"));
  if (purls.length === 0) {
    if (r.status === 0) return { ...base, status: "match", message: "스크립트 자체 대조 통과" };
    return { ...base, status: "script-failed", message: (r.stderr || r.stdout || `종료 코드 ${r.status}`).trim().split("\n").slice(-5).join(" / ") };
  }
  if (r.status !== 0) {
    return { ...base, status: "script-failed", message: (r.stderr || `종료 코드 ${r.status}`).trim().split("\n").slice(-5).join(" / ") };
  }
  const d = compareTruth(exp, purls);
  const ok = !d.onlyExpected.length && !d.onlyDerived.length && !d.versionDiff.length;
  return { fixture: exp.fixture, status: ok ? "match" : "mismatch", ...d };
}

export async function truthCheck(root: string, expectedDir: string, fixture?: string): Promise<TruthDiff[]> {
  const files = (await readdir(expectedDir)).filter((f) => f.endsWith(".json") && (!fixture || f === `${fixture}.json`));
  const out: TruthDiff[] = [];
  for (const f of files.sort()) {
    const p = path.join(expectedDir, f);
    const exp = validateExpected(JSON.parse(await readFile(p, "utf8")), p);
    const base = path.basename(expectedDir);
    const d = runDerive(root, exp, base === "holdout" || base === NEXT_SEGMENT ? base : "");
    out.push(d);
    if (d.status === "match") logger.info(`  ✓ ${d.fixture}${d.message ? ` (${d.message})` : ""}`);
    else if (d.status === "no-script") logger.info(`  - ${d.fixture}: 재도출 스크립트 없음`);
    else if (d.status === "script-failed") logger.info(`  ✗ ${d.fixture}: 스크립트 실패 ${d.message ?? ""}`);
    else {
      logger.info(`  ✗ ${d.fixture}: 불일치`);
      for (const x of d.onlyExpected) logger.info(`      정답에만 있음  ${x}`);
      for (const x of d.onlyDerived) logger.info(`      재도출에만 있음 ${x}`);
      for (const x of d.versionDiff) logger.info(`      버전 다름      ${x.name} 정답 ${x.expected} 재도출 ${x.derived}`);
    }
  }
  return out;
}
