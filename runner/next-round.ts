// 다음 회차 전용 fixture. GOVERNANCE.md 에 따라 새 fixture 는 다음 회차의 도구 버전이 고정될 때까지 공개하지 않는다.
// expected/next/, fixtures/next/, truth/next/ 에 두면 git 은 추적하지만 공개 동기화가 옮기지 않고, 채점, 리더보드,
// 문서 수치 점검, 감사표의 집계에도 들지 않는다(집계 코드는 expected/ 바로 아래의 *.json 만 읽는다).
// 측정은 `run --next` 로만 하고 결과는 git 에서 제외한 results/next/ 에 쓴다. 회차를 시작할 때 `next promote` 로 옮긴다.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

/** 다음 회차 fixture 를 두는 폴더 이름(expected/, fixtures/, truth/ 아래). */
export const NEXT_SEGMENT = "next";
const TOPS = ["expected", "fixtures", "truth"] as const;

/** 저장소 기준 경로가 다음 회차 전용 폴더 안인가. 공개 동기화가 이 경로를 뺀다. */
export const isNextPath = (file: string): boolean => /^(expected|fixtures|truth)\/next\//.test(file);

const entries = (dir: string): { name: string; isDirectory: () => boolean }[] => (existsSync(dir) ? readdirSync(dir, { withFileTypes: true }) : []);

/** 다음 회차 fixture 이름. 세 폴더 중 어디에든 있으면 센다(정답 없이 fixture 만 둔 상태도 새면 안 된다). */
export function nextFixtureNames(root: string): string[] {
  const names = new Set<string>();
  for (const e of entries(path.join(root, "expected", NEXT_SEGMENT))) if (e.name.endsWith(".json")) names.add(e.name.slice(0, -".json".length));
  for (const top of ["fixtures", "truth"]) for (const e of entries(path.join(root, top, NEXT_SEGMENT))) if (e.isDirectory()) names.add(e.name);
  return [...names].sort();
}

const escape = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const word = (name: string): RegExp => new RegExp(`(?<![A-Za-z0-9_-])${escape(name)}(?![A-Za-z0-9_-])`, "i");

/** 본문에 나오는 다음 회차 fixture 이름. 앞뒤가 이름에 쓰는 글자이면 다른 이름의 일부로 본다. */
export function findNextNames(text: string, names: string[]): string[] {
  return names.filter((n) => word(n).test(text));
}

const git = (root: string, args: string[]): string => execFileSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });

export interface Promotion {
  fixture: string;
  moved: string[]; // 옮긴 뒤 경로
  rewritten: string[]; // next/ 경로를 고친 파일
  leftover: string[]; // 고친 뒤에도 next/ 를 가리키는 파일(사람이 본다)
}

/**
 * 다음 회차 fixture 를 본 위치로 옮기고 파일 안의 next/ 경로를 고친다. 결과는 git mv 와 git add 로 색인에만 두고
 * 커밋하지 않는다. 옮기기 전에 전부 검사하고, 하나라도 걸리면 아무것도 옮기지 않는다.
 */
export function promoteNext(root: string, selected?: string[]): Promotion[] {
  const available = entries(path.join(root, "expected", NEXT_SEGMENT)).filter((e) => e.name.endsWith(".json")).map((e) => e.name.slice(0, -".json".length)).sort();
  const names = selected?.length ? selected : available;
  if (!names.length) throw new Error("옮길 fixture 가 없다(expected/next/*.json)");
  const rel = (top: string, name: string, next: boolean): string => path.posix.join(top, next ? NEXT_SEGMENT : "", top === "expected" ? `${name}.json` : name);
  const problems: string[] = [];
  for (const name of names) {
    if (!available.includes(name)) { problems.push(`${name}: expected/next/${name}.json 이 없다`); continue; }
    for (const top of TOPS) if (existsSync(path.join(root, rel(top, name, false)))) problems.push(`${name}: ${rel(top, name, false)} 가 이미 있다`);
    const paths = TOPS.map((top) => rel(top, name, true)).filter((p) => existsSync(path.join(root, p)));
    const dirty = git(root, ["status", "--porcelain", "--untracked-files=all", "--", ...paths]).trim();
    if (dirty) problems.push(`${name}: 커밋하지 않은 변경이 있다\n${dirty}`);
  }
  if (problems.length) throw new Error(problems.join("\n"));

  return names.map((name) => {
    const moved: string[] = [];
    for (const top of TOPS) {
      const from = rel(top, name, true);
      if (!existsSync(path.join(root, from))) continue;
      git(root, ["mv", from, rel(top, name, false)]);
      moved.push(rel(top, name, false));
    }
    const path_ = new RegExp(`\\b(${TOPS.join("|")})/${NEXT_SEGMENT}/(${escape(name)})(?![A-Za-z0-9_-])`, "g");
    const rewritten: string[] = [];
    const leftover: string[] = [];
    for (const file of git(root, ["ls-files", "-z", "--", ...moved]).split("\0").filter(Boolean)) {
      const full = path.join(root, file);
      const text = readFileSync(full, "utf8");
      const out = text.replace(path_, "$1/$2");
      if (/\b(expected|fixtures|truth)\/next\b/.test(out)) leftover.push(file);
      if (out === text) continue;
      writeFileSync(full, out);
      git(root, ["add", "--", file]);
      rewritten.push(file);
    }
    return { fixture: name, moved, rewritten, leftover };
  });
}
