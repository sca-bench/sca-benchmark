// 비공개 검증 fixture 의 해시 공개. 회차 측정 전에 fixture 별 묶음 해시를 공개해 두고, 2회차 뒤 공개 fixture 로
// 전환할 때 같은 파일인지 누구나 확인할 수 있게 한다(GOVERNANCE 의 비공개 검증 fixture 절).
//
// 공개 목록에는 fixture 이름, 파일 수, 묶음 해시만 둔다. 파일 경로는 패키지 이름이나 디렉터리 구조를 드러내고,
// 짧은 파일(널리 쓰이는 LICENSE 본문, 작은 매니페스트)의 파일별 해시는 후보를 넣어 보는 방식으로 내용을 맞혀 볼 수 있다.
// 묶음 해시는 모든 파일의 경로와 내용을 한 번에 고정하므로 이런 정보를 주지 않으면서 변경 여부는 그대로 확인된다.
// 파일별 상세 목록은 results/private 에 두고, 전환할 때 그 fixture 의 상세 목록을 함께 공개해 파일 단위로도 대조하게 한다.
import { createHash } from "node:crypto";
import { readFile, readdir, lstat, readlink } from "node:fs/promises";
import path from "node:path";

/** 한 파일의 논리 경로와 sha256. 경로는 expected.json 또는 fixture/<fixture 디렉터리 기준 상대 경로>(구분자 /). */
export interface FileHash { path: string; sha256: string }

/** 공개 목록의 fixture 항목. */
export interface PublicEntry { fixture: string; files: number; bundle: string }

export interface PublicList {
  schema: 1;
  algorithm: "sha256";
  round?: string;
  bundleRule: string;
  fixtures: PublicEntry[];
}

export interface DetailList extends Omit<PublicList, "fixtures"> {
  fixtures: (PublicEntry & { fileHashes: FileHash[] })[];
}

/** 공개 목록에 적는 묶음 해시 계산법(재현 방법). */
export const BUNDLE_RULE =
  "sha256 of the lines '<sha256>  <path>\\n' sorted by path. path is expected.json (sha256 of the ground truth as canonical JSON: keys sorted, no whitespace, without the location fields fixture and a local input.ref) or fixture/<path relative to the fixture directory> (raw bytes; a symbolic link hashes its target text)";

// fixture 안의 도구, 빌드 부산물. .gitignore 의 fixtures/**/{node_modules,.gradle,build,target} 와 맞춘다
// (공개 fixture 로 옮겨도 커밋되지 않는 파일이라 해시에 넣으면 전환 시 대조가 어긋난다).
const SKIP_DIRS = new Set(["node_modules", ".gradle", "build", "target", ".git"]);
const SKIP_FILES = new Set([".DS_Store"]);

const sha256 = (b: Buffer | string): string => createHash("sha256").update(b).digest("hex");

/** 키를 정렬하고 공백 없이 직렬화한다(서식만 바꾼 정답이 다른 해시가 되지 않게). */
export function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).sort().filter((k) => o[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(",")}}`;
  }
  return JSON.stringify(v);
}

interface RawExpected { fixture?: string; input?: { kind?: string; ref?: string; git?: unknown } }

/** 로컬 경로 입력이면 그 경로(저장소 기준), 이미지나 원격 소스면 null. 이미지와 원격 소스는 정답 안의 sha256 해시, 커밋이 입력을 고정한다. */
function localRef(e: RawExpected): string | null {
  const i = e.input;
  if (!i || !i.ref || i.kind === "image" || i.git) return null;
  return i.ref;
}

/** 정답의 해시. 위치 필드(fixture 이름, 로컬 input.ref)는 전환할 때 바뀌므로 빼고, 나머지 내용 전체를 고정한다. */
export function expectedHash(raw: RawExpected): string {
  const copy = JSON.parse(JSON.stringify(raw)) as RawExpected & Record<string, unknown>;
  delete copy.fixture;
  if (localRef(raw) !== null && copy.input) delete copy.input.ref;
  return sha256(canonicalJson(copy));
}

async function walk(abs: string, rel: string, out: FileHash[]): Promise<void> {
  const st = await lstat(abs);
  if (st.isSymbolicLink()) {
    out.push({ path: rel, sha256: sha256(await readlink(abs)) });
  } else if (st.isDirectory()) {
    for (const name of (await readdir(abs)).sort()) {
      const child = await lstat(path.join(abs, name));
      if (child.isDirectory() && SKIP_DIRS.has(name)) continue;
      if (!child.isDirectory() && SKIP_FILES.has(name)) continue;
      await walk(path.join(abs, name), `${rel}/${name}`, out);
    }
  } else if (st.isFile()) {
    out.push({ path: rel, sha256: sha256(await readFile(abs)) });
  }
}

/** 정답 파일 하나와 그 입력 디렉터리(또는 파일)의 파일별 해시. root 는 input.ref 의 기준 디렉터리(저장소 루트). */
export async function fixtureFileHashes(root: string, expectedFile: string): Promise<{ fixture: string; files: FileHash[] }> {
  const raw = JSON.parse(await readFile(expectedFile, "utf8")) as RawExpected;
  const files: FileHash[] = [{ path: "expected.json", sha256: expectedHash(raw) }];
  const ref = localRef(raw);
  if (ref !== null) {
    const abs = path.resolve(root, ref);
    const st = await lstat(abs).catch(() => null);
    if (!st) throw new Error(`${raw.fixture ?? expectedFile}: 입력 경로가 없습니다(${ref})`);
    // 디렉터리면 그 안의 상대 경로, 파일 하나면 파일 이름을 쓴다.
    await walk(abs, st.isDirectory() ? "fixture" : `fixture/${path.basename(abs)}`, files);
  }
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return { fixture: raw.fixture ?? path.basename(expectedFile, ".json"), files };
}

/** 묶음 해시: '<sha256>  <path>\n' 줄을 경로 순으로 이은 문자열의 sha256(sha256sum 출력 형식). */
export function bundleHash(files: FileHash[]): string {
  const sorted = [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return sha256(sorted.map((f) => `${f.sha256}  ${f.path}\n`).join(""));
}

/** 비공개 검증 정답 디렉터리(expected/holdout)의 모든 fixture 로 공개 목록과 상세 목록을 만든다. 순서는 fixture 이름 순. */
export async function buildHoldoutHashes(root: string, expectedDir: string, round?: string): Promise<{ pub: PublicList; detail: DetailList }> {
  const names = (await readdir(expectedDir).catch(() => [] as string[])).filter((f) => f.endsWith(".json")).sort();
  const entries: DetailList["fixtures"] = [];
  for (const f of names) {
    const { fixture, files } = await fixtureFileHashes(root, path.join(expectedDir, f));
    entries.push({ fixture, files: files.length, bundle: bundleHash(files), fileHashes: files });
  }
  entries.sort((a, b) => (a.fixture < b.fixture ? -1 : a.fixture > b.fixture ? 1 : 0));
  const head = { schema: 1 as const, algorithm: "sha256" as const, ...(round ? { round } : {}), bundleRule: BUNDLE_RULE };
  return {
    pub: { ...head, fixtures: entries.map(({ fixture, files, bundle }) => ({ fixture, files, bundle })) },
    detail: { ...head, fixtures: entries },
  };
}

export interface TransitionResult {
  ok: boolean;
  fixture: string;
  expected: PublicEntry;
  actual: PublicEntry;
  /** 상세 목록을 주면 달라진 경로(추가, 삭제, 내용 변경). */
  changed?: string[];
}

/**
 * 공개 fixture 로 옮긴 비공개 검증 fixture 가 처음 공개한 목록과 같은지 확인한다.
 * list 는 공개 목록(또는 상세 목록), holdoutName 은 공개 목록에 적힌 이름, expectedFile 은 옮긴 뒤의 정답 파일이다.
 */
export async function verifyTransition(list: PublicList | DetailList, holdoutName: string, root: string, expectedFile: string): Promise<TransitionResult> {
  const entry = list.fixtures.find((f) => f.fixture === holdoutName);
  if (!entry) throw new Error(`${holdoutName}: 공개 목록에 없는 fixture 입니다`);
  const { files } = await fixtureFileHashes(root, expectedFile);
  const actual: PublicEntry = { fixture: holdoutName, files: files.length, bundle: bundleHash(files) };
  const ok = actual.bundle === entry.bundle && actual.files === entry.files;
  const res: TransitionResult = { ok, fixture: holdoutName, expected: { fixture: entry.fixture, files: entry.files, bundle: entry.bundle }, actual };
  const detailed = (entry as Partial<DetailList["fixtures"][number]>).fileHashes;
  if (detailed) {
    const before = new Map(detailed.map((f) => [f.path, f.sha256]));
    const after = new Map(files.map((f) => [f.path, f.sha256]));
    res.changed = [...new Set([...before.keys(), ...after.keys()])].filter((p) => before.get(p) !== after.get(p)).sort();
  }
  return res;
}
