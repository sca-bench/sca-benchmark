// 원격 소스 fixture(input.git): 코드를 저장소에 두지 않고, 고정 커밋의 GitHub 압축 파일을 받아 쓴다.
// 실제 오픈소스 애플리케이션(구성요소 수백 개)을 fixture 로 쓰는 실제 애플리케이션 fixture 트랙용이다.
//
// 절차: 커밋의 tar.gz(codeload.github.com)를 캐시에 받아 sha256 을 정답에 적은 값과 대조하고, 실행마다 새로 풀어
// 그 경로를 어댑터에 넘긴다(저장소 안 fixture 와 같은 방식). 해시가 다르면 즉시 실패한다(입력이 바뀌면 정답이 무의미).
// 캐시는 저장소 밖($SCAB_FIXTURE_CACHE, 기본 ~/.cache/scab-fixtures)에 둔다. 저장소 안에 두면 .gitignore 에 걸린
// 경로를 osv-scanner 가 통째로 건너뛰고, 상위 저장소의 git 정보가 도구 결과에 섞일 수 있다. colima 는 홈 아래만
// 공유하므로 기본값을 홈 아래에 둔다.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { GitSource } from "../core/schema.js";

export type Downloader = (url: string) => Promise<Buffer>;

/** 해시 불일치. 러너는 이 오류를 만나면 그 회차 실행을 멈춘다(조용히 다른 입력을 채점하지 않는다). */
export class ArchiveHashMismatch extends Error {
  constructor(readonly fixture: string, readonly expected: string, readonly actual: string, readonly url: string) {
    super(`${fixture}: 소스 압축 파일의 sha256 이 정답과 다르다(정답 ${expected}, 받은 파일 ${actual}, ${url}). GitHub 가 만드는 압축 파일이 바뀌었거나 다른 커밋이다. 정답을 다시 검증하기 전에는 채점하지 않는다`);
  }
}

const GITHUB = /^https:\/\/github\.com\/([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/;

/** 캐시 루트. SCAB_FIXTURE_CACHE 가 있으면 그것, 없으면 ~/.cache/scab-fixtures. */
export function sourceCacheRoot(): string {
  return path.resolve(process.env.SCAB_FIXTURE_CACHE?.trim() || path.join(os.homedir(), ".cache", "scab-fixtures"));
}

/** 커밋 압축 파일 주소. 지금은 GitHub 저장소만 받는다(codeload 의 tar.gz). */
export function archiveUrl(git: GitSource): string {
  const m = GITHUB.exec(git.url);
  if (!m) throw new Error(`지원하지 않는 저장소 주소다(https://github.com/<owner>/<repo> 만 지원): ${git.url}`);
  return `https://codeload.github.com/${m[1]}/${m[2]}/tar.gz/${git.commit}`;
}

const sha256 = (b: Buffer): string => createHash("sha256").update(b).digest("hex");

const defaultDownloader: Downloader = async (url) => {
  // 사내 프록시가 TLS 를 가로채는 환경에서는 NODE_EXTRA_CA_CERTS 로 CA 묶음을 준다(truth/lib/ca.sh 와 같은 묶음).
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) throw new Error(`HTTP ${res.status} ${url}`);
  return Buffer.from(await res.arrayBuffer());
};

// 한 프로세스 안에서는 fixture 마다 한 번만 푼다(같은 실행의 도구들이 같은 사본을 본다).
const extracted = new Map<string, string>();

/**
 * 고정 커밋의 소스를 받아 검증하고 푼 경로를 돌려준다. 압축 파일은 캐시에 두고 재사용하되 매번 해시를 다시
 * 확인한다. 풀린 사본은 프로세스마다 새로 만든다(이전 실행의 도구가 남긴 설치 부산물이 다음 실행에 섞이지 않게).
 */
export async function ensureGitSource(
  fixture: string,
  git: GitSource,
  opts: { cacheRoot?: string; download?: Downloader; fresh?: boolean } = {},
): Promise<string> {
  const root = opts.cacheRoot ?? sourceCacheRoot();
  const dir = path.join(root, `${fixture}@${git.commit.slice(0, 12)}`);
  const key = `${dir}|${git.archiveSha256}|${git.subdir ?? ""}`;
  const memo = extracted.get(key);
  if (memo && !opts.fresh && existsSync(memo)) return memo;

  const url = archiveUrl(git);
  const archive = path.join(dir, "source.tar.gz");
  await mkdir(dir, { recursive: true });
  let buf: Buffer | undefined = existsSync(archive) ? await readFile(archive) : undefined;
  if (buf && sha256(buf) !== git.archiveSha256) buf = undefined; // 손상된 캐시는 다시 받는다
  if (!buf) {
    buf = await (opts.download ?? defaultDownloader)(url);
    const got = sha256(buf);
    if (got !== git.archiveSha256) throw new ArchiveHashMismatch(fixture, git.archiveSha256, got, url);
    await writeFile(archive, buf);
  }

  // 새 디렉토리에 풀고 나서 이름을 바꾼다(중간에 끊겨도 반쯤 풀린 사본을 쓰지 않는다).
  const src = path.join(dir, "src");
  const tmp = path.join(dir, `src.tmp-${process.pid}`);
  await rm(tmp, { recursive: true, force: true });
  await mkdir(tmp, { recursive: true });
  // codeload 압축 파일은 최상위에 <repo>-<commit>/ 한 단계가 있다. 절대 경로와 .. 항목은 tar 가 거부한다.
  execFileSync("tar", ["-xzf", archive, "-C", tmp, "--strip-components=1"], { stdio: ["ignore", "ignore", "pipe"] });
  await rm(src, { recursive: true, force: true });
  await rename(tmp, src);
  const out = git.subdir ? path.join(src, git.subdir) : src;
  if (!existsSync(out)) throw new Error(`${fixture}: 압축 파일에 하위 디렉토리 ${git.subdir} 가 없다`);
  extracted.set(key, out);
  return out;
}
