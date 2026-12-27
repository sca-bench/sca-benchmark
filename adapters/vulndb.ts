// 취약점 DB 스냅샷 동결 — 네 취약점 도구(grype, trivy, osv-scanner, dependency-check)가
// 같은 시점의 DB 를 쓰도록 동결한다. "과거 날짜 재구성"은 불가하므로 "같은 날 함께 동결"이 설계다.
//
// 환경변수:
//   SCAB_VULN_DB_DIR  동결한 DB 캐시들의 루트. 미설정이면 동결하지 않고 현행대로(온라인 최신) 동작한다.
//                     도구별 하위: $DIR/grype, $DIR/trivy, $DIR/osv, $DIR/dc, $DIR/cve-bin-tool,
//                     $DIR/go-vulndb(vuln.go.dev 의 vulndb.zip, BomLens 의 Go 매칭용).
//                     BomLens 는 이미지 안의 Trivy 로 매칭하므로 $DIR/trivy 의 사본을 받는다(bomlensFreezeEnv).
//   SCAB_VULN_DB_DATE 동결 날짜(YYYY-MM-DD). 결과 표시·dbSnapshot 대조용(동결 동작 자체엔 영향 없음).
//
// 후방호환: SCAB_VULN_DB_DIR 미설정 시 모든 헬퍼는 입력 env/args 를 그대로 돌려준다(분기).
import path from "node:path";
import { logger } from "../core/log.js";
import { createReadStream, existsSync } from "node:fs";
import { cp, readFile, readdir, rename, rm, stat } from "node:fs/promises";
import { createHash } from "node:crypto";
import { pipeline } from "node:stream/promises";

export type VulnTool = "grype" | "trivy" | "osv" | "dc" | "cve-bin-tool" | "go-vulndb";

/** 동결 루트(절대경로). 미설정이면 undefined — 호출부는 현행 동작을 유지한다. */
export function vulnDbRoot(): string | undefined {
  const d = process.env.SCAB_VULN_DB_DIR?.trim();
  return d ? path.resolve(d) : undefined;
}

/** 동결 날짜(YYYY-MM-DD) 또는 undefined. */
export function vulnDbDate(): string | undefined {
  return process.env.SCAB_VULN_DB_DATE?.trim() || undefined;
}

/** 도구별 동결 캐시 디렉토리. 동결 미설정이면 undefined. */
export function toolDbDir(tool: VulnTool): string | undefined {
  const root = vulnDbRoot();
  return root ? path.join(root, tool) : undefined;
}

/** 동결 설정 여부. */
export function isFrozen(): boolean {
  return vulnDbRoot() !== undefined;
}

/** grype: 자동 업데이트를 끄고 동결 캐시를 쓰게 한다. 미설정이면 base 그대로. */
export function grypeFreezeEnv(base: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const dir = toolDbDir("grype");
  if (!dir) return base;
  // 동결 스냅샷은 의도적으로 오래된 DB다. grype 는 기본으로 5일 지난 DB 를 거부하므로(나이 검증),
  // 동결 재현을 위해 나이 검증을 끈다. 끄지 않으면 스냅샷 며칠 뒤부터 grype 가 exit 1 로 실패한다.
  return { ...base, GRYPE_DB_AUTO_UPDATE: "false", GRYPE_DB_VALIDATE_AGE: "false", GRYPE_DB_CACHE_DIR: dir };
}

/** trivy: 캐시 디렉토리를 동결 캐시로 돌린다. 미설정이면 base 그대로. */
export function trivyFreezeEnv(base: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const dir = toolDbDir("trivy");
  if (!dir) return base;
  return { ...base, TRIVY_CACHE_DIR: dir };
}

/** trivy: DB 다운로드를 막는 인자. 자바 DB 도 함께 동결한다. 미설정이면 빈 배열. */
export function trivyFreezeArgs(): string[] {
  return isFrozen() ? ["--skip-db-update", "--skip-java-db-update"] : [];
}

/** osv-scanner: 로컬 DB 캐시 디렉토리를 동결 캐시로 돌린다. 미설정이면 base 그대로. */
export function osvFreezeEnv(base: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const dir = toolDbDir("osv");
  if (!dir) return base;
  return { ...base, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: dir };
}

/** osv-scanner: 취약점 DB 조회만 오프라인으로 고정한다(전이 해석 네트워크는 그대로 허용). 미설정이면 빈 배열. */
export function osvFreezeArgs(): string[] {
  return isFrozen() ? ["--offline-vulnerabilities"] : [];
}

/** dependency-check: 동결 설정 시 NVD 데이터 경로를 $DIR/dc 로 통일한다. 미설정이면 fallback 을 쓴다. */
export function dcDataDir(fallback: string): string {
  return toolDbDir("dc") ?? fallback;
}

/** 작업 사본이 동결 원본과 같은 판인가(DB 크기와 metadata.json 내용). */
async function sameTrivyDb(src: string, copy: string): Promise<boolean> {
  const read = async (dir: string) => `${(await stat(path.join(dir, "db", "trivy.db"))).size}\n${await readFile(path.join(dir, "db", "metadata.json"), "utf8").catch(() => "")}`;
  return existsSync(path.join(copy, "db", "trivy.db")) && (await read(src)) === (await read(copy));
}

/**
 * BomLens: 이미지 안의 Trivy 가 동결한 trivy DB 를 갱신 없이 읽게 한다. 미설정이면 빈 객체.
 * Trivy 는 캐시 폴더에 스캔 캐시도 쓰므로 동결 원본이 아니라 작업 폴더의 사본을 넘긴다(회차 날짜별로 한 번 복사).
 * $DIR/go-vulndb/vulndb.zip 이 있으면 BomLens 의 Go 취약점 매칭도 같은 날의 DB 를 쓴다. 없으면 BomLens 는
 * 이미지에 든 Go DB 스냅샷을 쓴다(TRIVY_SKIP_DB_UPDATE 가 켜져 있어 내려받지 않는다).
 * 동결 폴더를 지정했는데 trivy DB 가 없으면 일반 캐시로 넘어가지 않고 실패한다.
 */
export async function bomlensFreezeEnv(workDir: string): Promise<Record<string, string>> {
  const src = toolDbDir("trivy");
  if (!src) return {};
  if (!existsSync(path.join(src, "db", "trivy.db"))) throw new Error(`동결 폴더에 trivy DB 가 없다: ${path.join(src, "db", "trivy.db")}`);
  const copy = path.join(workDir, `.trivy-frozen-${vulnDbDate() ?? "snapshot"}`);
  if (!(await sameTrivyDb(src, copy))) {
    // 임시 이름으로 복사한 뒤 바꾼다. 중간에 끊긴 사본이 다음 실행에서 쓰이지 않게 한다.
    await rm(copy, { recursive: true, force: true });
    await rm(`${copy}.partial`, { recursive: true, force: true });
    await cp(src, `${copy}.partial`, { recursive: true });
    await rename(`${copy}.partial`, copy);
  }
  const env: Record<string, string> = {
    SBOM_TRIVY_CACHE: copy,
    TRIVY_SKIP_DB_UPDATE: "true",
    TRIVY_SKIP_JAVA_DB_UPDATE: "true",
  };
  const goZip = path.join(toolDbDir("go-vulndb")!, "vulndb.zip");
  if (existsSync(goZip)) env.SBOM_GO_VULNDB = goZip;
  return env;
}

/** 다운로드 로그에 인증서나 TLS 오류가 있는가(사내망 TLS 가로채기 등). 종료 코드를 무시하는 도구의 실패를 잡는다. */
export function isCertificateError(log: string): boolean {
  return /x509:|certificate (verify|signed|has expired|is not)|CERTIFICATE_VERIFY_FAILED|self[- ]signed certificate|unable to (get local issuer|verify the first) certificate|SSLHandshakeException|PKIX path building failed|tls: failed to verify/i.test(log);
}

/** 설치돼 있는데 DB 를 적재하지 못한 도구. 하나라도 있으면 vuln-db refresh 는 실패로 끝낸다. */
export function vulnDbFailures(tools: Record<string, { loaded: boolean; error?: string }>): string[] {
  return Object.entries(tools).filter(([, t]) => !t.loaded && t.error !== "미설치").map(([name]) => name);
}

export interface TrivyOci {
  repository: string;
  /** 받은 판의 OCI 매니페스트 해시. 알아내지 못했으면 null */
  digest: string | null;
}

const TRIVY_REPOSITORIES = {
  db: { name: "aquasecurity/trivy-db", tag: "2", flag: "--db-repository", dir: "db" },
  javaDb: { name: "aquasecurity/trivy-java-db", tag: "1", flag: "--java-db-repository", dir: "java-db" },
} as const;

/** ghcr.io 태그가 지금 가리키는 매니페스트 해시(익명 토큰, 읽기 요청만). 알 수 없으면 null */
export async function resolveGhcrDigest(name: string, tag: string, fetchFn: typeof fetch = fetch): Promise<string | null> {
  try {
    const token = ((await (await fetchFn(`https://ghcr.io/token?scope=repository:${name}:pull`)).json()) as { token: string }).token;
    const res = await fetchFn(`https://ghcr.io/v2/${name}/manifests/${tag}`, {
      method: "HEAD",
      headers: { authorization: `Bearer ${token}`, accept: "application/vnd.oci.image.manifest.v1+json" },
    });
    const digest = res.headers.get("docker-content-digest");
    return res.ok && digest && /^sha256:[0-9a-f]{64}$/.test(digest) ? digest : null;
  } catch (e) {
    const err = e as Error & { cause?: Error };
    logger.warn(`  · ${name} 의 해시를 알아내지 못했다: ${err.cause?.message ?? err.message}`);
    return null;
  }
}

/**
 * trivy DB 를 해시로 고정해 받는다. 해시를 알 수 없거나 그 해시로 받지 못하면 trivy 의 기본 저장소에서 받고
 * digest 를 null 로 남긴다. 캐시에 있던 DB 가 그대로 쓰인 경우(새로 받지 않은 경우)도 null 이다.
 */
export async function downloadTrivyDb(
  kind: keyof typeof TRIVY_REPOSITORIES,
  trivyDir: string,
  download: (refArgs: string[]) => Promise<unknown>,
  resolve: (name: string, tag: string) => Promise<string | null> = resolveGhcrDigest,
): Promise<TrivyOci> {
  const spec = TRIVY_REPOSITORIES[kind];
  const repository = `ghcr.io/${spec.name}`;
  const digest = await resolve(spec.name, spec.tag);
  if (digest) {
    const started = Date.now();
    try {
      await download([spec.flag, `${repository}@${digest}`]);
      const meta = JSON.parse(await readFile(path.join(trivyDir, spec.dir, "metadata.json"), "utf8")) as { DownloadedAt?: string };
      return { repository, digest: Date.parse(meta.DownloadedAt ?? "") >= started - 60_000 ? digest : null };
    } catch {
      /* 아래에서 기본 저장소로 받는다 */
    }
  }
  await download([]);
  return { repository, digest: null };
}

// 도구별 DB 파일. trivy 는 스캔 캐시(fanal)가 섞이지 않게 DB 폴더만 본다.
const HASHED_DIRS: Record<string, string[]> = {
  grype: ["grype"], trivy: ["trivy/db", "trivy/java-db"], osv: ["osv"], dc: ["dc"], "go-vulndb": ["go-vulndb"],
};

async function hashTree(root: string, rel: string, out: Record<string, string>): Promise<void> {
  const entries = await readdir(path.join(root, rel), { withFileTypes: true }).catch(() => []);
  for (const e of entries.sort((a, b) => a.name.localeCompare(b.name, "en"))) {
    const child = `${rel}/${e.name}`;
    if (e.isDirectory()) await hashTree(root, child, out);
    else if (e.isFile()) {
      const hash = createHash("sha256");
      await pipeline(createReadStream(path.join(root, child)), hash);
      out[child] = hash.digest("hex");
    }
  }
}

/** 적재에 성공한 도구의 DB 파일별 sha256 을 tools.<도구>.files 에 적는다. */
export async function recordFileHashes(root: string, tools: Record<string, { loaded: boolean; files?: Record<string, string> }>): Promise<void> {
  for (const [name, tool] of Object.entries(tools)) {
    const dirs = HASHED_DIRS[name];
    if (!dirs || !tool.loaded) continue;
    const files: Record<string, string> = {};
    for (const d of dirs) await hashTree(root, d, files);
    tool.files = files;
  }
}
