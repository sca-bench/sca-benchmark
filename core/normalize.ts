// 식별자 매칭 계층 — 도구마다 다른 purl/라이선스 표기를 공통 키로 정규화해 정답과 비교한다.
// 정규화 규칙은 사이트 방법론 페이지에 공개한다(채점 재현성).

export interface ParsedPurl {
  type: string;
  namespace?: string;
  name: string;
  version?: string;
}

/** purl 문자열을 파싱한다(qualifiers ?…, subpath #… 는 매칭에서 제외). */
export function parsePurl(purl: string): ParsedPurl | null {
  if (!purl || !purl.startsWith("pkg:")) return null;
  let s = purl.slice(4);
  const hash = s.indexOf("#");
  if (hash >= 0) s = s.slice(0, hash);
  const q = s.indexOf("?");
  if (q >= 0) s = s.slice(0, q);
  const at = s.lastIndexOf("@");
  let version: string | undefined;
  if (at >= 0) {
    version = decodeURIComponent(s.slice(at + 1));
    s = s.slice(0, at);
  }
  const slash = s.indexOf("/");
  if (slash < 0) return null;
  const type = s.slice(0, slash).toLowerCase();
  const rest = s.slice(slash + 1).split("/").map((p) => decodeURIComponent(p));
  if (rest.length === 0) return null;
  const name = rest.pop()!;
  const namespace = rest.length ? rest.join("/") : undefined;
  return { type, namespace, name, version };
}

/** 에코시스템별 이름 정규화(pypi는 대소문자·구분자 무시 등). */
function normalizeName(type: string, name: string, namespace?: string): string {
  if (type === "pypi") return name.toLowerCase().replace(/[_.]+/g, "-");
  // purl 명세의 golang 타입은 네임스페이스와 이름을 소문자로 쓰게 한다. 도구마다 원래 대소문자를 두기도 하고
  // 소문자로 바꾸기도 해서(app-caddy 의 BurntSushi/toml 등), 대소문자를 가리지 않고 비교한다.
  if (type === "golang") return (namespace ? `${namespace}/${name}` : name).toLowerCase();
  if (type === "npm" && namespace) return `${namespace}/${name}`;
  if (namespace) return `${namespace}/${name}`;
  return name;
}

/** 에코시스템별 버전 정규화. golang 과 composer 는 v 접두를 흡수한다(도구마다 v1.8.0/1.8.0 로 갈린다).
 * Composer 는 태그의 v 접두를 버전 비교에서 무시하므로(v3.1.1 과 3.1.1 은 같은 버전) 같은 컴포넌트로 본다. */
function normalizeVersion(type: string, version: string): string {
  if (type === "golang" || type === "composer") return version.replace(/^v(?=\d)/i, "");
  return version;
}

/** purl 타입 별칭 통합 — 같은 Go 모듈을 도구마다 다른 타입으로 낸다(표준 golang 외에 일부는
 * go_package, 일부는 github 타입에 github.com 을 뗀 네임스페이스). 통합하지 않으면
 * 같은 컴포넌트가 FP 와 FN 으로 이중 계산된다(go-mod 채점 감사에서 실측). */
function canonicalizePurl(p: ParsedPurl): ParsedPurl {
  if (p.type === "go_package") return { ...p, type: "golang" };
  if (p.type === "github") return { ...p, type: "golang", namespace: p.namespace ? `github.com/${p.namespace}` : "github.com" };
  return p;
}

/** 매칭용 정규 키: type/이름@버전. 버전 무시 옵션 지원. */
export function componentKey(purl: string, opts: { ignoreVersion?: boolean } = {}): string | null {
  const parsed = parsePurl(purl);
  if (!parsed) return null;
  const p = canonicalizePurl(parsed);
  const name = normalizeName(p.type, p.name, p.namespace);
  const base = `${p.type}/${name}`;
  if (opts.ignoreVersion || !p.version) return base;
  return `${base}@${normalizeVersion(p.type, p.version)}`;
}

const LICENSE_ALIASES: Record<string, string> = {
  "apache 2.0": "Apache-2.0",
  "apache-2": "Apache-2.0",
  "apache license 2.0": "Apache-2.0",
  "apache license, version 2.0": "Apache-2.0",
  "mit license": "MIT",
  "the mit license": "MIT",
  "bsd": "BSD-3-Clause",
  "bsd-3": "BSD-3-Clause",
  "new bsd license": "BSD-3-Clause",
  "gpl-2.0": "GPL-2.0-only",
  "gplv2": "GPL-2.0-only",
  "gpl-3.0": "GPL-3.0-only",
  "gplv3": "GPL-3.0-only",
  "lgpl-2.1": "LGPL-2.1-only",
  "isc license": "ISC",
};

/** 라이선스 표기를 SPDX 식별자로 정규화(별칭 통합). 모르면 원문 유지. */
export function normalizeLicense(lic: string): string {
  const t = lic.trim();
  const k = t.toLowerCase();
  return LICENSE_ALIASES[k] ?? t;
}

/**
 * 라이선스 패밀리 키 — 채점은 SPDX 정밀 식별자가 아니라 패밀리 일치로 본다.
 * 도구가 PyPI 분류 표기("BSD License", "Apache Software License")처럼 절·하위버전을
 * 특정하지 못하는 값을 내도, 같은 패밀리면 정답으로 인정한다(BSD-3-Clause ↔ BSD License).
 * 단 GPL/LGPL 은 버전이 법적으로 구분되므로(2 vs 3) 버전을 패밀리에 남긴다.
 */
export function licenseFamily(lic: string): string {
  const t = normalizeLicense(lic).toLowerCase();
  const ver = (): string => t.match(/(\d+(?:\.\d+)?)/)?.[1] ?? "";
  if (/lgpl/.test(t)) return `lgpl-${ver()}`;
  if (/gpl/.test(t)) return `gpl-${ver()}`;
  if (/bsd/.test(t)) return "bsd";
  if (/apache/.test(t)) return "apache";
  if (/\bmit\b/.test(t)) return "mit";
  if (/isc/.test(t)) return "isc";
  if (/mpl|mozilla/.test(t)) return "mpl";
  return t;
}

/** SPDX 식("MIT OR Apache-2.0", "(A AND B)")을 개별 라이선스 항으로 나눈다. AND/OR 가 없으면(PyPI 분류 표기
 * "BSD License" 처럼 공백이 있는 이름 포함) 그대로 한 항이다. "X WITH 예외" 의 예외 항은 라이선스가 아니라 뺀다.
 * 식 전체를 한 패밀리로 바꾸면 한쪽 항만 남아 다른 항을 정답으로 낸 도구가 틀린 것으로 채점된다. */
export function splitLicenseExpression(lic: string): string[] {
  // SPDX 연산자는 대문자다. 소문자 or, and 는 분류자 문구("v2 or later")의 일부라 쪼개지 않는다.
  if (!/\s(AND|OR)\s/.test(lic)) return [lic];
  const toks = lic.split(/\s+|[()]/).map((x) => x.trim()).filter(Boolean);
  const out: string[] = [];
  for (let i = 0; i < toks.length; i++) {
    if (/^WITH$/.test(toks[i]!)) { i++; continue; }
    if (/^(AND|OR)$/.test(toks[i]!)) continue;
    out.push(toks[i]!);
  }
  return out;
}

/** 정답 라이선스 항목 하나를 실제 패밀리 집합이 만족하는지. OR 식은 한 항, 그 외는 모든 항이 있어야 한다. */
export function licenseSatisfied(expected: string, actualFamilies: Set<string>): boolean {
  const terms = splitLicenseExpression(expected).map(licenseFamily);
  return /\sOR\s/.test(expected) ? terms.some((t) => actualFamilies.has(t)) : terms.every((t) => actualFamilies.has(t));
}

export interface MatchResult {
  truePositives: string[];
  falsePositives: string[];
  falseNegatives: string[];
}

/** 기대 집합과 실제 집합을 정규 키로 매칭한다. */
export function matchSets(
  expected: string[],
  actual: string[],
  opts: { ignoreVersion?: boolean } = {},
): MatchResult {
  const norm = (xs: string[]): Map<string, string> => {
    const m = new Map<string, string>();
    for (const x of xs) {
      const k = componentKey(x, opts);
      if (k) m.set(k, x);
    }
    return m;
  };
  const exp = norm(expected);
  const act = norm(actual);
  const tp: string[] = [];
  const fn: string[] = [];
  for (const [k, orig] of exp) (act.has(k) ? tp : fn).push(orig);
  const fp: string[] = [];
  for (const [k, orig] of act) if (!exp.has(k)) fp.push(orig);
  return { truePositives: tp, falsePositives: fp, falseNegatives: fn };
}

/** CVE/GHSA 상위 식별자만 비교(대문자화). 배포판 OSV 레코드 id(DEBIAN-CVE-..., UBUNTU-CVE-... 등)는
 * CVE 번호를 1:1 로 내장하므로 CVE 로 환원한다 — 별칭 추측이 아니라 결정적 유도다(2회차 스냅샷에서
 * osv-scanner 의 Debian 데이터가 이 형식으로 보고돼 실측). BDSA, NSWG 같은 독자 번호 체계는 해당 없음. */
export function normalizeVulnId(id: string): string {
  const t = id.trim().toUpperCase();
  const m = t.match(/^[A-Z]+-(CVE-\d{4}-\d+)$/);
  return m?.[1] ?? t;
}
