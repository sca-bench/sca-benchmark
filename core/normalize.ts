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
 * 단 GPL, LGPL, AGPL 은 버전이 법적으로 구분되므로(2 대 3) 버전을 패밀리에 남기고, AGPL 은 GPL 과 다른 패밀리로 둔다.
 */
export function licenseFamily(lic: string): string {
  const t = normalizeLicense(lic).toLowerCase();
  // 주 버전만 적은 표기("v3", "LGPLv2+")는 "3.0", "2.0" 으로 맞춘다. 버전이 없으면 빈 값이고, 대조에서 같은 패밀리의 어느 버전과도 맞는다.
  const ver = (): string => {
    const v = t.match(/(\d+(?:\.\d+)?)/)?.[1] ?? "";
    return /^\d+$/.test(v) ? `${v}.0` : v;
  };
  // AGPL 은 네트워크 제공에도 소스 공개 의무가 붙어 GPL 과 의무가 다르므로 따로 둔다(/gpl/ 에 걸리기 전에 판정).
  if (/agpl|affero/.test(t)) return `agpl-${ver()}`;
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

const VERSIONED_FAMILY = /^(agpl|lgpl|gpl)-(.*)$/;

/**
 * 패밀리 두 개가 맞는지. 같으면 맞고, GPL, LGPL, AGPL 은 한쪽이 버전을 적지 않았으면("GPL", "GNU Affero") 같은 패밀리의
 * 어느 버전과도 맞는다. 도구가 버전을 특정하지 못한 표기를 BSD, Apache 처럼 패밀리로 인정하는 것과 같은 원칙이다.
 */
export function familyMatches(a: string, b: string): boolean {
  if (a === b) return true;
  const x = a.match(VERSIONED_FAMILY);
  const y = b.match(VERSIONED_FAMILY);
  return !!x && !!y && x[1] === y[1] && (!x[2] || !y[2]);
}

/** 라이선스 하나를 대조 키로 바꾸는 방법과 키끼리의 대조. 기본은 패밀리다. */
export interface LicenseMatcher {
  key: (lic: string) => string;
  matches: (a: string, b: string) => boolean;
}
export const FAMILY_MATCHER: LicenseMatcher = { key: licenseFamily, matches: familyMatches };

/** SPDX 식의 구조. 잎은 라이선스 하나이고, "X WITH 예외" 는 예외를 떼고 X 잎으로 둔다(예외는 패밀리를 바꾸지 않는다). */
export type LicenseNode = { kind: "leaf"; id: string } | { kind: "and" | "or"; children: LicenseNode[] };

// SPDX 식별자 문법(idstring, DocumentRef-x:LicenseRef-y, 끝의 +).
const SPDX_ID = /^[A-Za-z0-9.+-]+(?::[A-Za-z0-9.+-]+)?$/;
const OPERATORS = new Set(["AND", "OR", "WITH", "(", ")"]);

/**
 * SPDX 식을 구조로 해석한다. 우선순위는 SPDX 규격대로 WITH, AND, OR 순이고 괄호를 따른다.
 * 연산자와 괄호가 없는 값(PyPI 분류 표기 "BSD License", 단일 식별자)은 문자열 전체를 잎 하나로 둔다.
 * SPDX 식으로 읽을 수 없으면 null 이다. 비표준 구분자(슬래시, 쉼표, 소문자 and, or), 식별자가 아닌 토큰이 연산자와 섞인 값,
 * 괄호가 맞지 않는 값이 여기에 든다. 이런 값은 이전 규칙(항 집합, 연산자 무시)으로 판정한다(licenseSatisfied).
 */
export function parseLicenseExpression(lic: string): LicenseNode | null {
  const text = lic.trim();
  if (isNonStandardExpression(text)) return null;
  const toks = text.replace(/[()]/g, " $& ").split(/\s+/).filter(Boolean);
  if (!toks.some((t) => OPERATORS.has(t))) return { kind: "leaf", id: text };
  if (!toks.every((t) => OPERATORS.has(t) || SPDX_ID.test(t))) return null;
  let pos = 0;
  const peek = (): string | undefined => toks[pos];
  const flat = (node: LicenseNode, kind: "and" | "or"): LicenseNode[] =>
    node.kind === kind ? node.children : [node];
  const parseAtom = (): LicenseNode => {
    const t = toks[pos++];
    if (t === undefined || t === ")" || t === "AND" || t === "OR" || t === "WITH") throw new Error("bad");
    if (t === "(") {
      const inner = parseOr();
      if (toks[pos++] !== ")") throw new Error("bad");
      return inner;
    }
    if (peek() === "WITH") {
      pos++;
      const exc = toks[pos++];
      if (exc === undefined || OPERATORS.has(exc)) throw new Error("bad");
    }
    return { kind: "leaf", id: t };
  };
  const parseAnd = (): LicenseNode => {
    let node = parseAtom();
    while (peek() === "AND") {
      pos++;
      node = { kind: "and", children: [...flat(node, "and"), ...flat(parseAtom(), "and")] };
    }
    return node;
  };
  const parseOr = (): LicenseNode => {
    let node = parseAnd();
    while (peek() === "OR") {
      pos++;
      node = { kind: "or", children: [...flat(node, "or"), ...flat(parseAnd(), "or")] };
    }
    return node;
  };
  try {
    const node = parseOr();
    return pos === toks.length ? node : null;
  } catch {
    return null;
  }
}

/** 비표준 구분자를 쓴 값인지. URL 의 슬래시는 구분자로 보지 않는다. */
function isNonStandardExpression(lic: string): boolean {
  if (/,/.test(lic)) return true;
  if (/\/./.test(lic.replace(/[a-z][a-z0-9+.-]*:\/\/\S*/gi, ""))) return true;
  return /\s(and|or)\s/.test(lic);
}

/** 이전 규칙의 항 나누기: 쉼표와 (URL 이 아닌) 슬래시로 나눈 뒤, 대문자 AND, OR 식을 항으로 나눈다. 괄호와 WITH 예외는 뗀다. */
function legacyTerms(lic: string): string[] {
  const parts = lic.replace(/[a-z][a-z0-9+.-]*:\/\/\S*/gi, (u) => u.replace(/\//g, "\u0000")).split(/[,/]/)
    .map((p) => p.replace(/\u0000/g, "/").trim()).filter(Boolean);
  const out: string[] = [];
  for (const p of parts) {
    for (const t of splitLicenseExpression(p)) {
      const bare = t.replace(/[()]/g, " ").trim().replace(/\s+WITH\s+\S+$/, "");
      if (bare) out.push(bare);
    }
  }
  return out;
}

// 논리합 표준형의 가지 수 상한. 넘으면 이전 규칙으로 판정한다(병적인 식이 계산을 붙잡지 않게).
const MAX_BRANCHES = 256;

/** 식을 논리합 표준형으로 펼친다. 가지마다 AND 로 묶인 패밀리 집합이다. 상한을 넘으면 null. */
function toBranches(node: LicenseNode, m: LicenseMatcher): string[][] | null {
  if (node.kind === "leaf") return [[m.key(node.id)]];
  const parts = node.children.map((c) => toBranches(c, m));
  if (parts.some((p) => p === null)) return null;
  const ps = parts as string[][][];
  if (node.kind === "or") {
    const all = ps.flat();
    return all.length > MAX_BRANCHES ? null : all;
  }
  let acc: string[][] = [[]];
  for (const p of ps) {
    const next: string[][] = [];
    for (const a of acc) for (const b of p) next.push([...new Set([...a, ...b])]);
    if (next.length > MAX_BRANCHES) return null;
    acc = next;
  }
  return acc;
}

const subsetOf = (small: string[], big: string[], m: LicenseMatcher): boolean => small.every((x) => big.some((y) => m.matches(x, y)));

/** 이전 규칙: 연산자를 버린 항 집합으로 본다. 정답에 OR 가 있으면 한 항, 아니면 모든 항이 있어야 한다. */
function legacySatisfied(expected: string, actual: string[], m: LicenseMatcher): boolean {
  const terms = legacyTerms(expected).map(m.key);
  const has = (t: string): boolean => actual.some((a) => m.matches(t, a));
  return /\sOR\s/.test(expected) ? terms.some(has) : terms.every(has);
}

/**
 * 정답 라이선스 항목 하나를 도구 출력이 만족하는지 본다.
 * 도구가 한 컴포넌트에 낸 라이선스 값들은 모두 적용된다고 보고(AND), 정답 식과 도구 식을 각각 논리합 표준형(OR 가지마다
 * AND 로 묶인 라이선스 집합)으로 펼친다. 도구 식의 모든 가지가 정답 식의 어떤 한 가지를 포함할 때 맞음이다. 다만 도구가 한 값 안에서
 * 정답의 서로 다른 OR 선택지를 AND 로 이었으면 맞지 않는다. 그래서 정답이 AND 이거나 단일인데 도구가 OR 선택지로 낸 것, 도구가 고를 수
 * 있는 가지 중 정답에 없는 가지가 있는 것, 정답이 OR 인데 도구가 그 선택지들을 AND 식으로 낸 것은 인정하지 않는다. 남는 라이선스는
 * 감점하지 않는다.
 * 정답이나 도구 값 중 SPDX 식으로 읽을 수 없는 것이 있으면 이전 규칙(항 집합, 연산자 무시)으로 판정해 이전보다 엄격해지지 않게 한다.
 * Set 을 넘기면 이미 패밀리로 바꾼 항 집합으로 보고 이전 규칙으로 판정한다.
 */
export function licenseSatisfied(expected: string, actual: string[] | Set<string>, m: LicenseMatcher = FAMILY_MATCHER): boolean {
  if (actual instanceof Set) return legacySatisfied(expected, [...actual], m);
  if (actual.length === 0) return false;
  const legacy = (): boolean => legacySatisfied(expected, actual.flatMap(legacyTerms).map(m.key), m);
  const expNode = parseLicenseExpression(expected);
  const toolNodes = actual.map(parseLicenseExpression);
  if (!expNode || toolNodes.some((n) => n === null)) return legacy();
  const expBranches = toBranches(expNode, m);
  const perValue = (toolNodes as LicenseNode[]).map((n) => toBranches(n, m));
  const toolBranches = toBranches({ kind: "and", children: toolNodes as LicenseNode[] }, m);
  if (!expBranches || !toolBranches || perValue.some((b) => b === null)) return legacy();
  // 정답의 서로 다른 OR 선택지를 한 가지에 함께 담았는지. 도구가 한 값 안에서 AND 로 이은 경우만 본다. 값을 여러 개로 나눠 낸 것은
  // 도구마다 뜻이 달라(이중 라이선스의 선택지를 항목별로 나열하는 도구가 많다) AND 로 단정하지 않는다.
  const mixesChoices = (b: string[]): boolean => {
    const inside = expBranches.filter((e) => subsetOf(e, b, m));
    return inside.length > 1 && !inside.some((e) => inside.every((o) => subsetOf(o, e, m)));
  };
  if ((perValue as string[][][]).some((bs) => bs.some(mixesChoices))) return false;
  return toolBranches.every((t) => expBranches.some((e) => subsetOf(e, t, m)));
}

/** 라이선스 값에 든 라이선스 항 전부(연산자, 괄호, WITH 예외는 뺀다). 남는 라이선스를 가려낼 때 쓴다. */
export function licenseTerms(lic: string): string[] {
  const node = parseLicenseExpression(lic);
  if (!node) return legacyTerms(lic);
  const leaves = (n: LicenseNode): string[] => (n.kind === "leaf" ? [n.id] : n.children.flatMap(leaves));
  return leaves(node);
}

/**
 * 라이선스 값들을 모두 적용할 때(AND) 고를 수 있는 선택지. 선택지마다 함께 적용되는 라이선스 항 전부를 담는다.
 * SPDX 식으로 읽을 수 없는 값이 있으면 null 이다.
 */
export function licenseChoices(lics: string[]): string[][] | null {
  const nodes = lics.map(parseLicenseExpression);
  if (nodes.some((n) => n === null)) return null;
  return toBranches({ kind: "and", children: nodes as LicenseNode[] }, { key: (l) => l, matches: (a, b) => a === b });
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
