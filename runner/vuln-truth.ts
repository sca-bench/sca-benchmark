// 취약점 정답 재검증(truth-check --vulns). 정답 컴포넌트(expected 의 components)를 회차 동결 OSV DB 로
// 전수 조회해 적용 CVE 목록을 만들고, 정답의 vulnerabilities 와 비교한다. 측정 대상 도구의 출력은 쓰지 않는다.
//
// DB: vuln-db refresh 가 동결한 OSV 캐시(<root>/osv/osv-scalibr/<생태계>/all.zip, OSV 공개 버킷의 생태계별 묶음).
// 판정 규칙(OSV 스키마 1.x):
//   - affected[].package 의 생태계와 이름이 컴포넌트와 같고, 그 버전이 affected[].versions 에 있거나
//     ECOSYSTEM, SEMVER 범위(introduced, fixed, last_affected, limit) 안에 있으면 적용으로 본다. GIT 범위는 쓰지 않는다.
//   - withdrawn 이 있는 권고는 뺀다.
//   - CVE 는 권고의 id, aliases, upstream 에서 CVE- 로 시작하는 것을 모은다. CVE 가 없는 권고는 따로 보고한다.
//   - Debian 패키지는 바이너리 패키지 이름(libc6)이 아니라 소스 패키지 이름(glibc)으로 OSV 에 실린다.
//     truth/vuln-recheck.json 의 debSource 로 이름을 옮기고, Debian:<release> 생태계의 범위를 dpkg 버전 비교로 판정한다.
//     Debian 범위의 fixed 는 배포판 리비전(예: 2.36-9+deb12u14)이라 버전을 올리지 않은 백포트 수정도 그대로 반영된다.
//     upstream 버전 범위나 다른 배포판 데이터로 Debian 패키지를 판정하지 않는다.
import { existsSync, readFileSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { inflateRawSync } from "node:zlib";
import { logger } from "../core/log.js";
import { normalizeVulnId, parsePurl } from "../core/normalize.js";
import type { Expected } from "../core/schema.js";
import { validateExpected } from "../core/validate.js";

// ---------- zip 판독(저장, deflate, zip64) ----------

/** zip 파일의 항목을 차례로 넘긴다. filter 가 false 를 돌려주는 항목은 풀지 않는다. */
export function* readZip(buf: Buffer, filter: (name: string) => boolean = () => true): Generator<{ name: string; data: Buffer }> {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("zip 끝 레코드를 찾지 못했습니다");
  let count = buf.readUInt16LE(eocd + 10);
  let cdOff = buf.readUInt32LE(eocd + 16);
  const loc64 = eocd - 20;
  if (loc64 >= 0 && buf.readUInt32LE(loc64) === 0x07064b50) {
    const e64 = Number(buf.readBigUInt64LE(loc64 + 8));
    if (buf.readUInt32LE(e64) === 0x06064b50) {
      count = Number(buf.readBigUInt64LE(e64 + 32));
      cdOff = Number(buf.readBigUInt64LE(e64 + 48));
    }
  }
  let p = cdOff;
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error("zip 중앙 디렉토리가 손상됐습니다");
    const method = buf.readUInt16LE(p + 10);
    let csize = buf.readUInt32LE(p + 20);
    let usize = buf.readUInt32LE(p + 24);
    const nlen = buf.readUInt16LE(p + 28);
    const xlen = buf.readUInt16LE(p + 30);
    const clen = buf.readUInt16LE(p + 32);
    let lho = buf.readUInt32LE(p + 42);
    const name = buf.toString("utf8", p + 46, p + 46 + nlen);
    // zip64 확장 필드: 0xffffffff 인 값만 순서대로 담긴다.
    let x = p + 46 + nlen;
    const xend = x + xlen;
    while (x + 4 <= xend) {
      const id = buf.readUInt16LE(x);
      const sz = buf.readUInt16LE(x + 2);
      if (id === 0x0001) {
        let q = x + 4;
        if (usize === 0xffffffff) { usize = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (csize === 0xffffffff) { csize = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (lho === 0xffffffff) { lho = Number(buf.readBigUInt64LE(q)); q += 8; }
      }
      x += 4 + sz;
    }
    p = xend + clen;
    if (name.endsWith("/") || !filter(name)) continue;
    const start = lho + 30 + buf.readUInt16LE(lho + 26) + buf.readUInt16LE(lho + 28);
    const raw = buf.subarray(start, start + csize);
    if (method === 0) yield { name, data: raw };
    else if (method === 8) yield { name, data: inflateRawSync(raw) };
    else throw new Error(`지원하지 않는 zip 압축 방식 ${method}: ${name}`);
  }
}

// ---------- 생태계별 버전 비교 ----------

/** dpkg 버전 비교(Debian Policy 5.6.12). */
export function compareDpkg(a: string, b: string): number {
  const split = (v: string): [number, string, string] => {
    let epoch = 0;
    const c = v.indexOf(":");
    if (c >= 0) { epoch = Number(v.slice(0, c)) || 0; v = v.slice(c + 1); }
    const h = v.lastIndexOf("-");
    return h >= 0 ? [epoch, v.slice(0, h), v.slice(h + 1)] : [epoch, v, ""];
  };
  const order = (ch: string): number => {
    if (ch === "~") return -1;
    if (/[A-Za-z]/.test(ch)) return ch.charCodeAt(0);
    return ch.charCodeAt(0) + 256;
  };
  const digit = (c: string) => c >= "0" && c <= "9";
  const part = (x: string, y: string): number => {
    let i = 0, j = 0;
    while (i < x.length || j < y.length) {
      // 숫자가 아닌 앞부분을 글자 순서(~ 가 가장 앞, 끝은 0, 글자는 기호보다 앞)로 비교한다.
      while ((i < x.length && !digit(x.charAt(i))) || (j < y.length && !digit(y.charAt(j)))) {
        const ax = i < x.length && !digit(x.charAt(i));
        const ay = j < y.length && !digit(y.charAt(j));
        const cx = ax ? order(x.charAt(i)) : 0;
        const cy = ay ? order(y.charAt(j)) : 0;
        if (cx !== cy) return cx < cy ? -1 : 1;
        if (ax) i++;
        if (ay) j++;
      }
      let nx = "", ny = "";
      while (i < x.length && digit(x.charAt(i))) nx += x.charAt(i++);
      while (j < y.length && digit(y.charAt(j))) ny += y.charAt(j++);
      const d = (Number(nx) || 0) - (Number(ny) || 0);
      if (d !== 0) return d < 0 ? -1 : 1;
    }
    return 0;
  };
  const [ea, ua, ra] = split(a);
  const [eb, ub, rb] = split(b);
  if (ea !== eb) return ea < eb ? -1 : 1;
  return part(ua, ub) || part(ra, rb);
}

/** SemVer 2.0 비교(npm, Go). 앞의 v 는 무시하고, 빌드 메타데이터(+)는 순서에 쓰지 않는다. */
export function compareSemver(a: string, b: string): number {
  const parse = (v: string) => {
    v = v.replace(/^v/, "").split("+")[0] ?? "";
    const dash = v.indexOf("-");
    const core = (dash >= 0 ? v.slice(0, dash) : v).split(".").map((n) => Number(n) || 0);
    const pre = dash >= 0 ? v.slice(dash + 1).split(".") : [];
    return { core, pre };
  };
  const x = parse(a), y = parse(b);
  for (let i = 0; i < 3; i++) {
    const d = (x.core[i] ?? 0) - (y.core[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  if (!x.pre.length || !y.pre.length) return x.pre.length === y.pre.length ? 0 : x.pre.length ? -1 : 1;
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    const p = x.pre[i], q = y.pre[i];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    const np = /^\d+$/.test(p), nq = /^\d+$/.test(q);
    if (np && nq) { const d = Number(p) - Number(q); if (d) return d < 0 ? -1 : 1; continue; }
    if (np !== nq) return np ? -1 : 1;
    if (p !== q) return p < q ? -1 : 1;
  }
  return 0;
}

/** Maven ComparableVersion 비교(maven-artifact 3.5.4 의 알고리즘을 옮긴 것).
 * 숫자와 글자의 경계, '.', '-' 로 나누고 '-' 와 숫자/글자 전환은 하위 목록을 연다. 목록마다 끝의 0 과 빈 한정자를 지운다.
 * 한정자 순서는 alpha < beta < milestone < rc = cr < snapshot < "" = ga = final < sp 이고(3.5.4 에서 release 는 별칭이 아니다), 모르는 한정자는 그 뒤에 글자 순이다. */
type MvnItem = { k: "int"; v: bigint } | { k: "str"; v: string } | { k: "list"; v: MvnItem[] };
const MVN_QUAL = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const MVN_ALIAS: Record<string, string> = { ga: "", final: "", cr: "rc" };
const MVN_RELEASE = String(MVN_QUAL.indexOf(""));
const mvnQualKey = (q: string): string => { const i = MVN_QUAL.indexOf(q); return i >= 0 ? String(i) : `${MVN_QUAL.length}-${q}`; };
const jcmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
function mvnStr(value: string, followedByDigit: boolean): MvnItem {
  if (followedByDigit && value.length === 1) value = value === "a" ? "alpha" : value === "b" ? "beta" : value === "m" ? "milestone" : value;
  return { k: "str", v: MVN_ALIAS[value] ?? value };
}
const mvnIsNull = (it: MvnItem): boolean =>
  it.k === "int" ? it.v === 0n : it.k === "str" ? mvnQualKey(it.v) === MVN_RELEASE : it.v.length === 0;
function mvnCmp(a: MvnItem, b: MvnItem | undefined): number {
  if (a.k === "int") {
    if (!b) return a.v === 0n ? 0 : 1;
    if (b.k === "int") return a.v < b.v ? -1 : a.v > b.v ? 1 : 0;
    return 1;
  }
  if (a.k === "str") {
    if (!b) return jcmp(mvnQualKey(a.v), MVN_RELEASE);
    if (b.k === "int") return -1;
    if (b.k === "str") return jcmp(mvnQualKey(a.v), mvnQualKey(b.v));
    return -1;
  }
  if (!b) return a.v.length === 0 ? 0 : mvnCmp(a.v[0]!, undefined);
  if (b.k === "int") return -1;
  if (b.k === "str") return 1;
  for (let i = 0; i < Math.max(a.v.length, b.v.length); i++) {
    const l = a.v[i], r = b.v[i];
    const res = !l ? (!r ? 0 : -1 * mvnCmp(r, l)) : mvnCmp(l, r);
    if (res !== 0) return res;
  }
  return 0;
}
function mvnParse(version: string): MvnItem {
  version = version.toLowerCase();
  const root: MvnItem & { k: "list" } = { k: "list", v: [] };
  let list = root;
  const stack: (MvnItem & { k: "list" })[] = [root];
  let isDigit = false, start = 0;
  const item = (digit: boolean, buf: string): MvnItem => (digit ? { k: "int", v: BigInt(buf) } : mvnStr(buf, false));
  const open = () => { const l: MvnItem & { k: "list" } = { k: "list", v: [] }; list.v.push(l); list = l; stack.push(l); };
  for (let i = 0; i < version.length; i++) {
    const c = version.charAt(i);
    if (c === ".") {
      list.v.push(i === start ? { k: "int", v: 0n } : item(isDigit, version.slice(start, i)));
      start = i + 1;
    } else if (c === "-") {
      list.v.push(i === start ? { k: "int", v: 0n } : item(isDigit, version.slice(start, i)));
      start = i + 1;
      open();
    } else if (c >= "0" && c <= "9") {
      if (!isDigit && i > start) { list.v.push(mvnStr(version.slice(start, i), true)); start = i; open(); }
      isDigit = true;
    } else {
      if (isDigit && i > start) { list.v.push(item(true, version.slice(start, i))); start = i; open(); }
      isDigit = false;
    }
  }
  if (version.length > start) list.v.push(item(isDigit, version.slice(start)));
  // 안쪽 목록부터 끝의 null 항목(0, 빈 한정자, 빈 목록)을 지운다. 목록이 아닌 항목을 만나면 멈춘다.
  while (stack.length) {
    const l = stack.pop()!;
    for (let i = l.v.length - 1; i >= 0; i--) {
      const last = l.v[i]!;
      if (mvnIsNull(last)) l.v.splice(i, 1);
      else if (last.k !== "list") break;
    }
  }
  return root;
}
export function compareMaven(a: string, b: string): number {
  return mvnCmp(mvnParse(a), mvnParse(b));
}

/** PEP 440 비교(epoch, release, pre, post, dev). 로컬 버전(+)은 무시한다. */
export function comparePep440(a: string, b: string): number {
  const parse = (v: string) => {
    const m = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+.*)?$/i.exec(v.trim());
    if (!m) return null;
    const preMap: Record<string, number> = { a: 0, alpha: 0, b: 1, beta: 1, c: 2, rc: 2, pre: 2, preview: 2 };
    return {
      epoch: Number(m[1] ?? 0),
      rel: (m[2] ?? "0").split(".").map(Number),
      pre: m[3] ? [preMap[m[3].toLowerCase()] ?? 2, Number(m[4] || 0)] as [number, number] : null,
      post: m[5] !== undefined ? Number(m[5]) : m[6] ? Number(m[7] || 0) : null,
      dev: m[8] !== undefined ? Number(m[8] || 0) : null,
    };
  };
  const x = parse(a), y = parse(b);
  if (!x || !y) return a === b ? 0 : a < b ? -1 : 1;
  if (x.epoch !== y.epoch) return x.epoch < y.epoch ? -1 : 1;
  for (let i = 0; i < Math.max(x.rel.length, y.rel.length); i++) {
    const d = (x.rel[i] ?? 0) - (y.rel[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  // 정렬 키: dev 만 있는 판 < pre < 정식판 < post. 같은 단계 안에서는 dev 가 앞선다.
  const key = (v: NonNullable<typeof x>): number[] => [
    v.pre ? v.pre[0] : v.post === null && v.dev !== null ? -1 : 3,
    v.pre ? v.pre[1] : 0,
    v.post === null ? -1 : v.post,
    v.dev === null ? Infinity : v.dev,
  ];
  const kx = key(x), ky = key(y);
  for (let i = 0; i < kx.length; i++) {
    const p = kx[i] ?? 0, q = ky[i] ?? 0;
    if (p !== q) return p < q ? -1 : 1;
  }
  return 0;
}

// ---------- 컴포넌트와 OSV 생태계 ----------

export interface VulnRecheckConfig {
  /** fixture 별 Debian 설정: 배포판 번호와 바이너리 패키지에서 소스 패키지로의 이름 대응. */
  [fixture: string]: { debRelease?: string; debSource?: Record<string, string> } | string | undefined;
}

export interface OsvTarget {
  purl: string; // 정답의 컴포넌트(버전 포함)
  ecosystem: string; // OSV 생태계 이름(예: npm, Maven, Debian:12)
  dbDir: string; // 동결 캐시의 생태계 디렉토리 이름(예: Debian)
  name: string; // OSV 패키지 이름
  version: string;
  compare: (a: string, b: string) => number;
}

const pypiName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, "-");

/** 정답 컴포넌트 하나를 OSV 조회 대상으로 옮긴다. 생태계를 모르면 null 과 이유. */
export function osvTarget(purl: string, version: string, cfg: { debRelease?: string; debSource?: Record<string, string> } = {}): OsvTarget | { purl: string; skip: string } {
  const p = parsePurl(purl);
  const ver = version || p?.version || "";
  const full = p ? `pkg:${p.type}/${p.namespace ? `${p.namespace}/` : ""}${p.name}@${ver}` : purl;
  if (!p) return { purl, skip: "purl 을 읽지 못함" };
  if (!ver) return { purl: full, skip: "정답에 버전 없음" };
  const ns = p.namespace;
  switch (p.type) {
    case "npm": return { purl: full, ecosystem: "npm", dbDir: "npm", name: ns ? `${ns}/${p.name}` : p.name, version: ver, compare: compareSemver };
    case "maven": return { purl: full, ecosystem: "Maven", dbDir: "Maven", name: `${ns}:${p.name}`, version: ver, compare: compareMaven };
    case "pypi": return { purl: full, ecosystem: "PyPI", dbDir: "PyPI", name: pypiName(p.name), version: ver, compare: comparePep440 };
    case "cargo": return { purl: full, ecosystem: "crates.io", dbDir: "crates.io", name: p.name, version: ver, compare: compareSemver };
    case "composer": return { purl: full, ecosystem: "Packagist", dbDir: "Packagist", name: ns ? `${ns}/${p.name}` : p.name, version: ver.replace(/^v(?=\d)/i, ""), compare: compareMaven };
    case "golang": return { purl: full, ecosystem: "Go", dbDir: "Go", name: ns ? `${ns}/${p.name}` : p.name, version: ver.replace(/^v/, ""), compare: compareSemver };
    case "deb": {
      if (!cfg.debRelease) return { purl: full, skip: "Debian 배포판 번호가 설정에 없음(truth/vuln-recheck.json)" };
      const src = cfg.debSource?.[p.name] ?? p.name;
      return { purl: full, ecosystem: `Debian:${cfg.debRelease}`, dbDir: "Debian", name: src, version: ver, compare: compareDpkg };
    }
    default: return { purl: full, skip: `동결 OSV 캐시가 다루지 않는 purl 타입(${p.type})` };
  }
}

// ---------- OSV 범위 판정 ----------

interface OsvEvent { introduced?: string; fixed?: string; last_affected?: string; limit?: string }
export interface OsvRecord {
  id: string;
  aliases?: string[];
  upstream?: string[];
  withdrawn?: string;
  affected?: { package?: { ecosystem?: string; name?: string }; ranges?: { type: string; events: OsvEvent[] }[]; versions?: string[]; ecosystem_specific?: { urgency?: string } }[];
}

/** OSV 명세대로 이벤트를 버전 순으로 정렬한다("0" 이 가장 앞). */
function sortEvents(events: OsvEvent[], cmp: (a: string, b: string) => number): OsvEvent[] {
  const val = (e: OsvEvent) => e.introduced ?? e.fixed ?? e.last_affected ?? e.limit ?? "";
  return [...events].sort((a, b) => {
    const va = val(a), vb = val(b);
    if (va === "0") return vb === "0" ? 0 : -1;
    if (vb === "0") return 1;
    return cmp(va, vb);
  });
}

/** 한 범위(events)에서 버전이 든 구간과 그 구간을 닫는 수정판. 들지 않으면 null.
 * 정렬한 이벤트를 차례로 적용하고, 버전이 든 구간이면 그 뒤 처음 나오는 fixed 를 수정판으로 본다. */
export function rangeHit(version: string, events: OsvEvent[], cmp: (a: string, b: string) => number): { fixed?: string } | null {
  const sorted = sortEvents(events, cmp);
  let affected = false;
  let pos = -1;
  sorted.forEach((e, i) => {
    if (e.introduced !== undefined) { if (e.introduced === "0" || cmp(version, e.introduced) >= 0) { affected = true; pos = i; } }
    else if (e.fixed !== undefined) { if (cmp(version, e.fixed) >= 0) affected = false; }
    else if (e.last_affected !== undefined) { if (cmp(version, e.last_affected) > 0) affected = false; }
    else if (e.limit !== undefined) { if (cmp(version, e.limit) >= 0) affected = false; }
  });
  if (!affected) return null;
  const closing = sorted.slice(pos + 1).find((e) => e.fixed !== undefined || e.last_affected !== undefined || e.limit !== undefined);
  return closing?.fixed !== undefined ? { fixed: closing.fixed } : {};
}

/** 한 범위(events)에 버전이 드는가. */
export function inRange(version: string, events: OsvEvent[], cmp: (a: string, b: string) => number): boolean {
  return rangeHit(version, events, cmp) !== null;
}

/** 권고가 이 대상에 적용되면 그 근거(fixed 판)를 돌려준다. 적용되지 않으면 null. */
export function osvApplies(rec: OsvRecord, t: OsvTarget): { fixed?: string; urgency?: string } | null {
  if (rec.withdrawn) return null;
  for (const a of rec.affected ?? []) {
    const eco = a.package?.ecosystem ?? "";
    const name = a.package?.name ?? "";
    if (eco !== t.ecosystem) continue;
    if ((t.ecosystem === "PyPI" ? pypiName(name) : name) !== t.name) continue;
    const listed = (a.versions ?? []).some((v) => v === t.version || (t.ecosystem === "Go" && v.replace(/^v/, "") === t.version));
    let hit = listed;
    let fixed: string | undefined;
    for (const r of a.ranges ?? []) {
      if (r.type !== "ECOSYSTEM" && r.type !== "SEMVER") continue;
      const h = rangeHit(t.version, r.events, t.compare);
      if (h) {
        hit = true;
        if (h.fixed && (!fixed || t.compare(h.fixed, fixed) < 0)) fixed = h.fixed;
      }
    }
    if (hit) return a.ecosystem_specific?.urgency ? { fixed, urgency: a.ecosystem_specific.urgency } : { fixed };
  }
  return null;
}

export const recordCves = (rec: OsvRecord): string[] => {
  const ids = [rec.id, ...(rec.aliases ?? []), ...(rec.upstream ?? [])];
  if (rec.id.startsWith("DEBIAN-CVE-")) ids.push(rec.id.slice("DEBIAN-".length));
  return [...new Set(ids.map(normalizeVulnId).filter((x) => x.startsWith("CVE-")))].sort();
};

// ---------- DB 조회와 비교 ----------

export interface DerivedVuln {
  // 취약점 식별자. 권고에 CVE 가 있으면 CVE 하나마다 한 항목이고, 없으면 권고 식별자(GHSA 별칭이 있으면 GHSA, 없으면 권고 id)다.
  cve: string;
  affectedPurl: string;
  advisories: string[]; // 이 항목을 낸 권고 id
  ids: string[]; // 이 항목을 낸 권고의 id 와 별칭 전부(정규화)
  noCve?: boolean; // CVE 가 없는 권고에서 나온 항목
  fixedVersion?: string;
  // Debian 추적기가 수정 리비전도 urgency 도 정하지 않은 항목(urgency 'not yet assigned', fixed 없음)만으로 걸린 경우 true.
  // 추적기는 판정 전의 CVE 를 모든 배포판에 영향 있음으로 두므로, 이런 항목은 upstream 영향 범위로 따로 판정한다.
  untriaged?: boolean;
}
export interface VulnRecheck {
  fixture: string;
  vulnComplete: boolean;
  derived: DerivedVuln[];
  // 전수 조회에만 있는 항목. CVE 항목은 그 CVE 가 정답(cve 나 aliases)에 없으면, CVE 없는 권고는 그 id 와 별칭이
  // 하나도 정답에 없으면 여기에 든다. 같은 권고가 CVE 여럿을 가지면 CVE 마다 따로 대조한다.
  onlyDerived: DerivedVuln[];
  onlyExpected: string[]; // 정답에만 있는 식별자
  // 양쪽에 있는 항목 가운데 정답의 fixedVersion 과 동결 DB 의 수정판이 다른 것(대응 제시율의 분모가 달라진다).
  fixedDiff: { cve: string; expected?: string; derived: string[] }[];
  skipped: { purl: string; skip: string }[]; // 조회하지 못한 컴포넌트
}

/** 생태계 묶음을 한 번 읽어, 대상 패키지 이름이 든 권고만 남긴다. */
export class OsvDb {
  private cache = new Map<string, OsvRecord[]>();
  constructor(readonly root: string) {}
  dir(): string { return path.join(this.root, "osv", "osv-scalibr"); }
  has(dbDir: string): boolean { return existsSync(path.join(this.dir(), dbDir, "all.zip")); }
  /** names 가 든 권고만 읽는다. 같은 생태계를 다시 부르면 처음 읽은 결과에서 거른다. */
  records(dbDir: string, names: Set<string>): OsvRecord[] {
    const key = `${dbDir}\n${[...names].sort().join("\n")}`;
    const hit = this.cache.get(key);
    if (hit) return hit;
    const buf = readFileSync(path.join(this.dir(), dbDir, "all.zip"));
    const out: OsvRecord[] = [];
    const needles = [...names].map((n) => JSON.stringify(n));
    for (const { data } of readZip(buf, (n) => n.endsWith(".json"))) {
      const s = data.toString("utf8");
      // PyPI 이름은 표기가 갈리므로 걸러 내지 않고 모두 읽는다.
      if (dbDir !== "PyPI" && !needles.some((n) => s.includes(n))) continue;
      out.push(JSON.parse(s) as OsvRecord);
    }
    this.cache.set(key, out);
    return out;
  }
}

const recordIds = (rec: OsvRecord): string[] => [...new Set([rec.id, ...(rec.aliases ?? []), ...(rec.upstream ?? [])].map(normalizeVulnId))].sort();

export function recheckFixture(exp: Expected, db: OsvDb, cfg: { debRelease?: string; debSource?: Record<string, string> } = {}): VulnRecheck {
  const targets: OsvTarget[] = [];
  const skipped: VulnRecheck["skipped"] = [];
  for (const c of exp.components) {
    const t = osvTarget(c.purl, c.version, cfg);
    if ("skip" in t) { skipped.push(t); continue; }
    if (!db.has(t.dbDir)) { skipped.push({ purl: t.purl, skip: `동결 OSV 캐시에 ${t.dbDir} 생태계가 없음` }); continue; }
    targets.push(t);
  }
  const byKey = new Map<string, DerivedVuln & { cmp: (a: string, b: string) => number }>();
  const byDir = new Map<string, OsvTarget[]>();
  for (const t of targets) byDir.set(t.dbDir, [...(byDir.get(t.dbDir) ?? []), t]);
  for (const [dir, ts] of byDir) {
    const recs = db.records(dir, new Set(ts.map((t) => t.name)));
    for (const t of ts) {
      for (const rec of recs) {
        const hit = osvApplies(rec, t);
        if (!hit) continue;
        const ids = recordIds(rec);
        const cves = recordCves(rec);
        const noCve = cves.length === 0;
        const keys = noCve ? [ids.find((x) => x.startsWith("GHSA-")) ?? normalizeVulnId(rec.id)] : cves;
        for (const key of keys) {
          const k = `${key}\n${t.purl}`;
          const d = byKey.get(k) ?? { cve: key, affectedPurl: t.purl, advisories: [], ids: [], cmp: t.compare, ...(noCve ? { noCve: true } : {}) };
          if (!d.advisories.includes(rec.id)) d.advisories.push(rec.id);
          d.ids = [...new Set([...d.ids, ...ids])].sort();
          if (hit.fixed && (!d.fixedVersion || t.compare(hit.fixed, d.fixedVersion) < 0)) d.fixedVersion = hit.fixed;
          // 수정 리비전이 있으면 urgency 가 비어 있어도 추적기가 판정을 마친 것이다.
          const untriaged = hit.urgency === "not yet assigned" && !hit.fixed;
          d.untriaged = d.advisories.length === 1 ? untriaged : (d.untriaged ?? false) && untriaged;
          if (!d.untriaged) delete d.untriaged;
          byKey.set(k, d);
        }
      }
    }
  }
  const derived: DerivedVuln[] = [...byKey.values()]
    .map(({ cmp: _cmp, ...d }) => ({ ...d, advisories: [...d.advisories].sort() }))
    .sort((a, b) => a.cve.localeCompare(b.cve) || a.affectedPurl.localeCompare(b.affectedPurl));

  const expIdsOf = (v: Expected["vulnerabilities"][number]) => [v.cve, ...(v.aliases ?? [])].map(normalizeVulnId);
  const expIds = new Set(exp.vulnerabilities.flatMap(expIdsOf));
  // 조회 항목이 정답 항목과 맞는가. CVE 항목은 그 CVE 가 정답 항목의 식별자에 있어야 하고(같은 권고의 다른 CVE 나
  // GHSA 로는 맞지 않는다. 채점도 CVE 단위다), CVE 없는 항목은 권고의 id 나 별칭 하나가 있으면 맞는다.
  const matches = (d: DerivedVuln, v: Expected["vulnerabilities"][number]): boolean => {
    const ev = expIdsOf(v);
    return d.noCve ? d.ids.some((x) => ev.includes(x)) : ev.includes(d.cve);
  };
  const onlyDerived = derived.filter((d) => (d.noCve ? !d.ids.some((x) => expIds.has(x)) : !expIds.has(d.cve)));
  // 정답 항목은 조회 항목 하나와 맞거나, 정답 식별자가 조회한 권고의 id 나 별칭에 있으면 DB 에 있는 것으로 본다.
  const onlyExpected = [...new Set(exp.vulnerabilities
    .filter((v) => !derived.some((d) => matches(d, v) || d.ids.some((x) => expIdsOf(v).includes(x))))
    .map((v) => normalizeVulnId(v.cve)))].sort();
  const fixedDiff: VulnRecheck["fixedDiff"] = [];
  const vnorm = (x?: string) => (x ?? "").replace(/^v(?=\d)/, "");
  for (const v of exp.vulnerabilities) {
    const ds = derived.filter((d) => matches(d, v));
    if (!ds.length) continue;
    const got = [...new Set(ds.map((d) => vnorm(d.fixedVersion)))];
    if (!got.includes(vnorm(v.fixedVersion))) fixedDiff.push({ cve: v.cve, ...(v.fixedVersion ? { expected: v.fixedVersion } : {}), derived: got.map((g) => g || "(없음)") });
  }
  return { fixture: exp.fixture, vulnComplete: !!exp.vulnComplete, derived, onlyDerived, onlyExpected, fixedDiff, skipped };
}

/** 정답과 다른 점이 있는가: 조회에만 있는 항목, 정답에만 있는 식별자, 수정판 차이. */
export const hasDiff = (r: VulnRecheck): boolean => r.onlyDerived.length > 0 || r.onlyExpected.length > 0 || r.fixedDiff.length > 0;

export async function vulnRecheck(root: string, expectedDir: string, dbRoot: string, fixture?: string): Promise<VulnRecheck[]> {
  const cfgPath = path.join(root, "truth", "vuln-recheck.json");
  const cfg = (existsSync(cfgPath) ? JSON.parse(await readFile(cfgPath, "utf8")) : {}) as VulnRecheckConfig;
  const db = new OsvDb(dbRoot);
  if (!existsSync(db.dir())) throw new Error(`동결 OSV 캐시가 없습니다: ${db.dir()}`);
  const files = (await readdir(expectedDir)).filter((f) => f.endsWith(".json") && (!fixture || f === `${fixture}.json`)).sort();
  const out: VulnRecheck[] = [];
  const skippedFixtures: string[] = [];
  for (const f of files) {
    const p = path.join(expectedDir, f);
    const exp = validateExpected(JSON.parse(await readFile(p, "utf8")), p);
    // 취약점 정답이 빈 fixture 는 대조할 것이 없어 건너뛰고, 건너뛴 사실을 남긴다(fixture 를 지정하면 그대로 조회한다).
    if (!exp.vulnerabilities.length && !fixture) { skippedFixtures.push(exp.fixture); continue; }
    const fc = cfg[exp.fixture];
    const r = recheckFixture(exp, db, typeof fc === "object" ? fc : {});
    out.push(r);
    const mark = hasDiff(r) ? "✗" : r.skipped.length ? "△" : "✓";
    const noCve = r.onlyDerived.filter((d) => d.noCve).length;
    logger.info(`  ${mark} ${r.fixture}${r.vulnComplete ? " (vulnComplete)" : ""}: 전수 조회 ${r.derived.length}, 정답 ${exp.vulnerabilities.length}, 조회에만 ${r.onlyDerived.length}(CVE 없는 권고 ${noCve}), 정답에만 ${r.onlyExpected.length}, 수정판 다름 ${r.fixedDiff.length}, 조회 못함 ${r.skipped.length}`);
    for (const d of r.onlyDerived) logger.info(`      조회에만 있음 ${d.cve} ${d.affectedPurl} (${d.advisories.join(", ")}${d.noCve ? ", CVE 없음" : ""}${d.fixedVersion ? `, fixed ${d.fixedVersion}` : ""}${d.untriaged ? ", Debian 미분류" : ""})`);
    for (const c of r.onlyExpected) logger.info(`      정답에만 있음 ${c}`);
    for (const f of r.fixedDiff) logger.info(`      수정판 다름   ${f.cve} 정답 ${f.expected ?? "(없음)"} 조회 ${f.derived.join(", ")}`);
    for (const s of r.skipped) logger.info(`      조회 못함     ${s.purl}: ${s.skip}`);
  }
  if (skippedFixtures.length) logger.info(`  취약점 정답이 없어 건너뛴 fixture ${skippedFixtures.length}: ${skippedFixtures.join(", ")}`);
  return out;
}
