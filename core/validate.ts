// 정답 데이터(Expected) 런타임 검증 — JSON.parse 캐스트만으로는 깨진 파일이 조용히
// 오채점되거나 다운스트림에서 알 수 없는 크래시가 난다. 로드 시점에 형식을 강제해
// "어느 파일 어느 필드"가 문제인지 즉시 드러낸다. 사양은 core/schema.ts 의 Expected.
import path from "node:path";
import type { Expected, Axis, Scope } from "./schema.js";
import { parsePurl, componentKey } from "./normalize.js";

const INPUT_KINDS = new Set(["source", "sbom", "binary", "firmware", "image"]);
const AXES = new Set<Axis>(["component", "license", "vulnerability", "binary-firmware", "sbom-ingest", "aibom", "reachability"]);
const SCOPES = new Set<Scope>(["direct", "transitive", "unknown"]);
const CATEGORIES = new Set(["source", "dependency", "image", "firmware", "reachability", "aibom"]);
// 정답의 대표 식별자는 CVE, 예외적으로 GHSA(정답 작성 시 기록). 별칭(aliases)도 같은 형식.
// 별칭에는 Go 취약점 데이터베이스 식별자(GO-YYYY-NNNN)도 허용한다(Go 전용 권고는 CVE 가 늦게 붙거나 없다).
const VULN_ID = /^(CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/i;
const ALIAS_ID = /^(CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|GO-\d{4}-\d+|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+|NSWG-ECO-\d+)$/i;

class Ctx {
  errors: string[] = [];
  constructor(private source: string) {}
  fail(path: string, msg: string): void {
    this.errors.push(`${this.source}: ${path} ${msg}`);
  }
  throwIfAny(): void {
    if (this.errors.length) throw new Error(`정답 데이터 형식 오류\n${this.errors.join("\n")}`);
  }
}

const isStr = (v: unknown): v is string => typeof v === "string" && v.length > 0;
const isStrArr = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");

/**
 * expected JSON 을 검증해 Expected 로 반환한다. source 는 오류 메시지용 파일 경로 —
 * 파일명이 <fixture>.json 형태면 fixture 필드와의 일치도 검사한다.
 */
export function validateExpected(data: unknown, source: string): Expected {
  const ctx = new Ctx(source);
  if (typeof data !== "object" || data === null || Array.isArray(data)) {
    ctx.fail("(root)", "객체가 아닙니다");
    ctx.throwIfAny();
  }
  const e = data as Record<string, unknown>;

  if (!isStr(e.fixture)) ctx.fail("fixture", "비어 있지 않은 문자열이어야 합니다");
  else {
    const base = path.basename(source, ".json");
    if (source.endsWith(".json") && e.fixture !== base) {
      ctx.fail("fixture", `파일명(${base})과 일치해야 합니다(현재 "${e.fixture}")`);
    }
  }

  const input = e.input as Record<string, unknown> | undefined;
  if (typeof input !== "object" || input === null) ctx.fail("input", "객체여야 합니다");
  else {
    if (!isStr(input.kind) || !INPUT_KINDS.has(input.kind)) {
      ctx.fail("input.kind", `${[...INPUT_KINDS].join("|")} 중 하나여야 합니다(현재 ${JSON.stringify(input.kind)})`);
    }
    if (!isStr(input.ref)) ctx.fail("input.ref", "비어 있지 않은 문자열이어야 합니다");
    if (input.git !== undefined) {
      const g = input.git as Record<string, unknown> | null;
      if (typeof g !== "object" || g === null) ctx.fail("input.git", "객체여야 합니다");
      else {
        if (input.kind !== "source") ctx.fail("input.git", "kind 가 source 인 입력에만 쓸 수 있습니다");
        if (!isStr(g.url) || !/^https:\/\/github\.com\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+\/?$/.test(g.url)) ctx.fail("input.git.url", "https://github.com/<owner>/<repo> 형식이어야 합니다");
        if (!isStr(g.commit) || !/^[0-9a-f]{40}$/.test(g.commit)) ctx.fail("input.git.commit", "40자리 소문자 커밋 해시여야 합니다(태그, 브랜치 이름은 움직인다)");
        if (!isStr(g.archiveSha256) || !/^[0-9a-f]{64}$/.test(g.archiveSha256)) ctx.fail("input.git.archiveSha256", "64자리 소문자 sha256 이어야 합니다");
        if (g.subdir !== undefined && (!isStr(g.subdir) || path.isAbsolute(g.subdir) || g.subdir.split(/[\\/]/).includes(".."))) {
          ctx.fail("input.git.subdir", "저장소 안의 상대 경로여야 합니다(절대 경로, .. 금지)");
        }
        if (g.swh !== undefined) {
          const w = g.swh as Record<string, unknown> | null;
          if (typeof w !== "object" || w === null) ctx.fail("input.git.swh", "객체여야 합니다");
          else {
            if (w.rev !== `swh:1:rev:${g.commit}`) ctx.fail("input.git.swh.rev", "swh:1:rev:<input.git.commit> 이어야 합니다(git 커밋 해시와 같은 값)");
            if (!isStr(w.dir) || !/^swh:1:dir:[0-9a-f]{40}$/.test(w.dir)) ctx.fail("input.git.swh.dir", "swh:1:dir:<40자리 소문자 해시> 형식이어야 합니다");
            if (typeof w.archived !== "boolean") ctx.fail("input.git.swh.archived", "true 또는 false 여야 합니다");
            if (!isStr(w.checked) || !/^\d{4}-\d{2}-\d{2}$/.test(w.checked)) ctx.fail("input.git.swh.checked", "YYYY-MM-DD 형식이어야 합니다");
          }
        }
        if (isStr(e.fixture) && input.ref !== `fixtures/${e.fixture}`) ctx.fail("input.ref", `git 입력이면 출처 README 를 두는 fixtures/${e.fixture} 여야 합니다`);
      }
    }
  }

  if (e.dbSnapshot !== undefined && (!isStr(e.dbSnapshot) || !/^\d{4}-\d{2}-\d{2}$/.test(e.dbSnapshot))) {
    ctx.fail("dbSnapshot", "YYYY-MM-DD 형식이어야 합니다");
  }
  for (const k of ["vulnComplete", "componentsComplete"] as const) {
    if (e[k] !== undefined && typeof e[k] !== "boolean") ctx.fail(k, "boolean 이어야 합니다");
  }
  for (const k of ["counterpart", "buildTarget", "notes"] as const) {
    if (e[k] !== undefined && typeof e[k] !== "string") ctx.fail(k, "문자열이어야 합니다");
  }
  if (e.tools !== undefined && !isStrArr(e.tools)) ctx.fail("tools", "문자열 배열이어야 합니다");
  if (e.category !== undefined && (!isStr(e.category) || !CATEGORIES.has(e.category))) {
    ctx.fail("category", `${[...CATEGORIES].join("|")} 중 하나여야 합니다`);
  }
  if (e.axes !== undefined) {
    if (!isStrArr(e.axes)) ctx.fail("axes", "문자열 배열이어야 합니다");
    else e.axes.forEach((a, i) => { if (!AXES.has(a as Axis)) ctx.fail(`axes[${i}]`, `알 수 없는 평가 항목 "${a}"`); });
  }
  if (e.rootPurls !== undefined) {
    if (!isStrArr(e.rootPurls)) ctx.fail("rootPurls", "문자열 배열이어야 합니다");
    else e.rootPurls.forEach((p, i) => { if (!parsePurl(p)) ctx.fail(`rootPurls[${i}]`, `purl 로 파싱할 수 없습니다("${p}")`); });
  }
  for (const k of ["fpReasons", "fnReasons"] as const) {
    const rs = e[k];
    if (rs === undefined) continue;
    if (!Array.isArray(rs)) { ctx.fail(k, "배열이어야 합니다"); continue; }
    rs.forEach((r: Record<string, unknown>, i: number) => {
      if (!isStr(r?.id)) ctx.fail(`${k}[${i}].id`, "비어 있지 않은 문자열이어야 합니다");
      if (!isStr(r?.reason)) ctx.fail(`${k}[${i}].reason`, "비어 있지 않은 문자열이어야 합니다");
      if (r?.axis !== undefined && !AXES.has(r.axis as Axis)) ctx.fail(`${k}[${i}].axis`, `알 수 없는 평가 항목 "${r.axis}"`);
    });
  }

  if (!Array.isArray(e.components)) ctx.fail("components", "배열이어야 합니다(비어 있어도 됨)");
  else {
    // 중복 purl 금지 — 채점은 집합 기반이라 정답의 중복이 TP/FN 분모를 부풀린다(큐레이션 오류).
    const seen = new Set<string>();
    e.components.forEach((c: Record<string, unknown>, i: number) => {
      const at = `components[${i}]`;
      if (!isStr(c?.purl)) { ctx.fail(`${at}.purl`, "비어 있지 않은 문자열이어야 합니다"); return; }
      if (!parsePurl(c.purl)) ctx.fail(`${at}.purl`, `purl 로 파싱할 수 없습니다("${c.purl}")`);
      if (typeof c.version !== "string") ctx.fail(`${at}.version`, "문자열이어야 합니다(버전 미고정이면 빈 문자열)");
      if (!isStrArr(c.licenses)) ctx.fail(`${at}.licenses`, "문자열 배열이어야 합니다");
      if (!isStr(c.scope) || !SCOPES.has(c.scope as Scope)) ctx.fail(`${at}.scope`, `${[...SCOPES].join("|")} 중 하나여야 합니다`);
      const key = `${componentKey(c.purl) ?? c.purl}|${c.version ?? ""}`;
      if (seen.has(key)) ctx.fail(`${at}.purl`, `중복입니다("${c.purl}") — 정답의 중복은 채점 분모를 부풀립니다`);
      seen.add(key);
    });
  }

  // 정의된 음성: purl 이어야 하고, 정답 컴포넌트나 rootPurls 와 이름이 겹치면 안 된다(이름 단위 매칭이라
  // 겹치면 같은 이름을 맞힌 도구가 음성을 낸 것으로도 세진다). 중복도 막는다(fpr 분모 부풀림).
  if (e.negatives !== undefined) {
    if (!isStrArr(e.negatives)) ctx.fail("negatives", "문자열 배열이어야 합니다");
    else {
      const nameOf = (p: string): string | null => componentKey(p, { ignoreVersion: true });
      const positives = new Set([...(Array.isArray(e.components) ? e.components : []).map((c: Record<string, unknown>) => (isStr(c?.purl) ? nameOf(c.purl) : null)), ...(isStrArr(e.rootPurls) ? e.rootPurls.map(nameOf) : [])].filter((k): k is string => !!k));
      const seenNeg = new Set<string>();
      e.negatives.forEach((p, i) => {
        const k = parsePurl(p) ? nameOf(p) : null;
        if (!k) { ctx.fail(`negatives[${i}]`, `purl 로 파싱할 수 없습니다("${p}")`); return; }
        if (positives.has(k)) ctx.fail(`negatives[${i}]`, `정답 컴포넌트나 rootPurls 와 이름이 겹칩니다("${p}")`);
        if (seenNeg.has(k)) ctx.fail(`negatives[${i}]`, `중복입니다("${p}")`);
        seenNeg.add(k);
      });
    }
  }

  if (!Array.isArray(e.vulnerabilities)) ctx.fail("vulnerabilities", "배열이어야 합니다(비어 있어도 됨)");
  else {
    e.vulnerabilities.forEach((v: Record<string, unknown>, i: number) => {
      const at = `vulnerabilities[${i}]`;
      if (!isStr(v?.cve) || !VULN_ID.test(v.cve)) ctx.fail(`${at}.cve`, `CVE-YYYY-NNNN 또는 GHSA 형식이어야 합니다(현재 ${JSON.stringify(v?.cve)})`);
      if (!isStr(v?.affectedPurl)) ctx.fail(`${at}.affectedPurl`, "비어 있지 않은 문자열이어야 합니다");
      if (v?.fixedVersion !== undefined && !isStr(v.fixedVersion)) ctx.fail(`${at}.fixedVersion`, "비어 있지 않은 문자열이어야 합니다");
      if (v?.aliases !== undefined) {
        if (!isStrArr(v.aliases)) ctx.fail(`${at}.aliases`, "문자열 배열이어야 합니다");
        else (v.aliases as string[]).forEach((a, j) => { if (!ALIAS_ID.test(a)) ctx.fail(`${at}.aliases[${j}]`, `CVE, GHSA, GO, PYSEC, RUSTSEC, NSWG-ECO 형식이어야 합니다("${a}")`); });
      }
      if (v?.reachability !== undefined && v.reachability !== "affected" && v.reachability !== "not_affected") {
        ctx.fail(`${at}.reachability`, `affected 또는 not_affected 여야 합니다(현재 ${JSON.stringify(v.reachability)})`);
      }
    });
    if (e.vulnComplete === true && e.vulnerabilities.length === 0) {
      ctx.fail("vulnComplete", "true 인데 vulnerabilities 가 비어 있습니다(모순 — 적용 CVE 가 없으면 vulnComplete 를 빼세요)");
    }
  }

  if (e.models !== undefined) {
    if (!Array.isArray(e.models)) ctx.fail("models", "배열이어야 합니다");
    else e.models.forEach((m: Record<string, unknown>, i: number) => {
      const at = `models[${i}]`;
      if (!isStr(m?.file)) ctx.fail(`${at}.file`, "비어 있지 않은 문자열이어야 합니다");
      if (!isStrArr(m?.names) || (m.names as string[]).length === 0) ctx.fail(`${at}.names`, "비어 있지 않은 문자열 배열이어야 합니다");
      if (!isStr(m?.format)) ctx.fail(`${at}.format`, "비어 있지 않은 문자열이어야 합니다");
      if (typeof m?.dangerous !== "boolean") ctx.fail(`${at}.dangerous`, "true 또는 false 여야 합니다");
    });
  }

  // fixture 수용 기준 기록(있을 때만 형식 검사, 존재 여부는 tests/fixture-quality.test.ts 가 본다).
  const DATE = /^\d{4}-\d{2}-\d{2}$/;
  if (e.purpose !== undefined && !isStr(e.purpose)) ctx.fail("purpose", "비어 있지 않은 문자열이어야 합니다");
  if (e.lockfile !== undefined && !["present", "absent", "n/a"].includes(e.lockfile as string)) {
    ctx.fail("lockfile", `present|absent|n/a 중 하나여야 합니다(현재 ${JSON.stringify(e.lockfile)})`);
  }
  if (e.derivation !== undefined) {
    const d = e.derivation as Record<string, unknown>;
    if (typeof d !== "object" || d === null) ctx.fail("derivation", "객체여야 합니다");
    else {
      if (!isStr(d.method)) ctx.fail("derivation.method", "비어 있지 않은 문자열이어야 합니다");
      if (!isStr(d.date) || !DATE.test(d.date)) ctx.fail("derivation.date", "YYYY-MM-DD 형식이어야 합니다");
      for (const k of ["environment", "script"] as const) {
        if (d[k] !== undefined && !isStr(d[k])) ctx.fail(`derivation.${k}`, "비어 있지 않은 문자열이어야 합니다");
      }
    }
  }
  if (e.review !== undefined) {
    const r = e.review as Record<string, unknown>;
    if (typeof r !== "object" || r === null) ctx.fail("review", "객체여야 합니다");
    else {
      if (r.method !== "human" && r.method !== "independent-agent") ctx.fail("review.method", "human 또는 independent-agent 여야 합니다");
      if (!isStr(r.by)) ctx.fail("review.by", "비어 있지 않은 문자열이어야 합니다");
      if (!isStr(r.date) || !DATE.test(r.date)) ctx.fail("review.date", "YYYY-MM-DD 형식이어야 합니다");
      if (r.notes !== undefined && typeof r.notes !== "string") ctx.fail("review.notes", "문자열이어야 합니다");
    }
  }

  ctx.throwIfAny();
  return data as Expected;
}
