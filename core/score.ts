// 채점 엔진 — 정답 데이터(Expected)와 도구 출력(ToolOutput)을 받아 평가 항목별 지표를 낸다.
import type { Expected, ToolOutput, Score, Axis } from "./schema.js";
import { matchSets, componentKey, licenseFamily, licenseSatisfied, splitLicenseExpression, normalizeVulnId, type MatchResult } from "./normalize.js";

function prf(tp: number, fp: number, fn: number): { precision: number; recall: number; f1: number } {
  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  return { precision: round(precision), recall: round(recall), f1: round(f1) };
}
const round = (n: number): number => Math.round(n * 1000) / 1000;

/** purl 에 버전이 없으면 version 으로 보강한다. */
function ensurePurlVersion(purl: string, version: string): string {
  return purl.includes("@") || !version ? purl : `${purl}@${version}`;
}

/** 바이너리 OSS 매칭 키 — purl type·namespace 를 무시하고 name@version 으로 본다.
 * 바이너리는 도구마다 생태계 타입이 갈린다(syft=pkg:generic/busybox@1.35.0, 시그니처 매칭 도구=pkg:github/mirror/busybox@1_35_0). */
export function binaryKey(purl: string, version?: string): string | null {
  const m = purl.replace(/^pkg:/, "").match(/([^/@]+)(?:@(.+))?$/);
  if (!m || !m[1]) return null;
  const name = m[1].toLowerCase();
  // 버전 형식 차이 흡수: 시그니처 매칭 도구는 1_35_0(busybox)·1.8.0(go, v 없음), golang purl 은 v1.8.0.
  const v = (version || m[2] || "").replace(/_/g, ".").replace(/^v/i, "").toLowerCase();
  return v ? `${name}@${v}` : name;
}

// 하이브리드 매칭: 직접 의존성은 버전까지, 전이는 이름만 본다. 전이 버전은 핀되지 않아(예: requirements.txt
// 가 직접만 핀) 최신으로 드리프트하므로, "그 패키지를 찾았나"만 보는 게 맞다. 직접 버전 정확도는 그대로 본다.
function hybridComponentMatch(exp: Expected["components"], act: ToolOutput["components"], binaryMode = false): MatchResult {
  if (binaryMode) {
    // 바이너리: purl type·namespace·버전 형식이 도구마다 달라 name@version(정규화)으로 매칭한다.
    const actKeys = new Set(act.map((c) => binaryKey(c.purl, c.version)).filter((k): k is string => !!k));
    const expKeys = new Set(exp.map((c) => binaryKey(c.purl, c.version)).filter((k): k is string => !!k));
    const tp: string[] = [];
    const fn: string[] = [];
    for (const c of exp) {
      const k = binaryKey(c.purl, c.version);
      (k && actKeys.has(k) ? tp : fn).push(c.purl);
    }
    const fp = act.filter((c) => { const k = binaryKey(c.purl, c.version); return !(k && expKeys.has(k)); }).map((c) => c.purl);
    return { truePositives: tp, falsePositives: fp, falseNegatives: fn };
  }
  const actFull = new Set<string>();
  const actName = new Set<string>();
  for (const c of act) {
    const fk = componentKey(c.purl);
    if (fk) actFull.add(fk);
    const nk = componentKey(c.purl, { ignoreVersion: true });
    if (nk) actName.add(nk);
  }
  const expDirectFull = new Set<string>();
  const expTransName = new Set<string>();
  const tp: string[] = [];
  const fn: string[] = [];
  for (const c of exp) {
    const purl = ensurePurlVersion(c.purl, c.version);
    // 전이거나, 직접이라도 정답에 버전이 없으면(추상 범위 fixture: 버전이 설치 시점에 드리프트) 이름만 매칭한다.
    if (c.scope === "transitive" || !c.version) {
      const nk = componentKey(purl, { ignoreVersion: true });
      if (nk) expTransName.add(nk);
      (nk && actName.has(nk) ? tp : fn).push(c.purl);
    } else {
      const fk = componentKey(purl);
      if (fk) expDirectFull.add(fk);
      (fk && actFull.has(fk) ? tp : fn).push(c.purl);
    }
  }
  const fp: string[] = [];
  for (const c of act) {
    const fk = componentKey(c.purl);
    const nk = componentKey(c.purl, { ignoreVersion: true });
    const matched = (fk !== null && expDirectFull.has(fk)) || (nk !== null && expTransName.has(nk));
    if (!matched) fp.push(c.purl);
  }
  return { truePositives: tp, falsePositives: fp, falseNegatives: fn };
}

/** 스캔 대상 프로젝트 자기 자신(rootPurls)을 도구 출력에서 걸러낸다 — 이름 단위(버전 무시).
 * 루트 모듈을 SBOM 에 넣는 것은 도구의 표기 스타일이지 과탐이 아니므로 TP 도 FP 도 아니게 한다. */
// 파일 단위 라이선스를 담으려고 어댑터가 만드는 합성 구성요소(pkg:generic/<fixture>, bomlens 의 deep-license 와
// scancode)도 프로젝트 자신이다. 정답이 그 purl 을 직접 담는 경우(파일 라이선스 fixture)가 아니면 함께 거른다.
// 프로젝트 자신은 purl 타입을 빼고 비교한다. 도구마다 프로젝트를 다른 타입으로 낸다(ORT 는 패키지 관리자
// 이름을 써서 pkg:gradle, pkg:pnpm, pkg:gomod 로, 정답의 rootPurls 는 pkg:maven, pkg:npm, pkg:golang 이다).
// 정답 컴포넌트와 negatives 가 이 키와 겹치지 않는지는 tests/expected-schema.test.ts 가 확인한다.
export function rootKeyOf(purl: string): string | null {
  return componentKey(purl, { ignoreVersion: true })?.replace(/^[^/]+\//, "") ?? null;
}

/** 프로젝트 자신으로 보고 매칭에서 뺄 키(타입 없는 namespace/name). */
export function rootKeys(exp: Expected): Set<string> {
  const synthetic = `pkg:generic/${exp.fixture}`;
  const expectsSynthetic = exp.components.some((c) => rootKeyOf(c.purl) === rootKeyOf(synthetic));
  const rootList = [...(exp.rootPurls ?? []), ...(expectsSynthetic ? [] : [synthetic])];
  return new Set(rootList.map((p) => rootKeyOf(p)).filter((k): k is string => !!k));
}

function excludeRoots(exp: Expected, comps: ToolOutput["components"]): ToolOutput["components"] {
  const roots = rootKeys(exp);
  const subjectDigest = inputImageDigest(exp);
  if (!roots.size && !subjectDigest) return comps;
  return comps.filter((c) => {
    if (subjectDigest && isSubjectImage(c.purl, subjectDigest)) return false;
    const k = rootKeyOf(c.purl);
    return !(k && roots.has(k));
  });
}

/** 이미지 fixture 의 입력(input.ref)에 고정한 sha256 해시. 없으면 undefined. */
function inputImageDigest(exp: Expected): string | undefined {
  return exp.input?.ref?.match(/@(sha256:[0-9a-f]{64})/i)?.[1]?.toLowerCase();
}

/** 스캔한 이미지 자신을 가리키는 pkg:oci 컴포넌트인지(버전 자리의 sha256 해시가 입력과 같은지).
 * 이미지 자신은 그 안에 든 구성요소가 아니라 스캔 대상이므로 rootPurls 처럼 TP 도 FP 도 아니게 한다. */
function isSubjectImage(purl: string, digest: string): boolean {
  if (!/^pkg:oci\//i.test(purl)) return false;
  const version = decodeURIComponent(purl.split("?")[0]?.split("@")[1] ?? "").toLowerCase();
  return version === digest;
}

export function scoreComponents(exp: Expected, out: ToolOutput): Score {
  // 바이너리·펌웨어(firmware 카테고리)는 name@version 매칭으로 도구별 purl type 차이를 흡수한다.
  const comps = excludeRoots(exp, out.components);
  const m = hybridComponentMatch(exp.components, comps, exp.category === "firmware");
  // scope 오표시: 정답(배포물 구성)에서 찾은 구성요소(TP)에 도구가 scope: optional 을 붙인 수.
  // 매칭과 별개로 센다(optional 도 검출로 인정한다). excluded 는 파싱에서 빠져 미탐(FN)으로 이미 드러난다.
  const optionalNames = new Set(comps.filter((c) => c.optional).map((c) => componentKey(c.purl, { ignoreVersion: true })).filter((k): k is string => !!k));
  const scopeMislabeled = m.truePositives.filter((p) => {
    const k = componentKey(p, { ignoreVersion: true });
    return k !== null && optionalNames.has(k);
  });
  // 해당 건이 있을 때만 지표와 목록을 붙인다(없으면 0 으로 읽는다. 기존 점수 형식을 바꾸지 않는다).
  const withScope = (d: MatchResult): Score["detail"] => (scopeMislabeled.length ? { ...d, scopeMislabeled } : d);
  const scopeMetric: Record<string, number> = scopeMislabeled.length ? { scopeMislabeled: scopeMislabeled.length } : {};
  // 정답이 전이까지 완전할 때만 precision/F1 을 채점한다. 직접만 담은 fixture 에서는
  // 전이를 찾는 도구가 과탐으로 불리해지므로 recall 만 본다(과탐 목록도 비운다).
  if (exp.componentsComplete) {
    const metrics = prf(m.truePositives.length, m.falsePositives.length, m.falseNegatives.length);
    return mkScore(out, "component", { ...metrics, ...scopeMetric, ...negativeMetrics(exp, comps, metrics.recall) }, withScope(m));
  }
  const recall = m.truePositives.length + m.falseNegatives.length === 0
    ? 1
    : round(m.truePositives.length / (m.truePositives.length + m.falseNegatives.length));
  return mkScore(out, "component", { recall, ...scopeMetric, ...negativeMetrics(exp, comps, recall) }, withScope({ ...m, falsePositives: [] }));
}

/**
 * 정의된 음성(exp.negatives)에 대한 지표. OWASP Benchmark 의 Youden 지수를 컴포넌트 평가 항목에 옮긴 것이다.
 * - negatives: 음성 수, negativesReported: 그중 도구가 낸 수(이름 단위, 버전 무시)
 * - fpr: negativesReported / negatives
 * - youden: 재현율(TPR) - fpr. 1 이면 배포물을 다 찾고 음성은 하나도 내지 않은 것, 0 이면 무작위 수준이다.
 * 음성이 없는 fixture 와 바이너리, 펌웨어(이름@버전 매칭)에서는 아무 키도 붙이지 않는다(기존 점수 형식 유지).
 * 음성은 정답 컴포넌트와 이름이 겹치지 않으므로(검증에서 강제) 보고된 음성은 언제나 과탐의 부분집합이다.
 */
export function negativeMetrics(exp: Expected, comps: ToolOutput["components"], recall: number): Record<string, number> {
  const negs = exp.negatives ?? [];
  if (negs.length === 0 || exp.category === "firmware") return {};
  const reported = new Set(comps.map((c) => componentKey(c.purl, { ignoreVersion: true })).filter((k): k is string => !!k));
  const keys = [...new Set(negs.map((p) => componentKey(p, { ignoreVersion: true })).filter((k): k is string => !!k))];
  if (keys.length === 0) return {};
  const hit = keys.filter((k) => reported.has(k)).length;
  const fpr = round(hit / keys.length);
  return { negatives: keys.length, negativesReported: hit, fpr, youden: round(recall - fpr) };
}

export function scoreLicenses(exp: Expected, out: ToolOutput): Score {
  // 도구가 찾은 컴포넌트에 한해, 기대 라이선스가 실제 출력에 들어 있는지 본다(패밀리 일치).
  // 찾지 못한 컴포넌트는 컴포넌트 평가 항목에서 이미 감점되므로 분모에 넣지 않는다(평가 항목마다 변수 하나만 잰다).
  // 찾은 것이 하나도 없으면 판정할 대상이 없어 licenseMatchRate 를 내지 않는다(평균에서 빠진다).
  // 예외: 파일 단위 라이선스 fixture(category source)는 컴포넌트 평가 항목이 없고 라이선스 검출 자체가 측정 대상이라,
  // 찾지 못한 것도 오답으로 센다.
  const detectionIsLicense = exp.category === "source";
  const actByKey = new Map<string, Set<string>>();
  // 같은 컴포넌트의 라이선스 값을 원문 그대로도 모은다. 판정은 이쪽으로 하고(식 구조를 본다) 위 집합은 표시용이다.
  const licByKey = new Map<string, string[]>();
  for (const c of out.components) {
    // 라이선스는 패키지 단위라 버전을 무시하고 이름으로 매칭한다(추상 범위 fixture 의 version="" 도 매칭).
    const k = componentKey(c.purl, { ignoreVersion: true });
    if (!k) continue;
    const set = actByKey.get(k) ?? new Set<string>();
    for (const l of c.licenses) for (const t of splitLicenseExpression(l)) set.add(licenseFamily(t));
    actByKey.set(k, set);
    licByKey.set(k, [...(licByKey.get(k) ?? []), ...c.licenses]);
  }
  let expectedTotal = 0;
  let denom = 0;
  let correct = 0;
  // 오답 중 도구가 라이선스를 아예 내지 않은 경우(누락)를 따로 센다. 점수는 같고(누락도 오답) 표시만 나눈다.
  let missing = 0;
  const falseNegatives: string[] = [];
  const truePositives: string[] = [];
  for (const c of exp.components) {
    if (c.licenses.length === 0) continue;
    expectedTotal++;
    const k = componentKey(c.purl, { ignoreVersion: true });
    const found = k ? actByKey.get(k) : undefined;
    if (!found && !detectionIsLicense) continue;
    const act = found ?? new Set<string>();
    denom++;
    const lics = (k ? licByKey.get(k) : undefined) ?? [];
    const ok = c.licenses.every((l) => licenseSatisfied(l, lics));
    if (ok) {
      correct++;
      truePositives.push(`${c.purl} [${c.licenses.join(",")}]`);
    } else {
      if (act.size === 0) missing++;
      falseNegatives.push(`${c.purl} 기대[${c.licenses.join(",")}] 실제[${[...act].join(",") || "없음"}]`);
    }
  }
  // 정답에 라이선스가 하나도 없으면 잴 것이 없어 1, 정답은 있는데 찾은 것이 없으면 지표를 내지 않는다.
  const metrics: Record<string, number> = { evaluated: denom, expected: expectedTotal, licenseMissing: missing };
  if (expectedTotal === 0) metrics.licenseMatchRate = 1;
  else if (denom > 0) metrics.licenseMatchRate = round(correct / denom);
  return mkScore(out, "license", metrics, {
    truePositives,
    falsePositives: [],
    falseNegatives,
  });
}

export function scoreVulns(exp: Expected, out: ToolOutput): Score {
  // v1: CVE 식별자 단위로 정밀도/재현율(작은 정답 집합 기준). purl 페어링은 후속.
  // 별칭(aliases, 정답 작성 시 기록): 같은 취약점의 다른 식별자(GHSA 등)로 보고해도 같은 취약점을
  // 찾은 것이므로 대표 CVE 로 환원해 TP 로 인정한다. 식별자 체계 차이를 미탐+과탐으로
  // 이중 벌점하지 않는다(목적 기준: 취약점 대응은 별칭으로도 가능하다).
  const toCanonical = new Map<string, string>();
  for (const v of exp.vulnerabilities) {
    const c = normalizeVulnId(v.cve);
    for (const a of v.aliases ?? []) toCanonical.set(normalizeVulnId(a), c);
  }
  const canon = (id: string): string => {
    const n = normalizeVulnId(id);
    return toCanonical.get(n) ?? n;
  };
  const expCves = new Set(exp.vulnerabilities.map((v) => normalizeVulnId(v.cve)));
  const actCves = new Set(out.vulnerabilities.map((v) => canon(v.cve)));
  const tp = [...expCves].filter((c) => actCves.has(c));
  const fn = [...expCves].filter((c) => !actCves.has(c));
  const fp = [...actCves].filter((c) => !expCves.has(c));
  // 정답이 완전할 때만 precision/F1 을 채점한다(완전하지 않으면 실제 CVE가 오탐으로 잡혀 무의미).
  let metrics: Record<string, number>;
  let detailFp: string[];
  if (exp.vulnComplete) {
    metrics = prf(tp.length, fp.length, fn.length);
    detailFp = fp;
  } else {
    metrics = { recall: round(tp.length / Math.max(1, expCves.size)) };
    detailFp = [];
  }
  // 대응(고칠 버전 제시율): 고칠 수 있는 기대 CVE(정답에 fixedVersion 이 있는 것) 중 도구가
  // 고칠 버전을 제시한 비율. CVE 단위 집합으로 세어 중복 보고(여러 패키지, 별칭)가 분자를
  // 부풀리지 않게 하고, 분모를 fixable 로 한정해 수정판이 없는(unfixed, wontfix) CVE 가
  // 대응율의 상한을 왜곡하지 않게 한다(백포트 fixture 처럼 unfixed 가 섞인 정답에서 중요).
  const fixable = new Set(exp.vulnerabilities.filter((v) => v.fixedVersion).map((v) => normalizeVulnId(v.cve)));
  const withFix = new Set(
    out.vulnerabilities.filter((v) => v.fixedVersion && fixable.has(canon(v.cve))).map((v) => canon(v.cve)),
  );
  metrics.remediationRate = fixable.size === 0 ? 1 : round(withFix.size / fixable.size);
  return mkScore(out, "vulnerability", metrics, {
    truePositives: tp,
    falsePositives: detailFp,
    falseNegatives: fn,
  });
}

/**
 * 도달성 판정. 도구의 판정은 다음 규칙으로 읽는다.
 * - 보고했고 reachable 이 false 가 아니면 "affected"(판정 기능이 없으면 보고 = 영향 있음)
 * - 보고했지만 reachable === false 이거나, 보고하지 않았으면 "not_affected"
 *   (grype 는 링크되지 않은 패키지의 취약점을 아예 빼고, osv-scanner 는 기본 출력에서 숨긴다)
 * 단 not_affected 로 인정하려면 도구가 그 패키지를 찾았어야 한다(컴포넌트로 냈거나 그 패키지의 취약점을 보고).
 * 패키지 자체를 못 본 도구가 "보고하지 않음"으로 거름 점수를 받지 않게 하기 위해서다. 못 본 것은 미탐에 "미검출"로 남는다.
 * 지표는 둘이다.
 * - affectedKept: affected 정답 중 도구도 affected 로 둔 비율. 100% 미만이면 실제로 호출되는 취약점을 숨긴 것이다.
 * - notAffectedFiltered: not_affected 정답 중 도구가 not_affected 로 거른 비율(노이즈 감소).
 * detail: 검출 = 맞은 판정, 과탐 = 숨기면 안 되는 것을 숨김, 미탐 = 걸러야 할 것을 영향 있음으로 둠.
 */
export function scoreReachability(exp: Expected, out: ToolOutput): Score {
  const reported = new Map<string, boolean>(); // 정규화 식별자 → 영향 있음으로 보고했는가
  for (const v of out.vulnerabilities) {
    const id = normalizeVulnId(v.cve);
    reported.set(id, (reported.get(id) ?? false) || v.reachable !== false);
  }
  const pkgKey = (purl?: string): string | undefined => (purl ? componentKey(purl, { ignoreVersion: true }) ?? undefined : undefined);
  const seenPkgs = new Set<string>();
  for (const c of out.components) { const k = pkgKey(c.purl); if (k) seenPkgs.add(k); }
  for (const v of out.vulnerabilities) { const k = pkgKey(v.affectedPurl); if (k) seenPkgs.add(k); }
  const verdict = (v: Expected["vulnerabilities"][number]): "affected" | "not_affected" => {
    const ids = [v.cve, ...(v.aliases ?? [])].map(normalizeVulnId);
    return ids.some((id) => reported.get(id) === true) ? "affected" : "not_affected";
  };
  const tp: string[] = [];
  const hidden: string[] = [];
  const kept: string[] = [];
  let aTotal = 0;
  let aKept = 0;
  let nTotal = 0;
  let nFiltered = 0;
  for (const v of exp.vulnerabilities) {
    if (!v.reachability) continue;
    const got = verdict(v);
    if (v.reachability === "affected") {
      aTotal++;
      if (got === "affected") { aKept++; tp.push(`${v.cve} 영향 있음 유지`); }
      else hidden.push(`${v.cve} 실제로 호출되는데 숨김`);
    } else {
      nTotal++;
      const k = pkgKey(v.affectedPurl);
      if (got === "affected") kept.push(`${v.cve} 호출되지 않는데 영향 있음으로 보고`);
      else if (k && !seenPkgs.has(k) && ![v.cve, ...(v.aliases ?? [])].some((id) => reported.has(normalizeVulnId(id)))) kept.push(`${v.cve} 패키지 미검출(거른 것으로 보지 않음)`);
      else { nFiltered++; tp.push(`${v.cve} 영향 없음으로 거름`); }
    }
  }
  const metrics: Record<string, number> = {};
  if (aTotal > 0) metrics.affectedKept = round(aKept / aTotal);
  if (nTotal > 0) metrics.notAffectedFiltered = round(nFiltered / nTotal);
  return mkScore(out, "reachability", metrics, { truePositives: tp, falsePositives: hidden, falseNegatives: kept });
}

/**
 * AI 모델 파일(aibom 평가 항목). 정답 모델마다 도구 출력에서 이름(names 중 하나, 대소문자 무시)이 같은 모델을 찾는다.
 * - modelRecall: 정답 모델 중 찾은 비율
 * - formatAccuracy: 정답 모델 중 형식까지 맞힌 비율(못 찾으면 틀린 것으로 센다)
 * - dangerousRecall: 위험 직렬화 정답 중 위험으로 표시한 비율
 * - dangerousPrecision: 도구가 위험으로 표시한 정답 모델 중 실제 위험한 비율(표시가 없으면 매기지 않는다)
 * detail: 검출 = 찾은 모델, 미탐 = 못 찾았거나 형식이 틀렸거나 위험을 놓친 것, 과탐 = 위험하지 않은데 위험 표시.
 */
export function scoreAibom(exp: Expected, out: ToolOutput): Score {
  const truth = exp.models ?? [];
  const models = out.models ?? [];
  const find = (names: string[]): (typeof models)[number] | undefined => {
    const want = new Set(names.map((n) => n.toLowerCase()));
    return models.find((m) => want.has(m.name.toLowerCase()));
  };
  const tp: string[] = [];
  const fn: string[] = [];
  const fp: string[] = [];
  let found = 0;
  let formatOk = 0;
  let dTotal = 0;
  let dHit = 0;
  let flagged = 0;
  let flaggedOk = 0;
  for (const t of truth) {
    const m = find(t.names);
    if (t.dangerous) dTotal++;
    if (!m) {
      fn.push(`${t.file} 모델 미검출`);
      continue;
    }
    found++;
    tp.push(`${t.file} (${m.format ?? "형식 없음"})`);
    if (m.format === t.format) formatOk++;
    else fn.push(`${t.file} 형식 기대[${t.format}] 실제[${m.format ?? "없음"}]`);
    if (m.dangerous) {
      flagged++;
      if (t.dangerous) { flaggedOk++; dHit++; }
      else fp.push(`${t.file} 위험 직렬화가 아닌데 위험 표시`);
    } else if (t.dangerous) {
      fn.push(`${t.file} 위험 직렬화 미표시`);
    }
  }
  const n = Math.max(1, truth.length);
  const metrics: Record<string, number> = { modelRecall: round(found / n), formatAccuracy: round(formatOk / n) };
  if (dTotal > 0) metrics.dangerousRecall = round(dHit / dTotal);
  if (flagged > 0) metrics.dangerousPrecision = round(flaggedOk / flagged);
  return mkScore(out, "aibom", metrics, { truePositives: tp, falsePositives: fp, falseNegatives: fn });
}

function mkScore(
  out: ToolOutput,
  axis: Axis,
  metrics: Record<string, number>,
  detail: Score["detail"],
): Score {
  return {
    tool: out.tool,
    toolVersion: out.toolVersion,
    fixture: out.fixture,
    axis,
    grade: out.grade,
    metrics,
    detail,
  };
}

/** 정답 데이터가 담은 평가 항목(데이터 기준). scoreAll 의 평가 항목 게이팅과 site 의 measured 가
 * 이 한 함수를 공유한다 — 두 곳에 따로 복제되면 드리프트로 표가 깨진다.
 * exp.axes 한정은 여기서 적용하지 않는다(채점 후 필터, 호출부 책임 — 기존 동작 유지). */
export function expectedAxes(exp: Expected): Axis[] {
  const axes: Axis[] = [];
  if (exp.components.length > 0) axes.push("component");
  // 라이선스는 컴포넌트 생성과 독립으로 채점한다(파일 단위 라이선스 도구는 컴포넌트를 내지 않음).
  if (exp.components.some((c) => c.licenses.length > 0)) axes.push("license");
  if (exp.vulnerabilities.length > 0) axes.push("vulnerability");
  if (exp.vulnerabilities.some((v) => v.reachability)) axes.push("reachability");
  if ((exp.models ?? []).length > 0) axes.push("aibom");
  return axes;
}

/** 이 fixture 에서 실제로 채점하는 평가 항목: 정답 데이터가 담은 평가 항목(expectedAxes)을 exp.axes 한정으로 거른 것.
 * 어댑터에 넘기는 FixtureInput.axes 가 이것이다. exp.axes 만 넘기면 axes 를 적지 않은 fixture(예: go-vuln-subpackage)는
 * 도달성을 채점하면서도 어댑터가 판정 옵션(osv-scanner --all-vulns, bomlens --reachability, grype 합본)을 켜지 않는다. */
export function scoredAxes(exp: Expected): Axis[] {
  return expectedAxes(exp).filter((a) => !exp.axes || exp.axes.includes(a));
}

/**
 * 정답 데이터가 담은 평가 항목과 도구가 기여하는 평가 항목(produces)의 교집합만 채점한다.
 * 생성 도구(syft 등)를 취약점 평가 항목에서 채점하지 않도록 막는다.
 */
export function scoreAll(exp: Expected, out: ToolOutput, produces: Axis[]): Score[] {
  const can = new Set(produces);
  const has = new Set(expectedAxes(exp));
  const scores: Score[] = [];
  if (has.has("component") && (can.has("component") || can.has("binary-firmware"))) {
    scores.push(scoreComponents(exp, out));
  }
  if (has.has("license") && can.has("license")) scores.push(scoreLicenses(exp, out));
  if (has.has("vulnerability") && can.has("vulnerability")) scores.push(scoreVulns(exp, out));
  // 도달성은 취약점을 내는 모든 도구를 같은 규칙으로 잰다. 판정 기능이 없는 도구는 보고한 것을 모두
  // "영향 있음"으로 보므로 안전 100%, 노이즈 감소 0% 로 드러난다(미지원을 따로 표시하지 않는다).
  if (has.has("reachability") && can.has("vulnerability")) scores.push(scoreReachability(exp, out));
  if (has.has("aibom") && can.has("aibom")) scores.push(scoreAibom(exp, out));
  return scores;
}
