// 라이선스 구분 강화 규칙(ScoringRules.preciseLicense)의 대조. 패밀리에 더해 -only 와 -or-later, BSD 조항 수,
// Apache 와 MPL 의 판을 본다. 적히지 않은 속성은 "?" 로 둔다.
// "X WITH 예외" 의 예외는 대조하지 않는다. 기본 규칙과 같이 X 만 보므로, 예외를 빠뜨리거나 잘못 더한 것은 드러나지 않는다.
// 예외를 붙인 폐기 식별자(GPL-2.0-with-classpath-exception)도 GPL-2.0-only 와 같다고 본다.
import { FAMILY_MATCHER, licenseChoices, licenseFamily, licenseTerms, type LicenseMatcher } from "./normalize.js";

const UNKNOWN = "?";

/** "Apache License, Version 2.0" 처럼 판 앞의 쉼표를 없앤다. 쉼표는 라이선스 구분자로 읽히므로 이름을 두 항으로 쪼갠다. */
export function joinVersionComma(lic: string): string {
  return lic.replace(/,\s*(?=(?:version|v)\.?\s*\d)/gi, " ");
}

/** "2" 는 "2.0" 으로 맞춘다. 없으면 "?". */
function versionOf(t: string): string {
  const v = t.match(/\d+(?:\.\d+)?/)?.[0];
  return v === undefined ? UNKNOWN : v.includes(".") ? v : `${v}.0`;
}

/** 구분 키. "패밀리|속성|속성". 구분 대상이 아닌 라이선스는 패밀리 하나다. */
export function preciseKey(lic: string): string {
  const t = lic.trim().toLowerCase();
  const gpl = /agpl|affero/.test(t) ? "agpl" : /lgpl|(lesser|library) general public/.test(t) ? "lgpl" : /gpl|general public license/.test(t) ? "gpl" : undefined;
  if (gpl) {
    // 접미사 없는 GPL-2.0 은 SPDX 가 폐기한 식별자로, 규격상 GPL-2.0-only 와 같다. "GPLv2", "GPL 2" 는 어느 쪽인지 적지 않은 것이다.
    const later = /or[- ](any[- ])?(later|newer|greater)|\d\+/.test(t);
    const only = /\bonly\b/.test(t) || /^[al]?gpl-\d\.\d(-with-.+)?$/.test(t);
    return `${gpl}|${versionOf(t)}|${later ? "later" : only ? "only" : UNKNOWN}`;
  }
  if (/^0bsd$|zero[- ]clause bsd/.test(t)) return "0bsd";
  if (/bsd/.test(t)) {
    // BSD-3-Clause-Clear 같은 변형은 다른 라이선스다.
    if (/^bsd-\d-clause-.+$/.test(t)) return t;
    const clause = t.match(/(\d)[- ]?clause/)?.[1] ?? t.match(/^bsd[- ]?(\d)$/)?.[1]
      ?? (/\b(new|modified|revised)\b/.test(t) ? "3" : /\b(simplified|freebsd)\b/.test(t) ? "2" : /\b(original|old)\b/.test(t) ? "4" : UNKNOWN);
    return `bsd|${clause}`;
  }
  if (/apache/.test(t)) return `apache|${versionOf(t)}`;
  if (/mpl|mozilla/.test(t)) return `mpl|${versionOf(t)}`;
  return licenseFamily(lic);
}

/** 키 두 개의 대조. acceptUnknown 이면 한쪽이 적지 않은 속성은 무엇과도 맞는다. */
function matches(a: string, b: string, acceptUnknown: boolean): boolean {
  if (a === b) return true;
  const x = a.split("|");
  const y = b.split("|");
  return acceptUnknown && x.length > 1 && x.length === y.length && x.every((v, i) => v === y[i] || (i > 0 && (v === UNKNOWN || y[i] === UNKNOWN)));
}

export const PRECISE_STRICT: LicenseMatcher = { key: preciseKey, matches: (a, b) => matches(a, b, false) };
export const PRECISE_ACCEPT: LicenseMatcher = { key: preciseKey, matches: (a, b) => matches(a, b, true) };

// 판을 적지 않은 이름과 SPDX 식별자를 잇는 표. 패밀리 규칙이 다루지 않는 것 중 공개 raw 에 나온 이름이다.
const LOOSE_NAMES: [RegExp, string][] = [
  [/^artistic/, "artistic"],
  [/^afl|academic free/, "afl"],
  [/^psf|python software foundation/, "psf"],
  [/^zpl|zope public/, "zpl"],
  [/^epl|eclipse public/, "epl"],
];
const looseName = (t: string): string | undefined => LOOSE_NAMES.find(([re]) => re.test(t))?.[1];

/** 두 항이 같은 라이선스를 가리키는가. 특정하지 않은 표기는 특정한 표기와 같다고 본다. precise 가 거짓이면 패밀리만 같아도 된다. */
function sameLicense(a: string, b: string, precise: boolean): boolean {
  if (PRECISE_ACCEPT.matches(preciseKey(a), preciseKey(b))) return true;
  return !precise && FAMILY_MATCHER.matches(licenseFamily(a), licenseFamily(b));
}

/**
 * 도구가 낸 라이선스 항이 정답의 어느 항으로 설명되는가(남는 라이선스가 아닌가).
 * 정답이 -or-later 면 그보다 높은 판도 정답이 허용하는 것으로 본다.
 * precise 가 거짓이면 패밀리로만 본다(라이선스 구분 강화를 켜지 않은 경우).
 */
export function explainedBy(term: string, expected: string[], precise: boolean): boolean {
  const t = term.trim().toLowerCase();
  const [fam, ver] = preciseKey(term).split("|");
  return expected.some((e) => {
    if (sameLicense(e, term, precise)) return true;
    const loose = looseName(t);
    if (loose && !/\d/.test(t) && loose === looseName(e.trim().toLowerCase())) return true;
    const [ef, ev, es] = preciseKey(e).split("|");
    return es === "later" && ef === fam && Number(ver) > Number(ev);
  });
}

// 라이선스를 가리키지 않는 값과 SPDX 예외 식별자. 파일 라이선스 어댑터는 식을 토큰으로 나눠 예외 이름도 라이선스 자리에 낸다.
const NOT_A_LICENSE = /^(unknown|noassertion|none|other|dual license|see .*|sha256:[0-9a-f]+|[a-z]+:\/\/\S+)$/i;
const SPDX_EXCEPTION = /^(?!.*-with-)\S+-exception(-[\d.]+)?$|^linux-syscall-note$/i;

/** 정답의 선택지. 선택지마다 함께 적용되는 라이선스 항이다. */
export function expectedChoices(licenses: string[]): string[][] {
  return licenseChoices(licenses) ?? [licenses.flatMap(licenseTerms)];
}

/**
 * 도구 값 하나에서 정답이 설명하지 않는 항(extra)과 라이선스 항 전부(terms).
 * AND 로 이은 항들은 정답의 한 선택지 안에서 모두 설명되어야 한다. 정답이 "MIT OR (ISC AND Apache-2.0)" 일 때 "MIT AND ISC" 의
 * ISC 는 남는 것이다. 값을 여러 개로 나눠 낸 것은 AND 로 단정하지 않으므로 값마다 따로 본다(licenseSatisfied 와 같다).
 */
export function extraTerms(value: string, choices: string[][], precise: boolean): { terms: string[]; extra: string[] } {
  const isLicense = (t: string): boolean => !NOT_A_LICENSE.test(t) && !SPDX_EXCEPTION.test(t);
  const text = joinVersionComma(value);
  const branches = (licenseChoices([text]) ?? licenseTerms(text).map((t) => [t])).map((b) => b.filter(isLicense));
  const extra = branches.flatMap((b) => {
    // 남는 항이 가장 적은 선택지로 본다. 같으면 도구가 온전히 담은 선택지다.
    const left = choices.map((c) => ({ missing: c.filter((e) => !b.some((t) => explainedBy(t, [e], precise))).length, terms: b.filter((t) => !explainedBy(t, c, precise)) }));
    return left.sort((x, y) => x.terms.length - y.terms.length || x.missing - y.missing)[0]?.terms ?? b;
  });
  return { terms: [...new Set(branches.flat())], extra: [...new Set(extra)] };
}

/** 같은 라이선스의 다른 표기를 하나로 줄인다. 특정한 표기를 남겨, 특정하지 않은 표기를 덧붙여도 수가 늘지 않게 한다. */
export function distinctLicenses(terms: string[], precise: boolean): string[] {
  const vague = (t: string): number => preciseKey(t).split(UNKNOWN).length;
  const out: string[] = [];
  for (const t of [...terms].sort((a, b) => vague(a) - vague(b))) if (!out.some((o) => sameLicense(o, t, precise))) out.push(t);
  return out;
}
