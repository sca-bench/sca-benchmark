// core/normalize.ts 단위 테스트 — 식별자 정규화의 실측 흡수 규칙을 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parsePurl,
  componentKey,
  normalizeLicense,
  licenseFamily,
  splitLicenseExpression,
  licenseSatisfied,
  parseLicenseExpression,
  familyMatches,
  matchSets,
  normalizeVulnId,
} from "../core/normalize.js";

test("parsePurl: 기본 형태를 분해한다", () => {
  assert.deepEqual(parsePurl("pkg:npm/lodash@4.17.21"), {
    type: "npm", namespace: undefined, name: "lodash", version: "4.17.21",
  });
  assert.deepEqual(parsePurl("pkg:npm/%40babel/core@7.0.0"), {
    type: "npm", namespace: "@babel", name: "core", version: "7.0.0",
  });
});

test("parsePurl: qualifiers 와 subpath 는 매칭에서 제외한다", () => {
  assert.equal(parsePurl("pkg:npm/lodash@4.17.21?arch=amd64#sub/path")?.version, "4.17.21");
  assert.equal(parsePurl("pkg:deb/debian/curl@7.88.1?distro=debian-12")?.name, "curl");
});

test("parsePurl: purl 이 아니면 null", () => {
  assert.equal(parsePurl("lodash@4.17.21"), null);
  assert.equal(parsePurl(""), null);
  assert.equal(parsePurl("pkg:noname"), null);
});

test("componentKey: golang 은 v 접두 버전을 흡수한다", () => {
  assert.equal(
    componentKey("pkg:golang/github.com/spf13/cobra@v1.8.0"),
    componentKey("pkg:golang/github.com/spf13/cobra@1.8.0"),
  );
});

test("componentKey: composer 도 v 접두 버전을 흡수한다(app-bookstack 실측)", () => {
  assert.equal(
    componentKey("pkg:composer/bacon/bacon-qr-code@v3.1.1"),
    componentKey("pkg:composer/bacon/bacon-qr-code@3.1.1"),
  );
  assert.notEqual(componentKey("pkg:composer/a/b@dev-main"), componentKey("pkg:composer/a/b@ev-main"));
});

test("componentKey: golang 은 대소문자를 가리지 않는다(purl 명세는 소문자, app-caddy 실측)", () => {
  assert.equal(
    componentKey("pkg:golang/github.com/BurntSushi/toml@v1.6.0"),
    componentKey("pkg:golang/github.com/burntsushi/toml@1.6.0"),
  );
  assert.notEqual(componentKey("pkg:maven/Org.Example/Lib@1.0"), componentKey("pkg:maven/org.example/lib@1.0"));
});

test("componentKey: go_package 와 github 타입을 golang 으로 통합한다(go-mod 실측)", () => {
  const canonical = componentKey("pkg:golang/github.com/spf13/cobra@1.8.0");
  assert.equal(componentKey("pkg:go_package/github.com/spf13/cobra@1.8.0"), canonical);
  assert.equal(componentKey("pkg:github/spf13/cobra@1.8.0"), canonical);
});

test("componentKey: pypi 는 대소문자와 구분자를 무시한다", () => {
  assert.equal(
    componentKey("pkg:pypi/Flask_SQLAlchemy@3.0.0"),
    componentKey("pkg:pypi/flask-sqlalchemy@3.0.0"),
  );
});

test("componentKey: ignoreVersion 은 버전을 뗀 키를 준다", () => {
  assert.equal(componentKey("pkg:npm/lodash@4.17.21", { ignoreVersion: true }), "npm/lodash");
  // 버전이 원래 없으면 같은 키.
  assert.equal(componentKey("pkg:npm/lodash"), "npm/lodash");
});

test("normalizeLicense: 통용 별칭을 SPDX 로 통합하고, 모르면 원문 유지", () => {
  assert.equal(normalizeLicense("Apache License, Version 2.0"), "Apache-2.0");
  assert.equal(normalizeLicense("The MIT License"), "MIT");
  assert.equal(normalizeLicense("My Custom License"), "My Custom License");
});

test("licenseFamily: GPL/LGPL 은 버전을 유지한다(법적 구분)", () => {
  assert.equal(licenseFamily("GPL-2.0-only"), "gpl-2.0");
  assert.equal(licenseFamily("GPLv3"), "gpl-3.0");
  assert.equal(licenseFamily("LGPL-2.1-only"), "lgpl-2.1");
  assert.notEqual(licenseFamily("GPL-2.0-only"), licenseFamily("GPL-3.0-only"));
});

test("licenseFamily: BSD/Apache/MIT 는 패밀리로 접는다", () => {
  assert.equal(licenseFamily("BSD-3-Clause"), licenseFamily("BSD License"));
  assert.equal(licenseFamily("Apache-2.0"), licenseFamily("Apache Software License"));
  assert.equal(licenseFamily("MIT"), licenseFamily("The MIT License"));
});

test("licenseFamily: mit 단어 경계 — 'Limited' 는 mit 가 아니다(현재 동작 고정)", () => {
  assert.notEqual(licenseFamily("Limited Use License"), "mit");
  // 하이픈은 단어 경계라 MIT-0 도 mit 패밀리로 접힌다 — 현재 의도된 동작.
  assert.equal(licenseFamily("MIT-0"), "mit");
});

test("normalizeVulnId: 대문자화, 배포판 접두 CVE 는 결정적으로 환원한다", () => {
  assert.equal(normalizeVulnId("cve-2021-44228"), "CVE-2021-44228");
  assert.equal(normalizeVulnId("DEBIAN-CVE-2023-1234"), "CVE-2023-1234");
  assert.equal(normalizeVulnId("UBUNTU-CVE-2023-1234"), "CVE-2023-1234");
  // 독자 번호 체계는 환원하지 않는다.
  assert.equal(normalizeVulnId("GHSA-jfh8-c2jp-5v3q"), "GHSA-JFH8-C2JP-5V3Q");
  assert.equal(normalizeVulnId("BDSA-2021-3775"), "BDSA-2021-3775");
});

test("matchSets: 정규 키로 TP/FP/FN 을 나눈다", () => {
  const r = matchSets(
    ["pkg:npm/lodash@4.17.21", "pkg:npm/minimist@1.2.5"],
    ["pkg:npm/lodash@4.17.21", "pkg:npm/express@4.18.0"],
  );
  assert.deepEqual(r.truePositives, ["pkg:npm/lodash@4.17.21"]);
  assert.deepEqual(r.falseNegatives, ["pkg:npm/minimist@1.2.5"]);
  assert.deepEqual(r.falsePositives, ["pkg:npm/express@4.18.0"]);
});

test("splitLicenseExpression: SPDX 식만 항으로 나누고 공백 있는 이름은 그대로 둔다", () => {
  assert.deepEqual(splitLicenseExpression("MIT OR Apache-2.0"), ["MIT", "Apache-2.0"]);
  assert.deepEqual(splitLicenseExpression("(BSD-3-Clause AND MIT)"), ["BSD-3-Clause", "MIT"]);
  assert.deepEqual(splitLicenseExpression("GPL-2.0-only WITH Classpath-exception-2.0"), ["GPL-2.0-only WITH Classpath-exception-2.0"]);
  assert.deepEqual(splitLicenseExpression("GPL-2.0-only WITH Classpath-exception-2.0 OR MIT"), ["GPL-2.0-only", "MIT"]);
  assert.deepEqual(splitLicenseExpression("BSD License"), ["BSD License"]);
  // 소문자 or 는 연산자가 아니다(PyPI 분류자 문구)
  assert.deepEqual(splitLicenseExpression("GNU Lesser General Public License v2 or later (LGPLv2+)"), ["GNU Lesser General Public License v2 or later (LGPLv2+)"]);
});

test("licenseSatisfied: OR 는 한 항, AND 는 모든 항이 있어야 한다", () => {
  assert.equal(licenseSatisfied("MIT OR Apache-2.0", new Set(["mit"])), true);
  assert.equal(licenseSatisfied("MIT AND Apache-2.0", new Set(["mit"])), false);
  assert.equal(licenseSatisfied("MIT AND Apache-2.0", new Set(["mit", "apache"])), true);
});

// 도구 라이선스 문자열 목록으로 판정한다(채점과 같은 경로).
const sat = (expected: string, tool: string[]): boolean => licenseSatisfied(expected, tool);

test("licenseFamily: AGPL 은 GPL 과 다른 패밀리이고 LGPL 과도 섞이지 않는다", () => {
  assert.equal(licenseFamily("AGPL-3.0-only"), "agpl-3.0");
  assert.equal(licenseFamily("AGPL-3.0-or-later"), "agpl-3.0");
  assert.equal(licenseFamily("GNU Affero General Public License v3"), "agpl-3.0");
  assert.notEqual(licenseFamily("AGPL-3.0-only"), licenseFamily("GPL-3.0-only"));
  assert.notEqual(licenseFamily("AGPL-3.0-only"), licenseFamily("LGPL-3.0-only"));
  assert.notEqual(licenseFamily("LGPL-3.0-only"), licenseFamily("GPL-3.0-only"));
  assert.equal(licenseFamily("GPL-3.0-only"), "gpl-3.0");
  assert.equal(licenseFamily("LGPL-2.1-or-later"), "lgpl-2.1");
});

test("licenseSatisfied: AGPL 정답에 GPL, LGPL 출력은 맞지 않고 반대도 같다", () => {
  assert.equal(sat("AGPL-3.0-only", ["GPL-3.0-only"]), false);
  assert.equal(sat("GPL-3.0-only", ["AGPL-3.0-only"]), false);
  assert.equal(sat("AGPL-3.0-only", ["LGPL-3.0-only"]), false);
  assert.equal(sat("LGPL-3.0-only", ["AGPL-3.0-only"]), false);
  assert.equal(sat("AGPL-3.0-only", ["AGPL-3.0-or-later"]), true);
});

test("parseLicenseExpression: 우선순위(WITH, AND, OR)와 괄호를 따른다", () => {
  assert.deepEqual(parseLicenseExpression("MIT"), { kind: "leaf", id: "MIT" });
  assert.deepEqual(parseLicenseExpression("BSD License"), { kind: "leaf", id: "BSD License" });
  assert.deepEqual(parseLicenseExpression("MIT OR Apache-2.0 AND BSD-3-Clause"), {
    kind: "or", children: [{ kind: "leaf", id: "MIT" }, { kind: "and", children: [{ kind: "leaf", id: "Apache-2.0" }, { kind: "leaf", id: "BSD-3-Clause" }] }],
  });
  assert.deepEqual(parseLicenseExpression("(MIT OR Apache-2.0) AND BSD-3-Clause"), {
    kind: "and", children: [{ kind: "or", children: [{ kind: "leaf", id: "MIT" }, { kind: "leaf", id: "Apache-2.0" }] }, { kind: "leaf", id: "BSD-3-Clause" }],
  });
  assert.deepEqual(parseLicenseExpression("A OR B OR C"), {
    kind: "or", children: [{ kind: "leaf", id: "A" }, { kind: "leaf", id: "B" }, { kind: "leaf", id: "C" }],
  });
  assert.deepEqual(parseLicenseExpression("GPL-2.0-only WITH Classpath-exception-2.0 OR MIT"), {
    kind: "or", children: [{ kind: "leaf", id: "GPL-2.0-only" }, { kind: "leaf", id: "MIT" }],
  });
  assert.deepEqual(parseLicenseExpression("(LicenseRef-X)"), { kind: "leaf", id: "LicenseRef-X" });
  assert.deepEqual(parseLicenseExpression("Zlib WITH LLVM-exception"), { kind: "leaf", id: "Zlib" });
  assert.deepEqual(parseLicenseExpression("DocumentRef-A:LicenseRef-X OR MIT"), {
    kind: "or", children: [{ kind: "leaf", id: "DocumentRef-A:LicenseRef-X" }, { kind: "leaf", id: "MIT" }],
  });
  // SPDX 식으로 읽을 수 없으면 null(이전 규칙으로 판정): 괄호 불일치, 슬래시, 쉼표, 소문자 연산자, 식별자가 아닌 토큰.
  assert.equal(parseLicenseExpression("(MIT OR Apache-2.0"), null);
  assert.equal(parseLicenseExpression("MIT/Apache-2.0"), null);
  assert.equal(parseLicenseExpression("MIT, Apache-2.0"), null);
  assert.equal(parseLicenseExpression("MIT or Apache-2.0"), null);
  assert.equal(parseLicenseExpression("Apache License 2.0 OR MIT"), null);
  // URL 의 슬래시는 구분자가 아니다.
  assert.deepEqual(parseLicenseExpression("https://opensource.org/licenses/MIT"), { kind: "leaf", id: "https://opensource.org/licenses/MIT" });
});

test("licenseSatisfied: 정답이 AND 이면 도구의 OR 식을 인정하지 않는다", () => {
  assert.equal(sat("MIT AND Apache-2.0", ["MIT OR Apache-2.0"]), false);
  assert.equal(sat("MIT AND Apache-2.0", ["MIT AND Apache-2.0"]), true);
  assert.equal(sat("MIT AND Apache-2.0", ["Apache-2.0 AND MIT"]), true);
  assert.equal(sat("MIT AND Apache-2.0", ["MIT", "Apache-2.0"]), true); // 따로 낸 두 값은 둘 다 적용
  assert.equal(sat("MIT AND Apache-2.0", ["MIT"]), false);
});

test("licenseSatisfied: 정답이 OR 이면 도구의 AND 식을 인정하지 않는다", () => {
  assert.equal(sat("MIT OR Apache-2.0", ["MIT AND Apache-2.0"]), false);
  assert.equal(sat("MIT OR Apache-2.0", ["Apache-2.0 OR MIT"]), true);
  assert.equal(sat("MIT OR Apache-2.0", ["MIT"]), true); // 선택지 하나를 단독으로 낸 것은 인정(현행 유지)
  assert.equal(sat("MIT OR Apache-2.0", ["BSD-3-Clause OR MIT"]), false); // 도구 선택지에 정답에 없는 BSD 가 있다
  assert.equal(sat("MIT OR Apache-2.0", ["MIT", "Apache-2.0"]), true); // 값을 나눠 낸 것은 AND 로 단정하지 않는다
  assert.equal(sat("MIT OR Apache-2.0", ["BSD-3-Clause"]), false);
});

test("licenseSatisfied: 단일 정답에 도구의 OR 식은 인정하지 않고 AND 식은 인정한다", () => {
  assert.equal(sat("MIT", ["MIT OR Apache-2.0"]), false);
  assert.equal(sat("MIT", ["MIT"]), true);
  assert.equal(sat("MIT", ["MIT AND BSD-3-Clause"]), true); // 남는 라이선스는 감점하지 않는다(다음 회차 검토 대상)
  assert.equal(sat("MIT", ["The MIT License"]), true);
});

test("licenseSatisfied: 괄호로 섞인 식은 구조대로 판정한다", () => {
  const e = "MPL-2.0 AND (Apache-2.0 OR MIT)";
  assert.equal(sat(e, ["MPL-2.0 AND (Apache-2.0 OR MIT)"]), true);
  assert.equal(sat(e, ["(MIT OR Apache-2.0) AND MPL-2.0"]), true);
  assert.equal(sat(e, ["MPL-2.0", "MIT"]), true);
  assert.equal(sat(e, ["MPL-2.0 OR MIT"]), false); // MPL 을 선택지로만 냈다
  assert.equal(sat(e, ["MPL-2.0 AND Apache-2.0 AND MIT"]), false); // OR 자리를 AND 로 냈다
  assert.equal(sat("Apache-2.0 AND BSD-3-Clause", ["(Apache-2.0 OR MIT) AND BSD-3-Clause"]), false);
});

test("licenseSatisfied: WITH 예외는 패밀리를 바꾸지 않는다", () => {
  assert.equal(sat("Apache-2.0 WITH LLVM-exception", ["Apache-2.0"]), true);
  assert.equal(sat("Apache-2.0", ["Apache-2.0 WITH LLVM-exception"]), true);
  assert.equal(sat("GPL-2.0-only WITH Classpath-exception-2.0", ["GPL-2.0-only"]), true);
  assert.equal(sat("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", ["MIT"]), true);
  assert.equal(sat("GPL-2.0-only WITH Classpath-exception-2.0 AND MIT", ["GPL-2.0-only WITH Classpath-exception-2.0 OR MIT"]), false);
});

test("licenseSatisfied: 중첩 식은 논리합 표준형의 가지로 판정한다", () => {
  // 도구가 고를 수 있는 가지(Apache-2.0)가 단일 정답 MIT 와 다르면, 단일 정답에 OR 식을 인정하지 않는 규칙과 같이 오답이다.
  assert.equal(sat("MIT", ["(MIT AND ISC) OR Apache-2.0"]), false);
  assert.equal(sat("MIT", ["(MIT AND ISC) OR (MIT AND BSD-3-Clause)"]), true); // 모든 가지에 MIT 가 있다
  assert.equal(sat("MIT AND Apache-2.0", ["(MIT AND ISC) OR (Apache-2.0 AND BSD-3-Clause)"]), false);
  assert.equal(sat("MIT AND Apache-2.0", ["(MIT AND Apache-2.0) OR (MIT AND Apache-2.0 AND ISC)"]), true);
  assert.equal(sat("MIT OR Apache-2.0", ["(MIT AND ISC) OR Apache-2.0"]), true); // 가지마다 정답의 한 선택지를 담는다
  assert.equal(sat("(MIT AND ISC) OR Apache-2.0", ["MIT"]), false);
  assert.equal(sat("(MIT AND ISC) OR Apache-2.0", ["ISC AND MIT"]), true);
  assert.equal(sat("(MIT AND ISC) OR Apache-2.0", ["MIT", "ISC"]), true);
});

test("licenseSatisfied: 단독 WITH 식과 괄호만 싼 식별자는 자기 자신과 맞는다", () => {
  assert.equal(sat("Zlib WITH LLVM-exception", ["Zlib WITH LLVM-exception"]), true);
  assert.equal(sat("Zlib WITH LLVM-exception", ["Zlib WITH LLVM-exception AND MIT"]), true);
  assert.equal(sat("(LicenseRef-X)", ["(LicenseRef-X)"]), true);
  assert.equal(sat("LicenseRef-X", ["(LicenseRef-X)"]), true);
  assert.equal(sat("DocumentRef-A:LicenseRef-X", ["DocumentRef-A:LicenseRef-X"]), true);
  assert.equal(sat("DocumentRef-A:LicenseRef-X", ["DocumentRef-B:LicenseRef-X"]), false);
});

test("licenseSatisfied: SPDX 식으로 읽을 수 없는 값은 이전 규칙(항 집합, 연산자 무시)으로 판정한다", () => {
  assert.equal(sat("MIT", ["(MIT OR Apache-2.0"]), true); // 괄호 불일치: 이전처럼 1점
  assert.equal(sat("MIT", ["MIT/Apache-2.0"]), true);
  assert.equal(sat("Apache-2.0", ["MIT/Apache-2.0"]), true);
  assert.equal(sat("MIT", ["MIT, Apache-2.0"]), true);
  assert.equal(sat("MIT AND Apache-2.0", ["MIT/Apache-2.0"]), true);
  assert.equal(sat("MIT OR Apache-2.0", ["MIT/Apache-2.0"]), true);
  assert.equal(sat("MIT", ["https://opensource.org/licenses/MIT"]), true);
  // 소문자 or 는 분류자 문구의 일부일 수 있어 나누지 않는다(이전과 같다).
  assert.equal(sat("LGPL-2.0-or-later", ["GNU Lesser General Public License v2 or later (LGPLv2+)"]), true);
  // 정답 쪽이 비표준이어도 같다.
  assert.equal(sat("MIT/Apache-2.0", ["MIT"]), false);
  assert.equal(sat("MIT/Apache-2.0", ["MIT", "Apache-2.0"]), true);
});

test("licenseFamily: + 는 or-later 와 같은 패밀리다(-only 와 -or-later 는 구분하지 않는다)", () => {
  assert.equal(licenseFamily("GPL-2.0+"), "gpl-2.0");
  assert.equal(licenseFamily("GPL-2.0+"), licenseFamily("GPL-2.0-or-later"));
  assert.equal(sat("GPL-2.0-or-later", ["GPL-2.0+"]), true);
  assert.equal(sat("GPL-2.0+ OR MIT", ["GPL-2.0-or-later"]), true);
});

test("licenseFamily: AGPL, GPL 의 주 버전 표기와 버전 없는 표기", () => {
  assert.equal(licenseFamily("GNU Affero General Public License v3"), "agpl-3.0");
  assert.equal(licenseFamily("AGPL"), "agpl-");
  assert.equal(licenseFamily("GNU Affero"), "agpl-");
  assert.equal(licenseFamily("GPLv2+"), "gpl-2.0");
  assert.equal(familyMatches("agpl-", "agpl-3.0"), true);
  assert.equal(familyMatches("agpl-3.0", "agpl-1.0"), false);
  assert.equal(familyMatches("agpl-", "gpl-3.0"), false);
  assert.equal(familyMatches("lgpl-", "gpl-"), false);
  assert.equal(sat("AGPL-3.0-only", ["GNU Affero General Public License v3"]), true);
  assert.equal(sat("AGPL-3.0-only", ["AGPL"]), true);
  assert.equal(sat("AGPL-3.0-only", ["GNU Affero"]), true);
  assert.equal(sat("AGPL-3.0-only", ["GPL"]), false);
  assert.equal(sat("GPL-3.0-only", ["GPL"]), true);
});
