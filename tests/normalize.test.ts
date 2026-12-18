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
