// 취약점 정답 재검증(runner/vuln-truth.ts, truth-check --vulns)의 버전 비교, 범위 판정, 정답 대조 규칙을 고정한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { deflateRawSync } from "node:zlib";
import {
  compareDpkg, compareMaven, comparePep440, compareSemver, inRange, rangeHit, osvApplies, osvTarget, readZip,
  recheckFixture, recordCves, OsvDb, hasDiff, type OsvRecord, type OsvTarget,
} from "../runner/vuln-truth.js";
import { mkExpected } from "./helpers.js";

const sign = (n: number) => Math.sign(n);

test("compareDpkg: Debian 리비전과 ~ 의 순서", () => {
  assert.equal(sign(compareDpkg("2.36-9+deb12u13", "2.36-9+deb12u14")), -1);
  assert.equal(sign(compareDpkg("2.36-9+deb12u9", "2.36-9+deb12u13")), -1);
  assert.equal(sign(compareDpkg("3.0.17-1~deb12u3", "3.0.17-1")), -1);
  assert.equal(sign(compareDpkg("3.0.17-1~deb12u3", "3.0.17-1~deb12u2")), 1);
  assert.equal(sign(compareDpkg("1:1.0-1", "2.0-1")), 1);
  assert.equal(compareDpkg("2.36-9", "2.36-9"), 0);
  assert.equal(sign(compareDpkg("2.36-10~0", "2.36-9+deb12u13")), 1);
});

test("compareSemver: 프리릴리스와 v 접두", () => {
  assert.equal(sign(compareSemver("1.2.3", "1.2.10")), -1);
  assert.equal(sign(compareSemver("v1.2.3", "1.2.3")), 0);
  assert.equal(sign(compareSemver("1.0.0-rc.1", "1.0.0")), -1);
  assert.equal(sign(compareSemver("1.0.0-alpha.2", "1.0.0-alpha.10")), -1);
  assert.equal(sign(compareSemver("0.0.0-20230101-abc", "0.1.0")), -1);
});

// maven-artifact 3.5.4 의 ComparableVersion 출력으로 만든 표(2026-12-20):
//   java -cp maven-artifact-3.5.4.jar org.apache.maven.artifact.versioning.ComparableVersion <a> <b>
const MAVEN_3_5_4: [string, string, number][] = [
  ["1.0-rc1", "1.0.0-beta1", 1],
  ["1.0", "1.0.0", 0],
  ["1", "1-ga", 0],
  ["1.0-final", "1", 0],
  ["1.0-release", "1", 1],
  ["2.0-rc1", "2.0", -1],
  ["1.0-sp1", "1.0", 1],
  ["1.0-cr1", "1.0-rc1", 0],
  ["1.0-alpha1", "1.0-a1", 0],
  ["1.0-beta", "1.0-b", -1],
  ["1.0-m1", "1.0-milestone-1", 0],
  ["1.0-snapshot", "1.0", -1],
  ["1.0-rc1", "1.0-snapshot", -1],
  ["1.0-xyz", "1.0", 1],
  ["1.0-xyz", "1.0-sp", 1],
  ["1.0-abc", "1.0-xyz", -1],
  ["1.0.1", "1.0-rc", 1],
  ["1-1", "1", 1],
  ["1.0-1", "1.0.1", -1],
  ["2.13.4", "2.13.4.2", -1],
  ["4.1.110.Final", "4.1.124.Final", -1],
  ["4.1.110.Final", "4.1.110", 0],
  ["33.3.1-android", "33.7.2-android", -1],
  ["33.3.1-jre", "33.7.2-android", -1],
  ["33.7.2-jre", "33.7.2-android", 1],
  ["1.0a1", "1.0-alpha-1", 0],
  ["1.0.0.0", "1", 0],
  ["1.0-0", "1", 0],
  ["1.2.3-SNAPSHOT", "1.2.3", -1],
  ["2.0.0.RELEASE", "2.0.0", 1],
  ["1.0.RC1", "1.0", -1],
  ["1.0-RC1", "1.0-rc-1", 0],
  ["3.2.1-jre", "3.2.1", 1],
  ["1.0.0-beta.2", "1.0.0-beta.10", -1],
  ["1.10", "1.9", 1],
  ["0.9.9-SNAPSHOT", "0.9.9-rc1", 1],
  ["1.0-20260101.123456-1", "1.0", 1],
  ["1.0-alpha", "1.0-alpha-0", 0],
  ["5.3.0.M1", "5.3.0", -1],
  ["5.3.0-M1", "5.3.0-RC1", -1],
];

test("compareMaven: maven-artifact 3.5.4 ComparableVersion 과 같은 순서", () => {
  for (const [x, y, want] of MAVEN_3_5_4) {
    assert.equal(sign(compareMaven(x, y)), want, `${x} vs ${y}`);
    assert.equal(sign(compareMaven(y, x)), want === 0 ? 0 : -want, `${y} vs ${x}`);
  }
});

test("comparePep440: dev, pre, 정식판, post 순서", () => {
  const order = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1"];
  for (let i = 0; i + 1 < order.length; i++) assert.equal(sign(comparePep440(order[i]!, order[i + 1]!)), -1, `${order[i]} < ${order[i + 1]}`);
  assert.equal(comparePep440("3.1.5", "3.1.5"), 0);
});

test("rangeHit: 이벤트를 버전 순으로 정렬해, 버전이 든 구간을 닫는 수정판을 돌려준다", () => {
  const ev = [{ introduced: "3.0.0" }, { fixed: "4.0.0" }, { introduced: "0" }, { fixed: "2.0.0" }];
  assert.deepEqual(rangeHit("1.0.0", ev, compareSemver), { fixed: "2.0.0" });
  assert.deepEqual(rangeHit("3.5.0", ev, compareSemver), { fixed: "4.0.0" });
  assert.equal(rangeHit("2.5.0", ev, compareSemver), null);
  assert.deepEqual(rangeHit("1.0.0", [{ introduced: "0" }, { last_affected: "1.2.0" }], compareSemver), {});
  const t = osvTarget("pkg:npm/x", "1.0.0") as OsvTarget;
  assert.deepEqual(osvApplies({ id: "X", affected: [{ package: { ecosystem: "npm", name: "x" }, ranges: [{ type: "SEMVER", events: ev }] }] }, t), { fixed: "2.0.0" });
});

test("inRange: introduced, fixed, last_affected", () => {
  const ev = [{ introduced: "0" }, { fixed: "2.36-9+deb12u14" }];
  assert.equal(inRange("2.36-9+deb12u13", ev, compareDpkg), true);
  assert.equal(inRange("2.36-9+deb12u14", ev, compareDpkg), false);
  // 여러 구간: 1.x 는 1.5 에서, 2.x 는 2.3 에서 고쳐졌다.
  const two = [{ introduced: "2.0.0" }, { fixed: "2.3.0" }, { introduced: "1.0.0" }, { fixed: "1.5.0" }];
  assert.equal(inRange("1.4.0", two, compareSemver), true);
  assert.equal(inRange("1.6.0", two, compareSemver), false);
  assert.equal(inRange("2.2.0", two, compareSemver), true);
  assert.equal(inRange("1.2.0", [{ introduced: "1.0.0" }, { last_affected: "1.2.0" }], compareSemver), true);
  assert.equal(inRange("1.2.1", [{ introduced: "1.0.0" }, { last_affected: "1.2.0" }], compareSemver), false);
});

const deb = (cfg = { debRelease: "12", debSource: { libc6: "glibc" } }) => osvTarget("pkg:deb/debian/libc6@2.36-9+deb12u13", "2.36-9+deb12u13", cfg) as OsvTarget;

test("osvTarget: Debian 바이너리 이름을 소스 이름으로, 배포판을 생태계로 옮긴다", () => {
  const t = deb();
  assert.equal(t.ecosystem, "Debian:12");
  assert.equal(t.name, "glibc");
  assert.deepEqual(osvTarget("pkg:deb/debian/libc6@2.36", "2.36"), { purl: "pkg:deb/debian/libc6@2.36", skip: "Debian 배포판 번호가 설정에 없음(truth/vuln-recheck.json)" });
  assert.equal((osvTarget("pkg:npm/%40babel/core", "7.0.0") as OsvTarget).name, "@babel/core");
  assert.equal((osvTarget("pkg:pypi/Jinja2", "3.0.1") as OsvTarget).name, "jinja2");
  assert.equal((osvTarget("pkg:golang/golang.org/x/net", "v0.1.0") as OsvTarget).version, "0.1.0");
  assert.ok("skip" in osvTarget("pkg:npm/left-pad", ""));
});

test("osvApplies: Debian 백포트 리비전으로 고친 CVE 는 적용되지 않는다", () => {
  const rec = (fixed?: string): OsvRecord => ({
    id: "DEBIAN-CVE-2026-1", upstream: ["CVE-2026-1"],
    affected: [
      { package: { ecosystem: "Debian:13", name: "glibc" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }] },
      { package: { ecosystem: "Debian:12", name: "glibc" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, ...(fixed ? [{ fixed }] : [])] }] },
    ],
  });
  assert.deepEqual(osvApplies(rec("2.36-9+deb12u14"), deb()), { fixed: "2.36-9+deb12u14" });
  assert.equal(osvApplies(rec("2.36-9+deb12u10"), deb()), null);
  assert.deepEqual(osvApplies(rec(), deb()), { fixed: undefined }); // 수정판 없음(unfixed)
  assert.equal(osvApplies({ ...rec(), withdrawn: "2026-01-01T00:00:00Z" }, deb()), null);
  const nya: OsvRecord = { id: "DEBIAN-CVE-2026-3", affected: [{ package: { ecosystem: "Debian:12", name: "glibc" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }], ecosystem_specific: { urgency: "not yet assigned" } }] };
  assert.deepEqual(osvApplies(nya, deb()), { fixed: undefined, urgency: "not yet assigned" });
  // 다른 배포판(Debian:13)의 범위로는 판정하지 않는다.
  const only13: OsvRecord = { id: "DEBIAN-CVE-2026-2", affected: [{ package: { ecosystem: "Debian:13", name: "glibc" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }] }] };
  assert.equal(osvApplies(only13, deb()), null);
});

test("osvApplies: versions 목록에 있으면 적용, GIT 범위는 쓰지 않는다", () => {
  const t = osvTarget("pkg:pypi/werkzeug", "3.1.5") as OsvTarget;
  const listed: OsvRecord = { id: "PYSEC-1", affected: [{ package: { ecosystem: "PyPI", name: "Werkzeug" }, versions: ["3.1.5"], ranges: [{ type: "GIT", events: [{ introduced: "0" }] }] }] };
  assert.ok(osvApplies(listed, t));
  const gitOnly: OsvRecord = { id: "PYSEC-2", affected: [{ package: { ecosystem: "PyPI", name: "werkzeug" }, ranges: [{ type: "GIT", events: [{ introduced: "0" }] }] }] };
  assert.equal(osvApplies(gitOnly, t), null);
});

test("recordCves: id, aliases, upstream 과 DEBIAN-CVE 접두에서 CVE 만 모은다", () => {
  assert.deepEqual(recordCves({ id: "GHSA-aaaa-bbbb-cccc", aliases: ["CVE-2024-1", "PYSEC-1"] }), ["CVE-2024-1"]);
  assert.deepEqual(recordCves({ id: "DEBIAN-CVE-2010-4756" }), ["CVE-2010-4756"]);
  assert.deepEqual(recordCves({ id: "DSA-1-1", upstream: ["CVE-2024-2", "CVE-2024-3"] }), ["CVE-2024-2", "CVE-2024-3"]);
  assert.deepEqual(recordCves({ id: "GHSA-xxxx-yyyy-zzzz" }), []);
});

/** 시험용 zip(deflate) 을 만든다. 판독기는 CRC 를 보지 않으므로 0 으로 둔다. */
function mkZip(files: Record<string, string>): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let off = 0;
  for (const [name, body] of Object.entries(files)) {
    const data = deflateRawSync(Buffer.from(body));
    const n = Buffer.from(name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(8, 8); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(body.length, 22); lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(8, 10); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(body.length, 24); ch.writeUInt16LE(n.length, 28); ch.writeUInt32LE(off, 42);
    locals.push(lh, n, data);
    centrals.push(ch, n);
    off += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(Object.keys(files).length, 8); end.writeUInt16LE(Object.keys(files).length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, end]);
}

test("readZip: deflate 항목을 풀고 filter 로 거른다", () => {
  const z = mkZip({ "a.json": '{"id":"A"}', "b.txt": "x" });
  const got = [...readZip(z, (n) => n.endsWith(".json"))].map((e) => [e.name, e.data.toString()]);
  assert.deepEqual(got, [["a.json", '{"id":"A"}']]);
});

test("recheckFixture: 조회에만, 정답에만, CVE 없는 권고, GHSA 별칭 대조", () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "scab-vt-"));
  const dir = path.join(root, "osv", "osv-scalibr", "npm");
  mkdirSync(dir, { recursive: true });
  const adv = (id: string, aliases: string[], fixed: string) => JSON.stringify({ id, aliases, affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed }] }] }] });
  writeFileSync(path.join(dir, "all.zip"), mkZip({
    "GHSA-1.json": adv("GHSA-1111-1111-1111", ["CVE-2021-1"], "4.17.21"),
    "GHSA-2.json": adv("GHSA-2222-2222-2222", ["CVE-2021-2"], "4.17.21"),
    "GHSA-3.json": adv("GHSA-3333-3333-3333", [], "4.17.21"),
    "GHSA-4.json": adv("GHSA-4444-4444-4444", ["CVE-2019-4"], "4.17.0"), // 이미 고쳐진 판
    "GHSA-5.json": adv("GHSA-5555-5555-5555", ["CVE-2021-5"], "4.17.21"),
    "OTHER-6.json": adv("OTHER-6", ["GHSA-6666-6666-6666"], "4.17.21"), // CVE 없이 GHSA 별칭만 있는 권고
  }));
  const exp = mkExpected({
    vulnComplete: true,
    components: [
      { purl: "pkg:npm/lodash", version: "4.17.20", licenses: [], scope: "direct" },
      { purl: "pkg:cargo/serde", version: "1.0.0", licenses: [], scope: "direct" },
    ],
    vulnerabilities: [
      { cve: "CVE-2021-1", affectedPurl: "pkg:npm/lodash@4.17.20" },
      { cve: "GHSA-5555-5555-5555", affectedPurl: "pkg:npm/lodash@4.17.20" }, // 정답이 GHSA 로 담은 것
      { cve: "CVE-2020-9", affectedPurl: "pkg:npm/lodash@4.17.20" },
      { cve: "GHSA-6666-6666-6666", affectedPurl: "pkg:npm/lodash@4.17.20" }, // 별칭으로 맞는다
    ],
  });
  const r = recheckFixture(exp, new OsvDb(root));
  assert.deepEqual(r.derived.map((d) => d.cve), ["CVE-2021-1", "CVE-2021-2", "CVE-2021-5", "GHSA-3333-3333-3333", "GHSA-6666-6666-6666"]);
  // CVE-2021-5 는 정답이 GHSA 로만 담아 CVE 단위로는 빠진 것이다. GHSA-3333 은 CVE 없는 권고로 정답에 없다.
  assert.deepEqual(r.onlyDerived.map((d) => d.cve), ["CVE-2021-2", "CVE-2021-5", "GHSA-3333-3333-3333"]);
  assert.equal(r.onlyDerived[0]?.fixedVersion, "4.17.21");
  assert.equal(r.onlyDerived[2]?.noCve, true);
  assert.deepEqual(r.onlyExpected, ["CVE-2020-9"]);
  assert.deepEqual(r.skipped, [{ purl: "pkg:cargo/serde@1.0.0", skip: "동결 OSV 캐시에 crates.io 생태계가 없음" }]);
  assert.equal(hasDiff(r), true);
});

/** 시험용 OSV 캐시를 만든다. */
function mkDb(eco: string, files: Record<string, string>): OsvDb {
  const root = mkdtempSync(path.join(os.tmpdir(), "scab-vt-"));
  const dir = path.join(root, "osv", "osv-scalibr", eco);
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, "all.zip"), mkZip(files));
  return new OsvDb(root);
}

test("recheckFixture: CVE 없는 권고도 수정판을 정답과 비교한다", () => {
  const db = mkDb("Go", { "GO-1.json": JSON.stringify({ id: "GO-2024-0001", aliases: ["GHSA-fqpg-rq76-99pq"], affected: [{ package: { ecosystem: "Go", name: "github.com/jackc/pgx/v5" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "5.5.2" }] }] }] }) });
  const base = mkExpected({
    vulnComplete: true,
    components: [{ purl: "pkg:golang/github.com/jackc/pgx/v5", version: "v5.5.1", licenses: [], scope: "direct" }],
    vulnerabilities: [{ cve: "GHSA-fqpg-rq76-99pq", affectedPurl: "pkg:golang/github.com/jackc/pgx/v5@v5.5.1", fixedVersion: "v5.5.2", aliases: ["GO-2024-0001"] }],
  });
  assert.equal(hasDiff(recheckFixture(base, db)), false);
  const wrong = recheckFixture({ ...base, vulnerabilities: [{ ...base.vulnerabilities[0]!, fixedVersion: "v99.0.0" }] }, db);
  assert.deepEqual(wrong.fixedDiff, [{ cve: "GHSA-fqpg-rq76-99pq", expected: "v99.0.0", derived: ["5.5.2"] }]);
  assert.equal(hasDiff(wrong), true);
});

test("recheckFixture: 권고 하나의 CVE 여럿은 CVE 마다 대조한다", () => {
  const db = mkDb("npm", { "a.json": JSON.stringify({ id: "GHSA-aaaa-aaaa-aaaa", aliases: ["CVE-2024-1", "CVE-2024-2"], affected: [{ package: { ecosystem: "npm", name: "x" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] }] }) });
  const exp = mkExpected({
    vulnComplete: true,
    components: [{ purl: "pkg:npm/x", version: "1.0.0", licenses: [], scope: "direct" }],
    vulnerabilities: [{ cve: "CVE-2024-1", affectedPurl: "pkg:npm/x@1.0.0", fixedVersion: "2.0.0", aliases: ["GHSA-aaaa-aaaa-aaaa"] }],
  });
  const r = recheckFixture(exp, db);
  assert.deepEqual(r.onlyDerived.map((d) => d.cve), ["CVE-2024-2"]);
  assert.deepEqual(r.onlyExpected, []);
});

test("recheckFixture: Debian 은 소스 패키지와 리비전으로 판정하고, 수정판 없는 미분류 항목을 표시한다", () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "scab-vt-deb-"));
  const dir = path.join(root, "osv", "osv-scalibr", "Debian");
  mkdirSync(dir, { recursive: true });
  const rec = (n: number, events: object[]) => JSON.stringify({
    id: `DEBIAN-CVE-2026-${n}`, upstream: [`CVE-2026-${n}`],
    affected: [{ package: { ecosystem: "Debian:12", name: "openssl" }, ranges: [{ type: "ECOSYSTEM", events }], ecosystem_specific: { urgency: "not yet assigned" } }],
  });
  writeFileSync(path.join(dir, "all.zip"), mkZip({
    "a.json": rec(1, [{ introduced: "0" }]), // 판정 전
    "b.json": rec(2, [{ introduced: "0" }, { fixed: "3.0.22-1~deb12u2" }]), // 백포트 리비전에서 수정, 이 판에는 적용
    "c.json": rec(3, [{ introduced: "0" }, { fixed: "3.0.17-1~deb12u2" }]), // 이 판보다 앞서 수정
  }));
  const exp = mkExpected({
    vulnComplete: true,
    components: [{ purl: "pkg:deb/debian/libssl3", version: "3.0.17-1~deb12u3", licenses: [], scope: "direct" }],
    vulnerabilities: [{ cve: "CVE-2026-2", affectedPurl: "pkg:deb/debian/libssl3@3.0.17-1~deb12u3", fixedVersion: "3.0.22-1~deb12u2" }],
  });
  const r = recheckFixture(exp, new OsvDb(root), { debRelease: "12", debSource: { libssl3: "openssl" } });
  assert.deepEqual(r.derived.map((d) => [d.cve, d.fixedVersion, d.untriaged]), [
    ["CVE-2026-1", undefined, true],
    ["CVE-2026-2", "3.0.22-1~deb12u2", undefined],
  ]);
  assert.deepEqual(r.onlyDerived.map((d) => d.cve), ["CVE-2026-1"]);
  assert.deepEqual(r.fixedDiff, []);
  // 정답이 수정판을 비워 두었는데 DB 에 수정 리비전이 있으면 수정판 차이로 보고한다.
  const stale = recheckFixture({ ...exp, vulnerabilities: [{ cve: "CVE-2026-2", affectedPurl: "pkg:deb/debian/libssl3@3.0.17-1~deb12u3" }] }, new OsvDb(root), { debRelease: "12", debSource: { libssl3: "openssl" } });
  assert.deepEqual(stale.fixedDiff, [{ cve: "CVE-2026-2", derived: ["3.0.22-1~deb12u2"] }]);
});
