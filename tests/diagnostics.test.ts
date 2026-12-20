// 실행 진단: 어댑터별 추출, run 과 parseRaw 의 일치, 민감 정보 제거, 결과 파일 분리.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync, chmodSync, existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { executionDiagnostics, issue, publicDiagnostics, logIssues, mergeDiagnostics, rawIssue, redactSensitive } from "../adapters/diagnostics.js";
import { runTolerant } from "../adapters/util.js";
import { dependencyCheckAdapter } from "../adapters/dependency-check.js";
import { scancodeAdapter } from "../adapters/scancode.js";
import { osvStderrIssues } from "../adapters/osv.js";
import { ortResultIssues } from "../adapters/ort.js";
import { bomlensAdapter, readAuxiliary } from "../adapters/bomlens.js";
import { isCertificateError, vulnDbFailures } from "../adapters/vulndb.js";
import { loadPublicAdapters } from "../runner/registry.js";
import { attachDiagnostics, diagnosticsRows, hasStderrTail, loadResults, rawHash, rescoreRawDirs, toOutRow, withoutDiagnostics } from "../runner/rescore.js";
import { partialResult } from "../runner/site.js";

test("runTolerant: 종료 코드, 신호, 시간 초과를 구별한다", async () => {
  const node = process.execPath;
  const ok = await runTolerant(node, ["-e", ""]);
  assert.equal(ok.exitCode, 0);
  const exit = await runTolerant(node, ["-e", "process.stdout.write('x'); process.exit(3)"]);
  assert.deepEqual([exit.exitCode, exit.signal, exit.timedOut, exit.stdout], [3, undefined, undefined, "x"]);
  const killed = await runTolerant(node, ["-e", "process.kill(process.pid, 'SIGKILL')"]);
  assert.deepEqual([killed.exitCode, killed.signal, killed.timedOut], [undefined, "SIGKILL", undefined]);
  const slow = await runTolerant(node, ["-e", "setTimeout(() => {}, 10000)"], { timeoutMs: 200 });
  assert.equal(slow.timedOut, true);
});

test("executionDiagnostics: 정상 종료 코드는 이슈가 아니고, 그 밖은 partial 이다", () => {
  assert.equal(executionDiagnostics({ exitCode: 0, stderr: "" }), undefined);
  assert.deepEqual(executionDiagnostics({ exitCode: 1 }, [], [0, 1]), { exitCode: 1 });
  const d = executionDiagnostics({ exitCode: 2 });
  assert.equal(d?.partial, true);
  assert.equal(executionDiagnostics({ timedOut: true, signal: "SIGTERM" })?.partial, true);
});

test("redactSensitive: 홈 경로와 자격증명을 지우고 파서 문구는 남긴다", () => {
  const s = redactSensitive("/Users/alice/x /home/runner/y nvd.api.key=abcd-1234 Bearer abcdefgh12345 https://u:p4ss@host ghp_0123456789abcdefgh Invalid token=BeginObject", "/Users/alice");
  assert.equal(s, "~/x ~/y nvd.api.key=*** Bearer *** <url> *** Invalid token=***");
});

test("logIssues: WARN, ERROR 줄만 뽑고 JVM 경고와 시각은 뺀다", () => {
  const issues = logIssues("2026-12-16T10:00:00Z\tWARN\t[pip] no version\nWARNING: A restricted method\n[ERROR] boom\nINFO fine\n");
  assert.deepEqual(issues.map((i) => [i.severity, i.message]), [["warning", "WARN [pip] no version"], ["error", "[ERROR] boom"]]);
});

test("dependency-check: 분석 예외 전체를 남기고, 네트워크 예외는 parseRaw 에서도 오류다", () => {
  const report = (message: string) => JSON.stringify({
    reportSchema: "1.1", scanInfo: { analysisExceptions: [{ exception: { message: "a.b.AnalysisException: c.d.ParseException: Error parsing x", cause: { message } } }] }, dependencies: [],
  });
  const parsed = dependencyCheckAdapter.parseRaw(report("bad content"), "t");
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.diagnostics?.partial, true);
  assert.deepEqual(parsed.diagnostics?.toolIssues?.map((i) => [i.source, i.message, i.fromRaw]), [["analysisException", "Error parsing x (bad content)", true]]);
  assert.match(dependencyCheckAdapter.parseRaw(report("Connection reset"), "t").error ?? "", /analyzer network failure/);
});

test("ScanCode Toolkit: 파일별 오류를 읽는다", () => {
  const d = scancodeAdapter.parseRaw(JSON.stringify({ headers: [{ errors: [] }], files: [{ path: "a.c", type: "file", scan_errors: ["timeout"] }] }), "t").diagnostics;
  assert.deepEqual(d?.toolIssues?.map((i) => i.message), ["a.c: timeout"]);
});

test("osv-scanner: failed resolution 은 ERROR 다", () => {
  assert.deepEqual(osvStderrIssues("Scanning dir\nfailed resolution: unsupported system scope\n").map((i) => i.severity), ["error"]);
});

test("ORT: analyzer 결과 어디에 있든 issues 를 읽고 severity 가 없으면 ERROR 로 본다", () => {
  const issues = ortResultIssues({ analyzer: { result: {
    issues: { "Maven::a:1": [{ source: "Maven", message: "could not resolve\n stack" }] },
    dependency_graphs: { Maven: { nodes: [{ issues: [{ source: "Maven", message: "minor", severity: "WARNING" }, { message: "hint", severity: "HINT" }] }] } },
  } } });
  assert.deepEqual(issues.map((i) => [i.severity, i.message]), [["error", "Maven: could not resolve"], ["warning", "Maven: minor"]]);
});

test("BomLens: 보조 결과의 누락과 파싱 실패를 구분해 진단에 남긴다", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "aux-"));
  writeFileSync(path.join(dir, "bad.json"), "{");
  assert.equal((await readAuxiliary(path.join(dir, "none.json"))).state, "missing");
  assert.equal((await readAuxiliary(path.join(dir, "bad.json"))).state, "invalid");
  rmSync(dir, { recursive: true, force: true });
  const bom = { bomFormat: "CycloneDX", components: [{ type: "machine-learning-model", name: "m" }] };
  const out = bomlensAdapter.parseRaw(JSON.stringify({ bom, security: null, auxiliary: { security: "invalid" } }), "t");
  assert.equal(out.diagnostics?.toolIssues?.[0]?.message, "security 결과 파싱 실패");
  assert.equal(out.models?.length, 1);
  assert.equal(bomlensAdapter.parseRaw(JSON.stringify({ bom, security: null }), "t").diagnostics, undefined);
});

test("공개 어댑터 전부: 빈 객체는 형식 경고를 남기되 오류나 partial 로 만들지 않는다", async () => {
  for (const a of await loadPublicAdapters()) {
    const out = a.parseRaw("{}", "t");
    assert.equal(out.error, undefined, a.tool);
    if (!["syft", "cdxgen", "trivy", "bomlens", "osv-scanner", "grype", "dependency-check", "osv-scalibr", "scancode", "ort"].includes(a.tool)) continue;
    assert.deepEqual(out.diagnostics?.toolIssues?.map((i) => [i.severity, i.source]), [["warning", "format"]], a.tool);
    assert.equal(out.diagnostics?.partial, undefined, a.tool);
  }
});

test("run 과 parseRaw: 같은 raw 에서 원시 출력 진단이 같고, 실행 진단이 더해진다", async () => {
  // 가짜 trivy 로 run 을 돌려 parseRaw 결과와 비교한다.
  const dir = mkdtempSync(path.join(os.tmpdir(), "fake-trivy-"));
  const bin = path.join(dir, "trivy");
  writeFileSync(bin, `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "Version: 0.0.0"; exit 0; fi\necho '{}'\necho "2026-01-01T00:00:00Z WARN partial data" >&2\n`);
  chmodSync(bin, 0o755);
  const oldPath = process.env.PATH;
  process.env.PATH = `${dir}${path.delimiter}${oldPath}`;
  try {
    const trivy = (await loadPublicAdapters()).find((a) => a.tool === "trivy")!;
    const out = await trivy.run({ fixture: "t", kind: "source", path: dir }, { rawDir: dir });
    const parsed = trivy.parseRaw("{}", "t");
    assert.ok((parsed.diagnostics?.toolIssues?.length ?? 0) > 0, "비교할 원시 출력 진단이 있어야 한다");
    assert.deepEqual(out.diagnostics?.toolIssues?.filter((i) => i.fromRaw), parsed.diagnostics?.toolIssues);
    assert.ok(out.diagnostics?.toolIssues?.some((i) => i.source === "stderr" && /partial data/.test(i.message)));
    // 재채점: 이전 결과의 실행 진단을 보존하고 원시 출력 항목은 겹치지 않는다.
    assert.deepEqual(mergeDiagnostics(parsed.diagnostics, out.diagnostics), out.diagnostics);
  } finally {
    process.env.PATH = oldPath;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("진단은 outputs.json 행에서 빼고 따로 쓰며, 리더보드 데이터에 다시 붙인다", () => {
  const row = toOutRow({ tool: "t", toolVersion: "1", fixture: "f", axis: "component", grade: 1, components: [], vulnerabilities: [], durationMs: 0, diagnostics: executionDiagnostics({ exitCode: 2 }) });
  const [plain] = withoutDiagnostics([row]);
  assert.ok(!("diagnostics" in plain!));
  const attached = attachDiagnostics([plain!], diagnosticsRows([row]));
  assert.equal(partialResult("t", "f", attached), true);
  assert.equal(partialResult("t", "g", attached), false);
});

test("vuln-db refresh: 인증서 오류를 알아보고, 설치된 도구의 적재 실패만 실패로 센다", () => {
  assert.equal(isCertificateError('Get "https://x": tls: failed to verify certificate: x509: certificate signed by unknown authority'), true);
  assert.equal(isCertificateError("Loaded 10 packages"), false);
  assert.deepEqual(vulnDbFailures({ a: { loaded: true }, b: { loaded: false, error: "미설치" }, c: { loaded: false, error: "boom" } }), ["c"]);
});

test("redactSensitive: URL, 자격증명, 긴 무작위 문자열, 공백 있는 홈 경로를 지운다", () => {
  const cases = [
    "https://nexus.corp.example.com/repository/maven?token=abc123",
    "Get \"https://10.1.2.3:8443/api\": dial tcp: lookup artifactory.mycorp.co.kr: no such host",
    "connect repo.build.internal:8081 refused",
    "GET /api?token=s3cretValue&x=1",
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
    "bearer abcdef123456",
    "secret: hunter2 password=p@ss key=AbC",
    "sha 0123456789abcdef0123456789abcdef QQQQIOSFODNN7EXAMPLE dGhpcyBpcyBhIHZlcnkgbG9uZyBzZWNyZXQx wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "/Users/Jane Doe/x /home/build user/y C:\\Users\\Jane Doe\\z /Users/Jane Doe",
  ];
  const out = cases.map((c) => redactSensitive(c, "/nonexistent")).join("\n");
  for (const leak of ["nexus", "10.1.2.3", "artifactory", "repo.build", "abc123", "s3cretValue", "eyJ", "payload", "abcdef123456", "hunter2", "p@ss", "AbC", "0123456789abcdef", "QQQQ", "dGhpcy", "K7MDENG", "Jane", "Doe", "build user"]) {
    assert.ok(!out.includes(leak), `${leak}: ${out}`);
  }
  assert.match(out, /~\/x ~\/y ~\\z ~/);
  // 패키지 이름과 낱말로 된 경로는 남긴다.
  const kept = "org.springframework.boot:spring-boot-starter-oauth2-client@3.1.0 src/tests/syntax-tests/highlighted/Go/go.mod ~/.cache/scab-fixtures/app-bat@a1a7917e6bdc/src/tests/syntax-tests/highlighted/Go/go.mod";
  assert.equal(redactSensitive(kept, "/nonexistent"), kept);
});

test("표준 오류는 마지막 몇 줄만 남긴다", () => {
  const d = executionDiagnostics({ stderr: Array.from({ length: 50 }, (_, i) => `line ${i}`).join("\n") });
  assert.equal(d?.stderrTail, "line 45\nline 46\nline 47\nline 48\nline 49");
});

test("생략 건수는 다시 합쳐도 유지된다", () => {
  const d = executionDiagnostics({}, Array.from({ length: 25 }, (_, i) => issue("error", "s", `e${i}`)));
  assert.equal(d?.toolIssues?.at(-1)?.message, "외 5건 생략");
  assert.deepEqual(mergeDiagnostics(undefined, d), d);
  const parsed = mergeDiagnostics({ toolIssues: Array.from({ length: 22 }, (_, i) => rawIssue("error", "r", `r${i}`)) }, undefined);
  const both = mergeDiagnostics(parsed, d);
  assert.deepEqual(mergeDiagnostics(parsed, both), both);
});

test("진단 추출은 예상하지 않은 형식에도 던지지 않고 채점 결과를 남긴다", async () => {
  const file = { type: "file", detected_license_expression_spdx: "MIT" };
  for (const raw of [
    { files: [{ ...file, scan_errors: "boom" }], headers: "x" },
    { files: [{ ...file, scan_errors: { a: 1 } }], headers: [null, { errors: [{ b: 2 }] }] },
    { files: [{ ...file, scan_errors: 7 }], headers: { errors: 3 } },
  ]) {
    assert.deepEqual(scancodeAdapter.parseRaw(JSON.stringify(raw), "t").components[0]?.licenses, ["MIT"]);
  }
  const dependencies = [{ packages: [{ id: "pkg:maven/a/b@1" }] }];
  for (const analysisExceptions of ["x", {}, [null], [{ exception: { message: 5, cause: { message: {} } } }]]) {
    const out = dependencyCheckAdapter.parseRaw(JSON.stringify({ scanInfo: { analysisExceptions }, dependencies }), "t");
    assert.equal(out.components.length, 1);
    assert.equal(out.error, undefined);
  }
  for (const a of await loadPublicAdapters()) {
    if (["syft", "trivy", "cdxgen", "ort", "osv-scalibr", "bomlens"].includes(a.tool)) assert.equal(a.parseRaw("null", "t").components.length, 0, a.tool);
  }
  const bom = { bomFormat: "CycloneDX", components: [] };
  assert.equal(bomlensAdapter.parseRaw(JSON.stringify({ bom, auxiliary: "x" }), "t").diagnostics, undefined);
});

test("진단 파일이 깨져도 이전 점수를 그대로 읽는다", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "results-"));
  const score = { tool: "syft", toolVersion: "1", fixture: "f", axis: "component", grade: 1, metrics: { f1: 1 }, detail: { truePositives: [], falsePositives: [], falseNegatives: [] } };
  writeFileSync(path.join(dir, "scores.json"), JSON.stringify([score]));
  writeFileSync(path.join(dir, "outputs.json"), JSON.stringify([{ tool: "syft", fixture: "f" }]));
  for (const broken of ["{}", "null", "not json", "[null]", '[{"tool":"syft","fixture":"f","diagnostics":{"toolIssues":5}}]']) {
    writeFileSync(path.join(dir, "diagnostics.json"), broken);
    const r = await loadResults(dir);
    assert.deepEqual(r.scores, [score], broken);
    assert.deepEqual(r.outputs, [{ tool: "syft", fixture: "f" }], broken);
  }
  rmSync(dir, { recursive: true, force: true });
});

test("재채점: raw 가 같으면 실행 진단을 보존하고, 바뀌면 버린다", async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "raw-"));
  const raw = JSON.stringify({ bomFormat: "CycloneDX", components: [] });
  writeFileSync(path.join(dir, "f__syft.rawbom.json"), raw);
  const expected = { fixture: "f", input: { kind: "source" as const, ref: "x" }, components: [], vulnerabilities: [] };
  const rescore = async (rawSha256: string) => (await rescoreRawDirs([dir], [expected], await loadPublicAdapters(), {
    quiet: true,
    prevOutputs: [{ tool: "syft", toolVersion: "1", fixture: "f", grade: 1, durationMs: 0, diagnostics: { exitCode: 2, rawSha256 } }],
  })).outputs[0]!.diagnostics;
  assert.equal((await rescore(rawHash(raw)))?.exitCode, 2);
  assert.equal(await rescore(rawHash("old")), undefined);
  assert.equal(rawHash('{"p":"/Users/a b/x"}'), rawHash('{"p":"~/x"}'));
  rmSync(dir, { recursive: true, force: true });
});

test("redactSensitive: 스킴 없는 주소, 프록시 자격증명, 사설 IP, 홈 밖 경로를 지우고 공개 저장소 주소와 해시는 남긴다", () => {
  const out = redactSensitive([
    "repo.mycorp.com:8081 git@github.mycorp.com:team/repo.git",
    "proxy bob:hunter2@proxy.mycorp.com:3128",
    "dial 10.20.30.40:443 172.16.0.9 192.168.1.1:80",
    "/var/lib/jenkins/workspace/secret-project-x/build/pom.xml",
  ].join("\n"), "/nonexistent");
  for (const leak of ["mycorp", "bob", "hunter2", "10.20", "172.16", "192.168", "jenkins", "secret-project-x"]) assert.ok(!out.includes(leak), `${leak}: ${out}`);
  assert.match(out, /<path>\/build\/pom\.xml/);
  const kept = "https://repo.maven.apache.org/maven2/org/a/a/1.0/a-1.0.pom sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef Foo.java:213 ~/x/go.mod";
  assert.equal(redactSensitive(kept, "/nonexistent"), kept);
  assert.equal(redactSensitive("https://u:p@registry.npmjs.org/a https://registry.npmjs.org/a?token=x", "/nonexistent"), "<url> https://registry.npmjs.org/a");
});

test("공개 진단: 표준 오류와 실행 중 항목을 빼고 종료 상태, partial, 원시 출력 항목만 남긴다", () => {
  const full = mergeDiagnostics(
    { toolIssues: [rawIssue("warning", "format", "w".repeat(280).replace(/w{9}/g, "word word "))] },
    executionDiagnostics({ exitCode: 2, stderr: "secret line" }, [issue("error", "stderr", "boom")]),
  )!;
  const pub = publicDiagnostics(full)!;
  assert.deepEqual([pub.exitCode, pub.partial, pub.stderrTail, pub.toolIssues?.map((i) => i.source)], [2, true, undefined, ["format"]]);
  assert.ok(pub.toolIssues![0]!.message.length <= 200);
  const row = { tool: "t", fixture: "f", diagnostics: full };
  assert.equal(hasStderrTail(JSON.stringify(diagnosticsRows([row]))), false);
  assert.equal(hasStderrTail(JSON.stringify(diagnosticsRows([row], "private"))), true);
  // 재채점이 공개 진단을 다시 읽어도 partial 이 남는다.
  assert.equal(mergeDiagnostics(undefined, pub)?.partial, true);
  // 원시 출력 항목만으로 생긴 partial 은 parsed 가 다시 정한다.
  assert.equal(mergeDiagnostics(undefined, { partial: true, toolIssues: [rawIssue("error", "a", "b")] }), undefined);
});

test("공개 진단 파일에 stderrTail 이 없고, 공개 동기화가 이를 검사한다", () => {
  const root = path.join(path.dirname(new URL(import.meta.url).pathname), "..");
  assert.equal(hasStderrTail(readFileSync(path.join(root, "results/public/diagnostics.json"), "utf8")), false);
  const sync = path.join(root, "scripts/sync-public.ts"); // 작업 저장소에만 있다
  if (existsSync(sync)) assert.match(readFileSync(sync, "utf8"), /results\/public\/diagnostics\.json" && hasStderrTail\(text\)\) problems\.push/);
});

test("BomLens auxiliary: 배열이나 알 수 없는 상태는 누락 항목으로 만들지 않는다", () => {
  const bom = { bomFormat: "CycloneDX", components: [] };
  for (const auxiliary of [[null], ["missing"], { security: null }]) {
    assert.equal(bomlensAdapter.parseRaw(JSON.stringify({ bom, auxiliary }), "t").diagnostics, undefined);
  }
});
