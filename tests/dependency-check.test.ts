// dependency-check raw 파싱: relatedDependencies 로 접힌 JAR 도 컴포넌트로 복원한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { dependencyCheckAdapter } from "../adapters/dependency-check.js";

test("relatedDependencies 의 packageIds 를 컴포넌트로, 그 취약점을 그 purl 에 붙여 낸다", () => {
  const raw = JSON.stringify({
    dependencies: [{
      fileName: "grpc-core-1.70.0.jar",
      packages: [{ id: "pkg:maven/io.grpc/grpc-core@1.70.0" }],
      vulnerabilities: [{ name: "CVE-2000-0001" }],
      relatedDependencies: [
        { fileName: "grpc-api-1.70.0.jar", packageIds: [{ id: "pkg:maven/io.grpc/grpc-api@1.70.0" }] },
        { fileName: "grpc-util-1.70.0.jar", packageIds: [{ id: "pkg:maven/io.grpc/grpc-util@1.70.0" }], vulnerabilities: [{ name: "cve-2000-0002" }] },
        // 같은 purl 이 다시 나와도 한 번만 센다.
        { fileName: "grpc-core-copy.jar", packageIds: [{ id: "pkg:maven/io.grpc/grpc-core@1.70.0" }] },
      ],
    }],
  });
  const out = dependencyCheckAdapter.parseRaw(raw, "t");
  assert.deepEqual(out.components.map((c) => c.purl), [
    "pkg:maven/io.grpc/grpc-core@1.70.0", "pkg:maven/io.grpc/grpc-api@1.70.0", "pkg:maven/io.grpc/grpc-util@1.70.0",
  ]);
  assert.deepEqual(out.components.map((c) => `${c.name}@${c.version}`), ["grpc-core@1.70.0", "grpc-api@1.70.0", "grpc-util@1.70.0"]);
  // 접힌 항목의 취약점은 접힌 쪽 purl 에 붙는다. 주 항목의 취약점을 접힌 항목에 복사하지 않는다.
  assert.deepEqual(out.vulnerabilities.map((v) => [v.cve, v.affectedPurl]), [
    ["CVE-2000-0001", "pkg:maven/io.grpc/grpc-core@1.70.0"],
    ["CVE-2000-0002", "pkg:maven/io.grpc/grpc-util@1.70.0"],
  ]);
});

test("NPM Audit 의 인증서 오류와 연결 실패는 네트워크 분석 실패로 본다(0 컴포넌트를 채점하지 않는다)", () => {
  const report = (...messages: string[]) => JSON.stringify({
    reportSchema: "1.1",
    scanInfo: { analysisExceptions: [{ exception: messages.reduceRight<object | undefined>((cause, message) => ({ message, cause }), undefined) }] },
    dependencies: [],
  });
  const audit = "org.owasp.dependencycheck.analyzer.exception.AnalysisException: Failed to connect to the NPM Audit API (NodeAuditAnalyzer); the analyzer is being disabled and may result in false negatives.";
  const pkix = "javax.net.ssl.SSLHandshakeException: (certificate_unknown) PKIX path building failed";
  for (const raw of [report(audit), report("analyzer disabled", pkix)]) {
    assert.match(dependencyCheckAdapter.parseRaw(raw, "t").error ?? "", /analyzer network failure/);
  }
  assert.equal(dependencyCheckAdapter.parseRaw(report("Error parsing Directory.Build.props"), "t").error, undefined);
});
