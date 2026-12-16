// Java 아카이브(JAR) 입력: dependency-check, osv-scanner, cdxgen 은 바이너리 가운데 Java 아카이브만 받는다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { isJavaArchive, requireJavaArchive, isGoBinary } from "../adapters/util.js";
import { isUnsupportedInputError } from "../runner/rescore.js";
import { dependencyCheckAdapter } from "../adapters/dependency-check.js";
import { osvAdapter } from "../adapters/osv.js";
import { cdxgenAdapter } from "../adapters/cdxgen.js";

test("Java 아카이브 판정은 확장자 JAR, WAR, EAR 만 참이다", () => {
  for (const p of ["fixtures/maven-uber-jar/app.jar", "x/app.WAR", "a.ear"]) assert.ok(isJavaArchive(p), p);
  for (const p of ["fixtures/binary-go/app", "busybox", "app.jar.sha256", "lib.zip"]) assert.ok(!isJavaArchive(p), p);
});

test("아카이브가 아닌 바이너리는 러너가 미지원 입력으로 분류하는 오류를 낸다", () => {
  assert.doesNotThrow(() => requireJavaArchive("cdxgen", "/f/app.jar"));
  assert.throws(() => requireJavaArchive("cdxgen", "/f/busybox"), (e: Error) => isUnsupportedInputError(e.message));
});

test("dependency-check, osv-scanner, cdxgen 은 바이너리 입력을 받는다", () => {
  for (const a of [dependencyCheckAdapter, osvAdapter, cdxgenAdapter]) assert.ok(a.supports("binary"), a.tool);
});

test("Go 바이너리 판정은 buildinfo 표식으로 한다(osv-scanner 바이너리 입력)", () => {
  assert.ok(isGoBinary("fixtures/binary-go/app"));
  assert.ok(!isGoBinary("fixtures/maven-uber-jar/app.jar"));
  assert.ok(!isGoBinary("fixtures/없는-파일"));
});
