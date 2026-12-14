// 도구 버전 기록과 BomLens 이미지 고정 — 측정 기록이 실제로 돈 도구와 어긋나지 않게 한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseCdxgenVersion } from "../adapters/util.js";
import { bomlensImageEnv } from "../adapters/bomlens.js";
import { isOrtIssueExit, ortErrorMessage, ortAnalyzeArgs, ortGoEnv } from "../adapters/ort.js";

test("cdxgen 버전은 Node.js 런타임 버전이 아니라 cdxgen 자신의 버전을 읽는다", () => {
  const out = "\x1b[1mCycloneDX Generator 13.3.0\x1b[0m\nRuntime: Node.js, Version: 26.4.0\n";
  assert.equal(parseCdxgenVersion(out), "13.3.0");
  assert.equal(parseCdxgenVersion("Runtime: Node.js, Version: 26.4.0"), "unknown");
});

test("BomLens 태그 고정은 본 이미지와 opt-in 이미지를 같은 태그로 묶는다", () => {
  const env = bomlensImageEnv("1.13.2", undefined);
  assert.equal(env.SBOM_SCANNER_IMAGE, "ghcr.io/sktelecom/bomlens:1.13.2");
  assert.equal(env.SBOM_FIRMWARE_IMAGE, "ghcr.io/sktelecom/bomlens-firmware:1.13.2");
  assert.equal(env.SBOM_DEEP_LICENSE_IMAGE, "ghcr.io/sktelecom/bomlens-deep-license:1.13.2");
});

test("태그가 없으면 옛 SCAB_BOMLENS_IMAGE 방식, 둘 다 없으면 scan-sbom.sh 기본값", () => {
  assert.deepEqual(bomlensImageEnv(undefined, "example/bomlens:dev"), { SBOM_SCANNER_IMAGE: "example/bomlens:dev" });
  assert.deepEqual(bomlensImageEnv(undefined, undefined), {});
});

test("ORT 종료 코드 2(이슈 있음)는 실행 실패와 구분하고, 오류 문구에서 JVM 경고를 뺀다", () => {
  assert.equal(isOrtIssueExit(Object.assign(new Error("x"), { code: 2 })), true);
  assert.equal(isOrtIssueExit(Object.assign(new Error("x"), { code: 1 })), false);
  const e = new Error("Command failed: ort analyze\nERROR Could not resolve com.example:a:1.0\nWARNING: Restricted methods will be blocked\nWARNING: sun.misc.Unsafe");
  assert.equal(ortErrorMessage(e), "Command failed: ort analyze ERROR Could not resolve com.example:a:1.0");
});

test("ORT 의 Go 해석은 GOPROXY=direct 대신 Go 기본 모듈 프록시와 체크섬 데이터베이스를 쓴다", async () => {
  for (const profile of ["default", "recommended"] as const) {
    const { args } = await ortAnalyzeArgs("/src", "/out", undefined, profile);
    const i = args.indexOf("ort.analyzer.packageManagers.GoMod.options.forceDirectGoProxy=false");
    assert.ok(i > 0 && args[i - 1] === "-P" && i < args.indexOf("analyze"), profile);
  }
  const env = ortGoEnv("/cache/gomod");
  assert.equal(env.GOPROXY, "https://proxy.golang.org");
  assert.equal(env.GOSUMDB, "sum.golang.org");
  assert.equal(env.GONOSUMDB, "");
  assert.equal(env.GOMODCACHE, "/cache/gomod");
  assert.equal(env.GOFLAGS, "-modcacherw");
});
