// 실행 프로필(SCAB_PROFILE)과 프로필별 도구 인자. default 프로필의 인자는 바뀌면 안 되고(회차 결과의 기준),
// recommended 프로필은 docs/tool-settings.md 에 적은 문서 근거 설정만 더해야 한다.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import { runProfile, resultsDirName, requiredJdk, ortRepositoryConfig, CDXGEN_JDK_IMAGES } from "../adapters/profile.js";
import { syftArgs } from "../adapters/syft.js";
import { trivyArgs } from "../adapters/trivy.js";
import { scalibrPluginArgs } from "../adapters/osv-scalibr.js";
import { cdxgenJdkImage, cdxgenDockerArgs } from "../adapters/cdxgen.js";
import { bomlensProfileEnv } from "../adapters/bomlens.js";
import { toOutRow } from "../runner/rescore.js";
import type { FixtureInput } from "../adapters/types.js";
import { ROOT } from "./helpers.js";

const src = (fixture: string): FixtureInput => ({ fixture, kind: "source", path: path.join(ROOT, "fixtures", fixture) });

test("SCAB_PROFILE: 비면 default, 알려진 값은 그대로, 모르는 값은 실패한다", () => {
  assert.equal(runProfile({}), "default");
  assert.equal(runProfile({ SCAB_PROFILE: " " }), "default");
  assert.equal(runProfile({ SCAB_PROFILE: "recommended" }), "recommended");
  assert.throws(() => runProfile({ SCAB_PROFILE: "recomended" }), /알 수 없는 프로필/);
});

test("결과 디렉토리: default 는 기존 이름, recommended 는 별도 디렉토리", () => {
  assert.equal(resultsDirName("public", "default"), "public");
  assert.equal(resultsDirName("private", "default"), "private");
  assert.equal(resultsDirName("public", "recommended"), "public-recommended");
  assert.equal(resultsDirName("private", "recommended"), "private-recommended");
});

test("syft: default 인자는 그대로, recommended 는 소스에만 --enrich all", () => {
  assert.deepEqual(syftArgs(src("py-pinned"), "default"), [`dir:${src("py-pinned").path}`, "-o", "cyclonedx-json", "-q"]);
  assert.deepEqual(syftArgs(src("py-pinned"), "recommended").slice(-2), ["--enrich", "all"]);
  const bin: FixtureInput = { fixture: "binary-go", kind: "binary", path: "/x/app" };
  assert.ok(!syftArgs(bin, "recommended").includes("--enrich"));
  const img: FixtureInput = { fixture: "img", kind: "image", path: "alpine:3" };
  assert.ok(!syftArgs(img, "recommended").includes("--enrich"));
});

test("trivy: 바이너리는 rootfs, 소스와 펌웨어는 fs, 이미지는 image(프로필 무관)", () => {
  assert.equal(trivyArgs({ fixture: "b", kind: "binary", path: "/x/app" })[0], "rootfs");
  assert.equal(trivyArgs({ fixture: "s", kind: "source", path: "/x" })[0], "fs");
  assert.equal(trivyArgs({ fixture: "f", kind: "firmware", path: "/x/r.squashfs" })[0], "fs");
  assert.equal(trivyArgs({ fixture: "i", kind: "image", path: "alpine:3" })[0], "image");
});

test("OSV-SCALIBR: recommended 소스 입력에만 전이 의존성 플러그인을 켠다", () => {
  assert.deepEqual(scalibrPluginArgs(src("java-maven"), "default"), []);
  assert.deepEqual(scalibrPluginArgs(src("java-maven"), "recommended"), [
    "--plugins=default,transitivedependency/pomxml,transitivedependency/requirements",
    "--allow-unsafe-plugins",
  ]);
  assert.deepEqual(scalibrPluginArgs({ fixture: "b", kind: "binary", path: "/x/app" }, "recommended"), []);
});

test("requiredJdk: 툴체인 선언과 옛 Gradle wrapper 를 fixture 자신의 파일에서 읽는다", async () => {
  assert.equal((await requiredJdk(src("gradle-toolchain25").path))?.version, 25);
  assert.equal((await requiredJdk(src("gradle-wrapper-legacy").path))?.version, 11);
  assert.equal(await requiredJdk(src("gradle-nolock").path), undefined);
  assert.equal(await requiredJdk(src("java-maven").path), undefined);
  assert.equal(await requiredJdk(src("node-lock").path), undefined);
  const tmp = await mkdtemp(path.join(os.tmpdir(), "scab-jdk-"));
  try {
    await mkdir(path.join(tmp, "gradle", "wrapper"), { recursive: true });
    await writeFile(path.join(tmp, "build.gradle"), "plugins { id 'java' }\n");
    await writeFile(path.join(tmp, "gradle", "wrapper", "gradle-wrapper.properties"), "distributionUrl=https\\://services.gradle.org/distributions/gradle-7.3-bin.zip\n");
    assert.equal(await requiredJdk(tmp), undefined, "Gradle 7.3 은 JDK 17 에서 돈다");
    await writeFile(path.join(tmp, "gradle", "wrapper", "gradle-wrapper.properties"), "distributionUrl=https\\://services.gradle.org/distributions/gradle-7.2-all.zip\n");
    assert.equal((await requiredJdk(tmp))?.version, 11);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("cdxgen: recommended 에서 JDK 가 필요한 Gradle 입력만 sha256 고정 공식 이미지로 돈다", async () => {
  for (const img of Object.values(CDXGEN_JDK_IMAGES)) assert.match(img, /^ghcr\.io\/cdxgen\/cdxgen-[a-z0-9-]+:13\.9\.0@sha256:[0-9a-f]{64}$/);
  assert.equal(await cdxgenJdkImage(src("gradle-toolchain25"), "default"), undefined);
  assert.equal((await cdxgenJdkImage(src("gradle-toolchain25"), "recommended"))?.image, CDXGEN_JDK_IMAGES[25]);
  assert.equal((await cdxgenJdkImage(src("gradle-wrapper-legacy"), "recommended"))?.image, CDXGEN_JDK_IMAGES[11]);
  assert.equal(await cdxgenJdkImage(src("gradle-nolock"), "recommended"), undefined);
  const img11 = CDXGEN_JDK_IMAGES[11]!;
  const args = cdxgenDockerArgs(img11, "/w", {});
  assert.ok(!args.includes("--required-only"), "--required-only 는 생태계별 추정이라 권장 프로필에 넣지 않는다");
  assert.deepEqual(args.slice(args.indexOf(img11) + 1), ["-r", "--spec-version", "1.6", "-o", "/work/out/bom.json", "/work/src"]);
});

test("ORT: 범위 제외 설정은 ORT 예제의 패턴만 담는다", () => {
  const yml = ortRepositoryConfig();
  for (const p of ["test.*", ".*Test.*", "provided", "devDependencies", "require-dev"]) assert.ok(yml.includes(`pattern: ${JSON.stringify(p)}`), p);
  assert.match(yml, /^excludes:\n {2}scopes:\n/m);
});

test("BomLens: recommended 의 Android 소스에만 BOMLENS_ANDROID_R8=1", async () => {
  assert.deepEqual(await bomlensProfileEnv(src("android-app"), "recommended"), { BOMLENS_ANDROID_R8: "1" });
  assert.deepEqual(await bomlensProfileEnv(src("android-flavor"), "recommended"), { BOMLENS_ANDROID_R8: "1" });
  assert.deepEqual(await bomlensProfileEnv(src("android-app"), "default"), {});
  assert.deepEqual(await bomlensProfileEnv(src("gradle-nolock"), "recommended"), {});
});

test("outputs 행: 프로필과 실행 조건을 옮기고, 없으면 필드를 만들지 않는다", () => {
  const base = { tool: "syft", toolVersion: "1", fixture: "f", axis: "component" as const, grade: 1 as const, components: [], vulnerabilities: [], durationMs: 0 };
  assert.ok(!("profile" in toOutRow(base)) && !("settings" in toOutRow(base)));
  const row = toOutRow({ ...base, profile: "recommended", settings: { enrich: "all" } });
  assert.equal(row.profile, "recommended");
  assert.deepEqual(row.settings, { enrich: "all" });
});
