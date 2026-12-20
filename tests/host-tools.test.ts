import { test } from "node:test";
import assert from "node:assert/strict";
import { mergeHostTools, parseVersion, runnerImage } from "../runner/host-tools.js";

test("호스트 도구 출력에서 판 번호만 뽑는다", () => {
  assert.equal(parseVersion('openjdk version "17.0.21" 2023-10-17', /version "/), "17.0.21");
  assert.equal(parseVersion("\n------\nGradle 8.10.2\n------\nKotlin: 1.9.24", /^Gradle /), "8.10.2");
  assert.equal(parseVersion("go version go1.27.5 linux/amd64"), "1.27.5");
  assert.equal(parseVersion('openjdk version "25" 2025-09-16\nOpenJDK 64-Bit Server VM', /version "/), "25");
  assert.equal(parseVersion('java version "1.8.0_392"', /version "/), "1.8.0_392");
  assert.equal(parseVersion("command output without a version"), undefined);
});

test("호스트 도구 기록은 이번에 돌린 도구만 바꾼다", () => {
  const merged = mergeHostTools({ syft: { go: "1.0" }, ort: { java: "25.0" } }, ["ort"], { java: "17.0" });
  assert.deepEqual(merged, { syft: { go: "1.0" }, ort: { java: "17.0" } });
});

test("러너 이미지 판은 ImageVersion 이 있을 때 기록한다", () => {
  assert.equal(runnerImage({ ImageOS: "ubuntu24", ImageVersion: "20261201.1" }), "ubuntu24 20261201.1");
  assert.equal(runnerImage({ ImageVersion: "20261201.1" }), "20261201.1");
  assert.equal(runnerImage({}), undefined);
});
