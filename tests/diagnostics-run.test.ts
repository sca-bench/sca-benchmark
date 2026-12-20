// 가짜 도구로 run 경로의 진단을 확인한다. 어댑터가 실행 파일 위치를 불러올 때 읽으므로 환경 변수를 먼저 정한다.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, chmodSync } from "node:fs";
import os from "node:os";
import path from "node:path";

const dir = mkdtempSync(path.join(os.tmpdir(), "diag-run-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const script = (name: string, body: string): string => {
  const file = path.join(dir, name);
  writeFileSync(file, `#!/bin/sh\n${body}`);
  chmodSync(file, 0o755);
  return file;
};

// 모델 파일 이름이 b 로 시작하면 실패하는 scan-sbom.sh.
process.env.SCAB_BOMLENS_SCAN_SH = script("scan-sbom.sh", `
while [ $# -gt 0 ]; do
  case "$1" in
    --model-file) file=$(basename "$2"); shift ;;
    --project) proj=$2; shift ;;
    --output-dir) out=$2; shift ;;
  esac
  shift
done
echo "[WARN] scanning $file"
case "$file" in b*) exit 3 ;; esac
mkdir -p "$out/\${proj}_1.0.0"
echo '{"bomFormat":"CycloneDX","components":[]}' > "$out/\${proj}_1.0.0/\${proj}_1.0.0_bom.json"
`);
process.env.SCAB_BOMLENS_WORK = path.join(dir, "work");
// analyze 는 이슈를 쓰고 2 로, report 는 7 로 끝나는 ORT.
process.env.SCAB_ORT_BIN = script("ort", `
case "$*" in
  --version) echo 0.0.0; exit 0 ;;
  *" analyze "*)
    while [ $# -gt 0 ]; do [ "$1" = "-o" ] && out=$2; shift; done
    mkdir -p "$out"
    echo '{"analyzer":{"result":{"issues":{"x":[{"source":"Maven","message":"could not resolve a:b"}]}}}}' > "$out/analyzer-result.json"
    exit 2 ;;
  *) echo "report crashed" >&2; exit 7 ;;
esac
`);

test("BomLens 모델 파일: 뒤의 파일이 실패해도 앞선 실행의 로그가 남는다", async () => {
  const { bomlensAdapter } = await import("../adapters/bomlens.js");
  const models = path.join(dir, "models");
  mkdirSync(models);
  for (const f of ["a.gguf", "b.gguf"]) writeFileSync(path.join(models, f), "");
  const out = await bomlensAdapter.run({ fixture: "m", kind: "source", path: models, axes: ["aibom"] }, { rawDir: dir });
  assert.ok(out.error);
  assert.equal(out.diagnostics?.exitCode, 3);
  assert.ok(out.diagnostics?.toolIssues?.some((i) => i.message === "[WARN] scanning a.gguf"), JSON.stringify(out.diagnostics));
});

test("ORT: report 가 실패해도 analyze 의 이슈와 종료 코드 2 를 두고 report 종료 코드를 더한다", async () => {
  const { ortAdapter } = await import("../adapters/ort.js");
  const src = path.join(dir, "src");
  mkdirSync(src);
  const out = await ortAdapter.run({ fixture: "diag-run-test", kind: "source", path: src }, { rawDir: dir });
  assert.ok(out.error);
  assert.equal(out.diagnostics?.exitCode, 7);
  assert.equal(out.diagnostics?.partial, true);
  assert.deepEqual(out.diagnostics?.toolIssues?.map((i) => i.message).sort(), ["Maven: could not resolve a:b", "종료 코드 2", "종료 코드 7"]);
  assert.match(out.diagnostics?.stderrTail ?? "", /report crashed/);
});
