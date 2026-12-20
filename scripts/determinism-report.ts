// 결정성 측정 보고: 공개 도구를 고른 fixture 에 여러 번 돌려 컴포넌트, 라이선스, 취약점 집합과 점수가
// 첫 실행과 같은지 잰다. 집합 비교는 runner/determinism.ts 를 그대로 쓰고, 실행마다 채점을 더한다.
// runner/cli.ts 의 determinism 명령과 달리 results/ 를 건드리지 않고 --out 디렉터리에만 쓴다.
// colima 는 $HOME 아래만 컨테이너와 공유하므로 --out 은 $HOME 아래에 둔다.
//
//   npx tsx scripts/determinism-report.ts fixture,fixture --out <dir> [--only tool,tool] [--repeat 3]
//
// 같은 --out 으로 다시 돌리면 이번에 돌린 (도구, fixture) 만 교체한다.
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { FixtureInput, InputKind } from "../adapters/types.js";
import type { Expected, Score, ToolOutput } from "../core/schema.js";
import { scoreAll, scoredAxes } from "../core/score.js";
import { validateExpected } from "../core/validate.js";
import { logger } from "../core/log.js";
import { toolsBin } from "../adapters/util.js";
import { loadPublicAdapters } from "../runner/registry.js";
import { compareRuns, type DeterminismRecord } from "../runner/determinism.js";
import { ensureGitSource } from "../runner/fetch-source.js";
import { redactHome, stripAnsi } from "../runner/rescore.js";

type Report = DeterminismRecord & { scores: Record<string, number>[]; scoresIdentical: boolean | null };

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const bin = toolsBin();
if (bin) process.env.PATH = `${bin}${path.delimiter}${process.env.PATH ?? ""}`;

const arg = (name: string): string | undefined => {
  const i = process.argv.indexOf(name);
  return i < 0 ? undefined : process.argv[i + 1];
};
const fixtures = process.argv[2]?.split(",").filter(Boolean) ?? [];
const outDir = arg("--out");
const only = arg("--only")?.split(",");
const repeat = Number(arg("--repeat") ?? 3);
if (!fixtures.length || !outDir || !(repeat >= 2)) {
  logger.error("usage: determinism-report.ts <fixture,fixture> --out <dir> [--only tool,tool] [--repeat N]");
  process.exit(1);
}

const flatten = (scores: Score[]): Record<string, number> =>
  Object.fromEntries(scores.flatMap((s) => Object.entries(s.metrics).map(([k, v]) => [`${s.axis}.${k}`, v])));

async function inputOf(exp: Expected): Promise<FixtureInput> {
  const ref = exp.input.git
    ? await ensureGitSource(exp.fixture, exp.input.git)
    : exp.input.kind === "image" ? exp.input.ref : path.join(ROOT, exp.input.ref);
  return { fixture: exp.fixture, kind: exp.input.kind as InputKind, path: ref, category: exp.category, axes: scoredAxes(exp) };
}

const file = path.join(path.resolve(outDir), "determinism.json");
await mkdir(path.dirname(file), { recursive: true });
let records: Report[] = [];
try {
  records = (JSON.parse(await readFile(file, "utf8")) as { records: Report[] }).records;
} catch {
  /* 처음 실행 */
}

const adapters = (await loadPublicAdapters()).filter((a) => !only || only.includes(a.tool));
for (const name of fixtures) {
  const exp = validateExpected(JSON.parse(await readFile(path.join(ROOT, "expected", `${name}.json`), "utf8")), name);
  const input = await inputOf(exp);
  for (const ad of adapters) {
    if (!ad.supports(input.kind)) continue;
    if (exp.tools && !exp.tools.includes(ad.tool)) continue;
    if (ad.optIn && !exp.tools?.includes(ad.tool)) continue;
    if (!(await ad.available())) {
      logger.warn(`  - ${name} / ${ad.tool}: 미설치`);
      continue;
    }
    const outs: ToolOutput[] = [];
    for (let i = 1; i <= repeat; i++) {
      const rawDir = path.join(path.resolve(outDir), "raw", `run-${i}`);
      await mkdir(rawDir, { recursive: true });
      outs.push(await ad.run(input, { rawDir }));
    }
    const rec = compareRuns(outs);
    const scores = outs.map((o) => flatten(scoreAll(exp, o, ad.produces).filter((s) => !exp.axes || exp.axes.includes(s.axis))));
    const scoresIdentical = rec.errors ? null : scores.every((s) => JSON.stringify(s) === JSON.stringify(scores[0]));
    const errors = rec.errors?.map((e) => redactHome(stripAnsi(e)));
    records = records.filter((r) => !(r.tool === ad.tool && r.fixture === name));
    records.push({ ...rec, ...(errors ? { errors } : {}), scores, scoresIdentical });
    await writeFile(file, JSON.stringify({ generatedAt: new Date().toISOString(), repeat, records }, null, 2));
    const verdict = rec.identical === null ? `오류 ${errors?.join(" ")}` : rec.identical && scoresIdentical ? "같음" : "다름";
    logger.info(`  ${name} / ${ad.tool} ${rec.toolVersion}: ${verdict}, 항목 수 ${outs.map((o) => `${o.components.length}c/${o.vulnerabilities.length}v`).join(" ")}, ${outs.map((o) => Math.round(o.durationMs / 1000)).join("/")}초`);
  }
}
