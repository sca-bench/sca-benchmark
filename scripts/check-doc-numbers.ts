// 문서 점검(runner/doc-check.ts)의 전체 목록을 보여 준다. 읽기만 한다. 합격 판정은 tests/doc-checks.test.ts 가 한다.
//   npx tsx scripts/check-doc-numbers.ts [--json <file>]
import { readFileSync, writeFileSync } from "node:fs";
import { applyExceptions, collectClaims, highlightValues, links, parity, type DocException, type Verdict } from "../runner/doc-check.js";
import { summaryValues } from "../runner/doc-summary.js";
import { logger } from "../core/log.js";

const claims = collectClaims();
const exceptions = JSON.parse(readFileSync(new URL("../tests/doc-number-exceptions.json", import.meta.url), "utf8")) as DocException[];
const { open, unused } = applyExceptions(claims, exceptions);
const count = (v: Verdict): number => claims.filter((c) => c.verdict === v).length;
logger.info(`수치 주장 ${claims.length}: 일치 ${count("ok")}, 불일치 ${count("mismatch")}, 지난 회차 ${count("past")}, 수동 ${count("manual")}. 예외 밖 불일치 ${open.length}, 낡은 예외 ${unused.length}`);
for (const c of open) logger.info(`  ${c.file}:${c.line} [${c.kind}] "${c.claim}" 실제: ${c.actual}`);
for (const e of unused) logger.info(`  낡은 예외: ${JSON.stringify(e)}`);
const highlight = highlightValues();
logger.info(`회차 요약 평균 ${highlight.length}, 불일치 ${highlight.filter((h) => !h.ok).length}`);
const summary = summaryValues();
logger.info(`결과 요약(reports/SUMMARY.md) 수치 ${summary.length}, 불일치 ${summary.filter((v) => !v.ok).length}`);
for (const v of summary.filter((x) => !x.ok)) logger.info(`  ${v.where}: 문서 ${v.claim}, 계산 ${v.actual}`);
const differences = parity();
logger.info(`영한 차이 항목 ${differences.length}`);
for (const d of differences) logger.info(`  ${d.pair} [${d.item}] en=${d.en.slice(0, 200)} ko=${d.ko.slice(0, 200)}`);
const report = links();
logger.info(`내부 링크 ${report.checked}, 깨짐 ${report.broken.length}`);
for (const b of report.broken) logger.info(`  ${b}`);
const at = process.argv.indexOf("--json");
if (at >= 0) writeFileSync(process.argv[at + 1]!, JSON.stringify({ claims, highlight, summary, parity: differences, links: { checked: report.checked, broken: report.broken } }, null, 1));
