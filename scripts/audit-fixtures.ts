// fixture 감사표를 만든다. 수용 기준(docs/fixture-quality-plan.md)의 항목 가운데 정답 파일과 저장소에서
// 기계적으로 확인할 수 있는 것과, 공개 결과(results/public/scores.json)에서 본 도구 간 점수 분포를 한 표로 모은다.
// 회차가 끝날 때마다 다시 만든다: npx tsx scripts/audit-fixtures.ts
// 공개 문서이므로 공개 결과만 읽는다(비공개 도구 결과는 넣지 않는다).
import { readFileSync, writeFileSync, existsSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { logger } from "../core/log.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUT = path.join(ROOT, "docs", "fixture-audit.md");

interface Expected {
  fixture: string;
  category?: string;
  axes?: string[];
  purpose?: string;
  counterpart?: string;
  lockfile?: string;
  input?: { ref?: string; git?: { url: string; commit: string } };
  derivation?: { method: string; environment?: string; script?: string; date: string };
  review?: { method: string; by: string; date: string };
  componentsComplete?: boolean;
  vulnComplete?: boolean;
  dbSnapshot?: string;
  components?: unknown[];
  vulnerabilities?: unknown[];
}
interface ScoreRow {
  tool: string;
  fixture: string;
  axis: string;
  metrics: Record<string, number | undefined>;
  error?: string;
}

const expected: Expected[] = readdirSync(path.join(ROOT, "expected"))
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => JSON.parse(readFileSync(path.join(ROOT, "expected", f), "utf8")) as Expected);
const scores = JSON.parse(readFileSync(path.join(ROOT, "results", "public", "scores.json"), "utf8")) as ScoreRow[];
const runInfo = JSON.parse(readFileSync(path.join(ROOT, "results", "public", "run-info.json"), "utf8")) as { dbSnapshot?: string };

// 평가 항목마다 대표 지표 하나로 도구 간 차이를 본다.
// 앞의 지표가 없으면 뒤의 것을 쓴다(precision 을 채점하지 않는 fixture 는 f1 이 없고 recall 만 있다).
const PRIMARY: Record<string, string[]> = {
  component: ["f1", "recall"],
  license: ["licenseMatchRate"],
  vulnerability: ["recall"],
  aibom: ["modelRecall"],
  reachability: ["notAffectedFiltered", "affectedKept"],
};
const AXIS_KO: Record<string, string> = { component: "컴포넌트", license: "라이선스", vulnerability: "취약점", aibom: "AIBOM", reachability: "도달성" };

function spread(fixture: string, axis: string): { n: number; min: number; max: number } | undefined {
  const keys = PRIMARY[axis] ?? ["f1"];
  const vals = scores
    .filter((r) => r.fixture === fixture && r.axis === axis && !r.error)
    .map((r) => keys.map((k) => r.metrics?.[k]).find((v) => typeof v === "number"))
    .filter((v): v is number => typeof v === "number");
  if (!vals.length) return undefined;
  return { n: vals.length, min: Math.min(...vals), max: Math.max(...vals) };
}

const yes = (b: boolean) => (b ? "충족" : "미충족");
const rows: string[] = [];
const baseline: string[] = [];
const gaps: string[] = [];
for (const e of expected) {
  const scriptPath = e.derivation?.script ?? `truth/${e.fixture}/derive.sh`;
  const hasScript = existsSync(path.join(ROOT, scriptPath));
  const derivationOk = !!(e.derivation?.method && e.derivation?.date && e.derivation?.environment);
  const reviewOk = !!e.review;
  const hasVulns = (e.vulnerabilities?.length ?? 0) > 0;
  const snapOk = !hasVulns || e.dbSnapshot === runInfo.dbSnapshot;
  const complete = [e.componentsComplete ? "컴포넌트" : "", e.vulnComplete ? "취약점" : ""].filter(Boolean).join(", ") || "recall 만";
  const spreads = (e.axes ?? ["component"]).map((a) => {
    const s = spread(e.fixture, a);
    if (!s) return `${AXIS_KO[a] ?? a} 결과 없음`;
    if (s.n > 1 && s.max - s.min < 0.001) baseline.push(`${e.fixture}(${AXIS_KO[a] ?? a})`);
    return `${AXIS_KO[a] ?? a} ${s.min.toFixed(2)}~${s.max.toFixed(2)}(${s.n}개 도구)`;
  });
  const checks = [e.purpose, derivationOk, hasScript, reviewOk, snapOk];
  if (checks.some((c) => !c)) gaps.push(e.fixture);
  // 원격 소스 fixture 는 받는 저장소와 커밋 앞 12자리를 적는다(코드가 저장소 밖에 있다는 표시).
  const origin = e.input?.git ? `${e.input.git.url.replace(/^https:\/\/github\.com\//, "")}@${e.input.git.commit.slice(0, 12)}` : "저장소 안";
  rows.push(
    `| ${e.fixture} | ${origin} | ${yes(!!e.purpose)} | ${yes(derivationOk)} | ${yes(hasScript)} | ${reviewOk ? `${e.review!.method === "human" ? "사람" : "독립 에이전트"} ${e.review!.date}` : "없음"} | ${complete} | ${hasVulns ? (snapOk ? e.dbSnapshot : `${e.dbSnapshot}(불일치)`) : "해당 없음"} | ${spreads.join(", ")} |`,
  );
}

const md = `# fixture 감사표

\`scripts/audit-fixtures.ts\` 가 정답 파일과 공개 결과로 만든 표다. 회차가 끝날 때마다 다시 만든다. 기준은 \`docs/fixture-quality-plan.md\` 의 수용 기준이고, 현재 회차 DB 스냅샷은 ${runInfo.dbSnapshot ?? "기록 없음"} 이다.

열의 뜻은 다음과 같다. 입력은 fixture 코드가 저장소 안에 있는지, 고정 커밋을 받아 쓰는 원격 소스(GitHub 저장소와 커밋 앞 12자리)인지다. 설계는 \`purpose\`(드러내려는 도구 차이 한 문장), 도출 기록은 \`derivation\` 의 방법, 환경, 날짜, 재도출 스크립트는 \`truth-check\` 가 실행하는 스크립트의 존재, 검토는 작성자와 분리된 검토(\`review\`)다. 정답 범위는 precision 까지 채점하는 평가 항목이고, 도구 간 점수는 공개 도구의 대표 지표(컴포넌트 F1, precision 을 채점하지 않으면 recall, 라이선스 일치율, 취약점 recall, AIBOM 모델 recall, 도달성은 미영향 거름 비율)의 최솟값과 최댓값이다. 관리 상태(lockfile, 설치 산출물, LF)는 \`tests/fixture-quality.test.ts\` 가 CI 에서 강제하므로 표에서 뺐다.

| fixture | 입력 | 설계 | 도출 기록 | 재도출 스크립트 | 검토 | 정답 범위 | dbSnapshot | 도구 간 점수 |
|---|---|---|---|---|---|---|---|---|
${rows.join("\n")}

## 수용 기준을 채우지 못한 fixture

${gaps.length ? gaps.map((g) => `- ${g}`).join("\n") : "없다."}

## 도구 간 점수가 갈리지 않은 fixture

공개 도구 2개 이상이 결과를 냈는데 대표 지표가 모두 같은 fixture 와 평가 항목이다. 다음 회차에 유지할지, 기준선 확인용으로 둘지 정한다.

${baseline.length ? baseline.map((b) => `- ${b}`).join("\n") : "없다."}
`;
writeFileSync(OUT, md);
logger.info(`감사표: ${path.relative(ROOT, OUT)} (fixture ${expected.length}종, 기준 미충족 ${gaps.length}종, 점수가 갈리지 않은 평가 항목 ${baseline.length}건)`);
