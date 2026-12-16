// 결정성 검사: 같은 도구를 같은 fixture 에 여러 번 돌려 정규화한 결과(컴포넌트, 라이선스, 취약점 집합)가
// 같은지 본다. 선행 연구(Balliu et al., Rabbi et al.)에서 반복 실행 결과가 다른 도구가 보고됐다.
// 결과는 점수와 섞지 않고 determinism.json 에만 쓴다. 원시 출력의 시각, 일련번호처럼 실행마다 바뀌는 값은
// 정규화 단계에서 빠지므로 차이로 세지 않는다.
import type { ToolOutput } from "../core/schema.js";
import { componentKey, normalizeVulnId } from "../core/normalize.js";

export type DeterminismAxis = "components" | "licenses" | "vulnerabilities";

/** 한 실행 결과를 평가 항목별 문자열 집합으로 만든다. */
export function normalizedSets(out: ToolOutput): Record<DeterminismAxis, Set<string>> {
  const key = (purl: string): string => componentKey(purl) ?? purl;
  const components = new Set(out.components.map((c) => key(c.purl)));
  const licenses = new Set(
    out.components.filter((c) => c.licenses.length > 0).map((c) => `${key(c.purl)} ${[...new Set(c.licenses)].sort().join(" | ")}`),
  );
  const vulnerabilities = new Set(
    out.vulnerabilities.map((v) => `${normalizeVulnId(v.cve)}${v.affectedPurl ? ` ${key(v.affectedPurl)}` : ""}`),
  );
  return { components, licenses, vulnerabilities };
}

export interface AxisDiff {
  identical: boolean;
  counts: [number, number]; // 첫 실행, 비교한 실행의 항목 수
  onlyFirst: string[]; // 첫 실행에만 있는 항목(최대 SAMPLE 개)
  onlyThis: string[]; // 비교한 실행에만 있는 항목(최대 SAMPLE 개)
  onlyFirstCount: number;
  onlyThisCount: number;
}

const SAMPLE = 20;

function diffSets(a: Set<string>, b: Set<string>): AxisDiff {
  const onlyA = [...a].filter((x) => !b.has(x)).sort();
  const onlyB = [...b].filter((x) => !a.has(x)).sort();
  return {
    identical: onlyA.length === 0 && onlyB.length === 0,
    counts: [a.size, b.size],
    onlyFirst: onlyA.slice(0, SAMPLE),
    onlyThis: onlyB.slice(0, SAMPLE),
    onlyFirstCount: onlyA.length,
    onlyThisCount: onlyB.length,
  };
}

export interface DeterminismRecord {
  fixture: string;
  tool: string;
  toolVersion: string;
  grade: number;
  runs: number;
  // 모든 실행이 오류 없이 끝났고 세 평가 항목이 모두 첫 실행과 같으면 true. 오류가 섞이면 판단하지 않는다(null).
  identical: boolean | null;
  durationsMs: number[];
  errors?: string[];
  // 두 번째 실행부터 첫 실행과 비교한 결과(run 은 1부터 센 실행 번호).
  comparisons: ({ run: number } & Record<DeterminismAxis, AxisDiff>)[];
}

/** 같은 (도구, fixture) 의 여러 실행을 첫 실행과 비교한다. */
export function compareRuns(outs: ToolOutput[]): DeterminismRecord {
  if (outs.length < 2) throw new Error("비교하려면 실행이 둘 이상 필요하다");
  const first = outs[0]!;
  const errors = outs.map((o, i) => (o.error ? `run ${i + 1}: ${o.error}` : "")).filter(Boolean);
  const base = normalizedSets(first);
  const comparisons = outs.slice(1).map((o, i) => {
    const sets = normalizedSets(o);
    return {
      run: i + 2,
      components: diffSets(base.components, sets.components),
      licenses: diffSets(base.licenses, sets.licenses),
      vulnerabilities: diffSets(base.vulnerabilities, sets.vulnerabilities),
    };
  });
  const allSame = comparisons.every((c) => c.components.identical && c.licenses.identical && c.vulnerabilities.identical);
  return {
    fixture: first.fixture,
    tool: first.tool,
    toolVersion: first.toolVersion,
    grade: first.grade,
    runs: outs.length,
    identical: errors.length ? null : allSame,
    durationsMs: outs.map((o) => o.durationMs),
    ...(errors.length ? { errors } : {}),
    comparisons,
  };
}
