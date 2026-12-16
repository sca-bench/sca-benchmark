// SBOM 품질 집계 — 보존된 원시 출력(raw) 가운데 CycloneDX 인 것을 골라 core/quality 로 잰다.
// 도구를 다시 돌리지 않는다. 결과는 results/{public,private}/quality.json 에 쓰고 리더보드가 읽는다.
import { readFile, readdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { assessQuality, type QualityResult } from "../core/quality.js";

export interface QualityRow extends QualityResult {
  tool: string;
  fixture: string;
}

/** raw 내용에서 CycloneDX 문서를 꺼낸다. bomlens 는 {bom, security, scancode} 합본이다. 아니면 undefined. */
export function cyclonedxOf(raw: unknown): unknown | undefined {
  const r = raw as { bomFormat?: string; bom?: { bomFormat?: string } } | null;
  if (r?.bomFormat === "CycloneDX") return r;
  if (r?.bom?.bomFormat === "CycloneDX") return r.bom;
  return undefined;
}

/**
 * raw 디렉터리들을 훑어 (도구, fixture)별 품질을 잰다. fixtures 에 든 것만 본다(holdout 등 제외).
 * 같은 (도구, fixture)가 여러 디렉터리에 있으면 앞 디렉터리를 쓴다.
 */
export async function collectQuality(rawDirs: string[], fixtures: Set<string>): Promise<QualityRow[]> {
  const rows: QualityRow[] = [];
  const seen = new Set<string>();
  for (const dir of rawDirs) {
    let files: string[];
    try {
      files = (await readdir(dir)).filter((f) => f.endsWith(".rawbom.json"));
    } catch {
      continue;
    }
    for (const f of files.sort()) {
      const [fixture, tool] = f.replace(/\.rawbom\.json$/, "").split("__");
      if (!fixture || !tool || !fixtures.has(fixture) || seen.has(`${tool}|${fixture}`)) continue;
      let bom: unknown;
      try {
        bom = cyclonedxOf(JSON.parse(await readFile(path.join(dir, f), "utf8")));
      } catch {
        continue; // 깨진 raw 는 건너뛴다(점수 쪽에서 이미 오류로 드러난다)
      }
      if (!bom) continue;
      seen.add(`${tool}|${fixture}`);
      const q = assessQuality(bom);
      // 잴 구성요소가 없는 SBOM(파일 단위 라이선스 fixture 등)은 품질 비교에서 뺀다. 구성요소 필드를 0 으로
      // 두면 채우지 않은 것과 구분되지 않는다. 구성요소를 내지 못한 것은 정확도 평가 항목이 따로 잡는다.
      if (q.componentCount === 0) continue;
      rows.push({ tool, fixture, ...q });
    }
  }
  return rows;
}

export async function writeQuality(dir: string, rows: QualityRow[]): Promise<void> {
  await writeFile(path.join(dir, "quality.json"), JSON.stringify(rows, null, 2));
}
