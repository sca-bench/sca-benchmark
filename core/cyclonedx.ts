// CycloneDX SBOM(json)을 공통 모델로 파싱한다. 대부분의 도구가 cyclonedx-json 을 낼 수 있어 v1 표준 입력으로 쓴다.
import type { NormalizedComponent, NormalizedVuln, NormalizedModel, Scope } from "./schema.js";
import { normalizeLicense } from "./normalize.js";

interface CdxLicense {
  license?: { id?: string; name?: string };
  expression?: string;
}
interface CdxComponent {
  "bom-ref"?: string;
  type?: string;
  scope?: string;
  properties?: { name?: string; value?: string }[];
  purl?: string;
  name?: string;
  version?: string;
  group?: string;
  licenses?: CdxLicense[];
}
interface CdxDep {
  ref?: string;
  dependsOn?: string[];
}
interface CdxVuln {
  id?: string;
  affects?: ({ ref?: string } | null)[];
  recommendation?: string;
  ratings?: { severity?: string }[];
}
interface Cdx {
  metadata?: { component?: { "bom-ref"?: string; name?: string; version?: string } };
  components?: CdxComponent[];
  dependencies?: CdxDep[];
  vulnerabilities?: CdxVuln[];
}

function extractLicenses(ls?: CdxLicense[]): string[] {
  if (!ls) return [];
  const out: string[] = [];
  for (const l of ls) {
    if (l.expression) out.push(l.expression.trim());
    else if (l.license?.id) out.push(normalizeLicense(l.license.id));
    else if (l.license?.name) out.push(normalizeLicense(l.license.name));
  }
  return [...new Set(out)];
}

/** 별칭 정규화 전의 표기(정규화가 바꾼 값이 있을 때만). */
function rawLicenses(ls?: CdxLicense[]): string[] | undefined {
  const raw = (ls ?? []).map((l) => (l.expression ?? l.license?.id ?? l.license?.name ?? "").trim()).filter(Boolean);
  return raw.some((r) => normalizeLicense(r) !== r) ? [...new Set(raw)] : undefined;
}

export interface ParsedSbom {
  components: NormalizedComponent[];
  vulnerabilities: NormalizedVuln[];
  models: NormalizedModel[];
}

// 도구마다 다른 모델 형식 표기를 한 이름으로 모은다.
const MODEL_FORMAT: Record<string, string> = { "pytorch-zip": "pytorch", pt: "pytorch", pth: "pytorch", torch: "pytorch", pkl: "pickle", "python-pickle": "pickle", "pytorch-pickle": "pytorch" };
export function normalizeModelFormat(f: string): string {
  const k = f.trim().toLowerCase();
  return MODEL_FORMAT[k] ?? k;
}

/**
 * machine-learning-model 구성요소에서 형식과 위험 직렬화 표시를 읽는다. 속성 이름은 도구마다 다르다.
 * - 형식: cdx:ai:artifactFormat(cdxgen), bomlens:modelfile:format(BomLens)
 * - 위험: cdx:ai:unsafeDeserialization=true(cdxgen), bomlens:localscan:status=unsafe(BomLens)
 * 한 구성요소에 형식이 여럿이면 첫 값을 쓴다.
 */
function parseModels(comps: CdxComponent[]): NormalizedModel[] {
  const out: NormalizedModel[] = [];
  for (const c of comps) {
    if (c.type !== "machine-learning-model") continue;
    const prop = (n: string): string | undefined => c.properties?.find((p) => p.name === n)?.value;
    const fmt = prop("cdx:ai:artifactFormat") ?? prop("bomlens:modelfile:format");
    const dangerous = prop("cdx:ai:unsafeDeserialization") === "true" || prop("bomlens:localscan:status") === "unsafe";
    out.push({ name: c.name ?? "", ...(fmt ? { format: normalizeModelFormat(fmt) } : {}), dangerous });
  }
  return out;
}

export function parseCycloneDX(bom: unknown): ParsedSbom {
  const b = (bom ?? {}) as Cdx;
  const comps = b.components ?? [];
  const deps = b.dependencies ?? [];

  // ref 에 붙는 qualifier(?package-id=…)와 subpath(#…)를 떼어 그래프와 컴포넌트를 맞춘다(syft 등이 붙임).
  const strip = (r?: string): string => (r ?? "").split("?")[0]!.split("#")[0]!;
  const base = (n?: string): string => (n ?? "").split("/").pop()!.split("\\").pop()!;
  const hasGraph = deps.length > 0;

  // 프로젝트 자신만 제외한다(직접 의존성을 루트로 오인하지 않도록 metadata.component 로만 식별).
  // syft 는 프로젝트를 컴포넌트로 넣고 metadata.name 이 스캔 경로라, basename + 버전으로도 매칭한다.
  const meta = b.metadata?.component;
  const metaRef = strip(meta?.["bom-ref"]);
  const metaName = base(meta?.name);
  const metaVersion = meta?.version;
  const isProjectRoot = (c: { ref: string; purlKey: string; name: string; version: string }): boolean =>
    (metaRef !== "" && (c.ref === metaRef || c.purlKey === metaRef)) ||
    (metaName !== "" && c.name === metaName && (!metaVersion || c.version === metaVersion));

  // direct = 프로젝트 루트가 직접 의존하는 ref. 루트 ref 는 metadata.component, 없으면 프로젝트로 식별된 컴포넌트.
  // 프로젝트 루트 ref 후보: metadata.component ref 와 프로젝트로 식별된 컴포넌트의 ref(둘이 다를 수 있음).
  const projComp = comps.find((c) => isProjectRoot({ ref: strip(c["bom-ref"] ?? c.purl), purlKey: strip(c.purl), name: c.name ?? "", version: c.version ?? "" }));
  const projRefs = new Set([metaRef, strip(projComp?.["bom-ref"] ?? projComp?.purl)].filter(Boolean));
  const directRefs = new Set(
    deps.filter((d) => projRefs.has(strip(d.ref))).flatMap((d) => (d.dependsOn ?? []).map(strip)),
  );

  const components: NormalizedComponent[] = comps
    // scope: excluded 는 도구가 "배포물에 들어가지 않는다"(테스트, 빌드 전용)고 명시한 것이다(CycloneDX 명세).
    // 정답 기준이 배포물 구성이므로 그 판단을 존중해 채점에서 뺀다. optional 은 도구마다 뜻이 달라 그대로 센다.
    // type: file 은 패키지가 아니라 근거 파일 항목이다(SBOM 품질 집계도 같은 이유로 뺀다).
    .filter((c) => c.purl && c.scope !== "excluded" && c.type !== "file")
    .map((c) => {
      const ref = strip(c["bom-ref"] ?? c.purl!);
      const purlKey = strip(c.purl!);
      const isRoot = isProjectRoot({ ref, purlKey, name: c.name ?? "", version: c.version ?? "" });
      let scope: Scope = "unknown";
      if (hasGraph && !isRoot) scope = directRefs.has(ref) || directRefs.has(purlKey) ? "direct" : "transitive";
      const licensesRaw = rawLicenses(c.licenses);
      return {
        purl: c.purl!,
        name: c.name ?? "",
        version: c.version ?? "",
        licenses: extractLicenses(c.licenses),
        ...(licensesRaw ? { licensesRaw } : {}),
        scope,
        ...(c.scope === "optional" ? { optional: true } : {}),
        isRoot,
      };
    })
    // 프로젝트 자신만 제외한다(직접 의존성은 유지).
    .filter((c) => !c.isRoot)
    .map(({ isRoot: _isRoot, ...c }) => c);

  // affects 의 ref 는 bom-ref 다. purl 을 bom-ref 로 쓰지 않는 도구도 있어 컴포넌트의 purl 로 푼다. 풀지 못한 값은 그대로 둔다.
  const purlByRef = new Map(comps.flatMap((c) => (c["bom-ref"] && c.purl ? [[c["bom-ref"], c.purl] as const] : [])));
  const vulnerabilities: NormalizedVuln[] = (b.vulnerabilities ?? [])
    .filter((v) => v.id)
    .map((v) => {
      const affectedPurl = v.affects?.[0]?.ref;
      const refs = (Array.isArray(v.affects) ? v.affects : []).map((a) => a?.ref).filter((r): r is string => typeof r === "string" && r !== "");
      const purls = refs.map((r) => purlByRef.get(r) ?? r);
      return {
        cve: v.id!,
        affectedPurl,
        ...(purls.length && (purls.length > 1 || purls[0] !== affectedPurl) ? { affectedPurls: purls } : {}),
        fixedVersion: fixedFromRecommendation(v.recommendation),
        severity: v.ratings?.[0]?.severity,
      };
    });

  return { components, vulnerabilities, models: parseModels(comps) };
}

// trivy 등은 CycloneDX 의 표준 fix 필드를 비우고 recommendation 문자열에 고칠 버전을 담는다
// (예: "Upgrade minimist to version 1.2.6, 0.2.4"). 거기서 첫 버전을 뽑아 대응(remediation)으로 쓴다.
function fixedFromRecommendation(rec?: string): string | undefined {
  if (!rec) return undefined;
  return rec.match(/version[s]?\s+([\w][\w.\-]*)/i)?.[1];
}
