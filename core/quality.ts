// SBOM 품질 — CISA "2026 Minimum Elements for a Software Bill of Materials"(문서 버전 2.1, 2026-07-29)의
// 데이터 필드를 도구가 낸 CycloneDX 가 얼마나 채우는지 잰다. 정답 데이터가 필요 없는 결정적 검사라
// 정확도 평가 항목(컴포넌트, 라이선스, 취약점)과 섞지 않고 별도 표로 둔다. 값이 맞는지는 보지 않고 채웠는지만 본다.
//
// 필드와 CycloneDX 1.6 위치의 대응은 CISA 문서에 없어 우리가 정했다(docs/methodology.md 의 SBOM 품질 절).

/** SBOM 메타데이터 필드(문서당 있음/없음). */
export const META_FIELDS = [
  "author", // metadata.authors
  "authorSignature", // signature
  "dataFormat", // bomFormat + specVersion
  "generationContext", // metadata.lifecycles
  "timestamp", // metadata.timestamp
  "toolName", // metadata.tools
  "toolVersion", // metadata.tools 의 version
  "sbomVersion", // version(정수) + serialNumber
] as const;

/** 구성요소 데이터 필드(구성요소 중 채운 비율). Hash Value 와 Hash Algorithm 은 hashes[] 한 항목으로 함께 본다. */
export const COMPONENT_FIELDS = [
  "producer", // supplier 또는 manufacturer
  "hash", // hashes[].alg + content
  "identifier", // purl, cpe, swid, omniborId, swhid 중 하나
  "identifierValid", // purl 이 있으면 purl-spec 문법을 지키는가(없으면 다른 식별자로 대신)
  "license", // licenses
  "name",
  "version",
  "dependency", // dependencies[] 에 그 구성요소의 관계가 선언됐는가
] as const;

export type MetaField = (typeof META_FIELDS)[number];
export type ComponentField = (typeof COMPONENT_FIELDS)[number];

export interface QualityResult {
  meta: Record<MetaField, boolean>;
  component: Record<ComponentField, number>; // 0..1, 구성요소가 없으면 0
  componentCount: number;
  /**
   * 16개 항목의 평균. CISA 데이터 필드 17개에서 Data Format Name/Version 과 Hash Value/Algorithm 을
   * 각각 한 항목으로 묶고(15개), 식별자가 purl-spec 문법을 지키는지(identifierValid)를 더했다.
   */
  overall: number;
}

interface CdxTool { name?: string; version?: string }
interface CdxComp {
  "bom-ref"?: string;
  type?: string;
  name?: string;
  version?: string;
  purl?: string;
  cpe?: string;
  swid?: unknown;
  omniborId?: unknown;
  swhid?: unknown;
  supplier?: { name?: string };
  manufacturer?: { name?: string };
  hashes?: { alg?: string; content?: string }[];
  licenses?: unknown[];
  components?: CdxComp[];
}
interface CdxBom {
  bomFormat?: string;
  specVersion?: string;
  serialNumber?: string;
  version?: unknown;
  signature?: unknown;
  metadata?: {
    timestamp?: string;
    authors?: { name?: string; email?: string }[];
    lifecycles?: unknown[];
    tools?: CdxTool[] | { components?: CdxTool[]; services?: CdxTool[] };
    component?: { "bom-ref"?: string };
  };
  components?: CdxComp[];
  dependencies?: { ref?: string; dependsOn?: string[] }[];
}

const nonEmpty = (s?: string): boolean => typeof s === "string" && s.trim() !== "";

/**
 * purl-spec 의 기본 문법 검사. pkg:<type>/[<namespace>/]<name>[@<version>][?<qualifiers>][#<subpath>].
 * type 은 영문자로 시작하고 영문자, 숫자, '.', '+', '-' 만 쓴다. name 은 비어 있으면 안 된다.
 * 타입별 규칙(예: maven 의 namespace 필수)까지는 보지 않는다.
 */
export function isValidPurl(purl: string): boolean {
  const m = purl.match(/^pkg:([A-Za-z][A-Za-z0-9.+-]*)\/([^?#]+)(\?[^#]*)?(#.*)?$/);
  if (!m) return false;
  const path = m[2]!.replace(/^\/+/, "");
  const at = path.lastIndexOf("@");
  const nsName = at >= 0 ? path.slice(0, at) : path;
  if (at >= 0 && path.slice(at + 1) === "") return false;
  const name = nsName.split("/").pop() ?? "";
  if (name === "") return false;
  // 퍼센트 인코딩이 깨지지 않았는가(%XX)
  return !/%(?![0-9A-Fa-f]{2})/.test(path);
}

function toolsOf(bom: CdxBom): CdxTool[] {
  const t = bom.metadata?.tools;
  if (!t) return [];
  if (Array.isArray(t)) return t; // 1.4 이하 형식(1.5 이후 사용 중단이지만 여전히 내는 도구가 있다)
  return [...(t.components ?? []), ...(t.services ?? [])];
}

function flatten(comps: CdxComp[] | undefined, out: CdxComp[] = []): CdxComp[] {
  for (const c of comps ?? []) {
    out.push(c);
    if (c.components?.length) flatten(c.components, out);
  }
  return out;
}

/** CycloneDX JSON 하나의 품질을 잰다. */
export function assessQuality(input: unknown): QualityResult {
  const bom = (input ?? {}) as CdxBom;
  const tools = toolsOf(bom);
  const meta: Record<MetaField, boolean> = {
    // 도구 이름(또는 "도구 이름 버전")만 작성자로 채운 경우는 사람이나 조직이 정한 작성자가 아니라 도구 정보와 같은 값이라 인정하지 않는다.
    author: (bom.metadata?.authors ?? []).some((a) => {
      const name = (a.name ?? "").trim().toLowerCase();
      const isToolName = name !== "" && tools.some((t) => {
        const tn = (t.name ?? "").trim().toLowerCase();
        return tn !== "" && (name === tn || name === `${tn} ${(t.version ?? "").trim().toLowerCase()}`.trim());
      });
      return (nonEmpty(a.name) && !isToolName) || nonEmpty(a.email);
    }),
    authorSignature: bom.signature !== undefined && bom.signature !== null,
    dataFormat: nonEmpty(bom.bomFormat) && nonEmpty(bom.specVersion),
    generationContext: (bom.metadata?.lifecycles ?? []).length > 0,
    timestamp: nonEmpty(bom.metadata?.timestamp),
    toolName: tools.some((t) => nonEmpty(t.name)),
    toolVersion: tools.some((t) => nonEmpty(t.name) && nonEmpty(t.version)),
    sbomVersion: Number.isInteger(bom.version) && nonEmpty(bom.serialNumber),
  };

  const rootRef = bom.metadata?.component?.["bom-ref"];
  // 파일 항목(type "file")은 소프트웨어 구성요소가 아니므로 뺀다. 이미지 스캔에서 도구가 파일 목록을
  // 구성요소로 함께 내면, 파일 수가 비율을 좌우해 구성요소 필드 충족률이 왜곡된다.
  const comps = flatten(bom.components).filter((c) => (!rootRef || c["bom-ref"] !== rootRef) && c.type !== "file");
  // 관계가 선언된 구성요소: dependencies[] 의 ref 로 나오거나 누군가의 dependsOn 에 들어 있다.
  const related = new Set<string>();
  for (const d of bom.dependencies ?? []) {
    if (d.ref) related.add(d.ref);
    for (const r of d.dependsOn ?? []) related.add(r);
  }
  const has: Record<ComponentField, (c: CdxComp) => boolean> = {
    producer: (c) => nonEmpty(c.supplier?.name) || nonEmpty(c.manufacturer?.name),
    hash: (c) => (c.hashes ?? []).some((h) => nonEmpty(h.alg) && nonEmpty(h.content)),
    identifier: (c) => nonEmpty(c.purl) || nonEmpty(c.cpe) || c.swid !== undefined || c.omniborId !== undefined || c.swhid !== undefined,
    identifierValid: (c) => (nonEmpty(c.purl) ? isValidPurl(c.purl!) : nonEmpty(c.cpe) || c.swid !== undefined || c.omniborId !== undefined || c.swhid !== undefined),
    license: (c) => (c.licenses ?? []).length > 0,
    name: (c) => nonEmpty(c.name),
    version: (c) => nonEmpty(c.version),
    dependency: (c) => !!c["bom-ref"] && related.has(c["bom-ref"]),
  };
  const component = Object.fromEntries(
    COMPONENT_FIELDS.map((f) => [f, comps.length ? comps.filter(has[f]).length / comps.length : 0]),
  ) as Record<ComponentField, number>;

  const values = [...META_FIELDS.map((f) => (meta[f] ? 1 : 0)), ...COMPONENT_FIELDS.map((f) => component[f])];
  const overall = values.reduce((a, b) => a + b, 0) / values.length;
  return { meta, component, componentCount: comps.length, overall };
}
