// SPDX 2.x JSON 문서를 공통 모델로 파싱한다. 자체 보고(벤더 제출) 경로가 받는 두 번째 형식이다.
// 컴포넌트는 purl 외부 참조(externalRefs, referenceType purl)가 있는 패키지만 쓴다(CycloneDX 파서와 같은 기준).
// 라이선스는 licenseConcluded 를 먼저 보고, 값이 없거나 NOASSERTION, NONE 이면 licenseDeclared 를 쓴다.
// SPDX 2.x 에는 취약점 데이터가 없어 취약점은 CycloneDX 로만 받는다.
import type { NormalizedComponent, Scope } from "./schema.js";
import type { ParsedSbom } from "./cyclonedx.js";
import { normalizeLicense } from "./normalize.js";

interface SpdxRef { referenceCategory?: string; referenceType?: string; referenceLocator?: string }
interface SpdxPackage {
  SPDXID?: string;
  name?: string;
  versionInfo?: string;
  licenseConcluded?: string;
  licenseDeclared?: string;
  externalRefs?: SpdxRef[];
}
interface SpdxFile { SPDXID?: string; fileName?: string; licenseConcluded?: string; licenseInfoInFiles?: string[] }
interface SpdxRel { spdxElementId?: string; relatedSpdxElement?: string; relationshipType?: string }
interface SpdxDoc {
  spdxVersion?: string;
  documentDescribes?: string[];
  packages?: SpdxPackage[];
  files?: SpdxFile[];
  relationships?: SpdxRel[];
}

/** SPDX 2.x JSON 문서인가. */
export function isSpdxJson(doc: unknown): boolean {
  const v = (doc as SpdxDoc | null)?.spdxVersion;
  return typeof v === "string" && /^SPDX-2\./.test(v);
}

/** 라이선스 값 하나를 공통 표기로 옮긴다. 판단 없음(NOASSERTION, NONE, 빈 값)이면 undefined. */
function licenseValue(v?: string): string | undefined {
  const s = (v ?? "").trim();
  if (!s || /^(NOASSERTION|NONE)$/i.test(s)) return undefined;
  // 식별자 하나면 별칭을 정규화하고, 표현식(AND, OR, WITH)은 그대로 둔다(CycloneDX 의 expression 과 같은 처리).
  return /\s/.test(s) ? s : normalizeLicense(s);
}

export interface ParsedSpdx extends ParsedSbom {
  /** 파일 항목(files)에서 읽은 라이선스. 파일 단위 라이선스 검증 대상에서 쓴다. */
  fileLicenses: string[];
}

// 의존 관계를 나타내는 관계 유형. 왼쪽이 오른쪽에 의존하는 것(정방향)과, 왼쪽이 오른쪽의 의존성인 것(역방향)으로 나눈다.
const DEP_FORWARD = new Set(["DEPENDS_ON"]);
const DEP_REVERSE = new Set(["DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF", "BUILD_DEPENDENCY_OF", "DEV_DEPENDENCY_OF", "OPTIONAL_DEPENDENCY_OF", "TEST_DEPENDENCY_OF", "PROVIDED_DEPENDENCY_OF"]);
// 배포물에 들어가지 않는 의존성(CycloneDX 의 scope: excluded 와 같은 뜻). 채점에서 뺀다.
const NOT_SHIPPED = new Set(["DEV_DEPENDENCY_OF", "TEST_DEPENDENCY_OF", "BUILD_DEPENDENCY_OF"]);

export function parseSpdx(doc: unknown): ParsedSpdx {
  const d = (doc ?? {}) as SpdxDoc;
  const pkgs = d.packages ?? [];
  const rels = d.relationships ?? [];

  // 문서가 설명하는 대상(DESCRIBES, documentDescribes). 그중 다른 패키지의 의존성이 아닌 것을 프로젝트 자신으로 본다.
  const describes = new Set<string>(d.documentDescribes ?? []);
  for (const r of rels) if (r.relationshipType === "DESCRIBES" && r.spdxElementId === "SPDXRef-DOCUMENT" && r.relatedSpdxElement) describes.add(r.relatedSpdxElement);

  // 의존 간선(부모, 자식)을 모은다.
  const edges: [string, string][] = [];
  const notShipped = new Set<string>();
  for (const r of rels) {
    const t = r.relationshipType ?? "";
    if (!r.spdxElementId || !r.relatedSpdxElement) continue;
    if (DEP_FORWARD.has(t)) edges.push([r.spdxElementId, r.relatedSpdxElement]);
    else if (DEP_REVERSE.has(t)) {
      edges.push([r.relatedSpdxElement, r.spdxElementId]);
      if (NOT_SHIPPED.has(t)) notShipped.add(r.spdxElementId);
    }
  }
  const children = new Set(edges.map(([, c]) => c));
  // 의존 그래프가 있으면 설명 대상 중 누구의 자식도 아닌 것이 프로젝트 자신이다. 그래프가 없으면 설명 대상이
  // 하나일 때만 그것을 프로젝트로 본다(도구가 패키지마다 DESCRIBES 를 다는 경우 전부를 빼지 않게).
  const roots = new Set<string>();
  if (edges.length > 0) {
    for (const id of describes) if (!children.has(id)) roots.add(id);
  } else if (describes.size === 1) {
    roots.add([...describes][0]!);
  }
  const direct = new Set(edges.filter(([p]) => roots.has(p)).map(([, c]) => c));
  const hasGraph = edges.length > 0 && roots.size > 0;

  const components: NormalizedComponent[] = [];
  for (const p of pkgs) {
    if (!p.SPDXID || roots.has(p.SPDXID) || notShipped.has(p.SPDXID)) continue;
    const purl = (p.externalRefs ?? []).find((r) => (r.referenceType ?? "").toLowerCase() === "purl")?.referenceLocator;
    if (!purl) continue;
    const licRaw = [p.licenseConcluded, p.licenseDeclared].find((v) => licenseValue(v) !== undefined)?.trim();
    const lic = licenseValue(licRaw);
    const scope: Scope = hasGraph ? (direct.has(p.SPDXID) ? "direct" : "transitive") : "unknown";
    components.push({ purl, name: p.name ?? "", version: p.versionInfo ?? "", licenses: lic ? [lic] : [], ...(licRaw && licRaw !== lic ? { licensesRaw: [licRaw] } : {}), scope });
  }

  const fileLicenses = new Set<string>();
  for (const f of d.files ?? []) {
    for (const v of [f.licenseConcluded, ...(f.licenseInfoInFiles ?? [])]) {
      const l = licenseValue(v);
      if (l) fileLicenses.add(l);
    }
  }
  return { components, vulnerabilities: [], models: [], fileLicenses: [...fileLicenses] };
}
