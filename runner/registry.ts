// 어댑터 레지스트리 — 공개 OSS 어댑터(재현 가능 등급)만 정적으로 둔다.
// 라이선스나 계정이 필요한 도구는 adapters/private(gitignore) 비공개 오버레이에 두고, 있으면 동적으로 합친다.
// 공개 저장소에는 비공개 어댑터 코드와 결과가 들어가지 않는다.
// 커뮤니티 도구(CycloneDX 를 내는 CLI)는 코드 없이 adapters/community-tools.json 한 항목으로 등재한다.
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Adapter } from "../adapters/types.js";
import { loadManifestAdapters } from "../adapters/community.js";
import { syftAdapter } from "../adapters/syft.js";
import { trivyAdapter } from "../adapters/trivy.js";
import { cdxgenAdapter } from "../adapters/cdxgen.js";
import { bomlensAdapter } from "../adapters/bomlens.js";
import { osvAdapter } from "../adapters/osv.js";
import { osvScalibrAdapter } from "../adapters/osv-scalibr.js";
import { grypeAdapter } from "../adapters/grype.js";
import { dependencyCheckAdapter } from "../adapters/dependency-check.js";
import { scancodeAdapter } from "../adapters/scancode.js";
import { ortAdapter } from "../adapters/ort.js";

export const OSS_ADAPTERS: Adapter[] = [
  // 생성기(컴포넌트·라이선스 + 일부 취약점): syft, cdxgen, trivy, BomLens
  syftAdapter,
  cdxgenAdapter,
  trivyAdapter,
  bomlensAdapter,
  // 매처(취약점): osv-scanner(OSV.dev), grype(취약점 매칭), dependency-check(NVD/CPE)
  osvAdapter,
  grypeAdapter,
  dependencyCheckAdapter,
  // 인벤토리 추출(컴포넌트): OSV-SCALIBR(Google, osv-scanner v2 백엔드 — 바이너리·설치본·이미지 강점)
  osvScalibrAdapter,
  // 파일 단위 라이선스 검출: ScanCode
  scancodeAdapter,
  // 의존성 분석 + 라이선스(analyze → CycloneDX): ORT(OSS Review Toolkit, Linux Foundation)
  ortAdapter,
  // cve-bin-tool(adapters/cve-bin-tool.ts)은 아직 등록하지 않는다. 3.4 가 NVD 데이터를 받는 두 경로가 모두 막혀
  // (1.1 피드 미러가 비었고, API 방식이 먼저 부르는 NVD 통계 주소가 403) 취약점 DB 를 동결할 수 없다.
];

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

/** 공개 어댑터만(OSS + 커뮤니티 manifest) — 비공개 오버레이를 합치지 않는다.
 * 공개 산출물의 allowlist 기준(누수 테스트)이자 골든 재채점의 어댑터 집합. */
export async function loadPublicAdapters(): Promise<Adapter[]> {
  return [...OSS_ADAPTERS, ...(await loadManifestAdapters(path.join(ROOT, "adapters", "community-tools.json")))];
}

/** 공개 어댑터에 비공개 오버레이(있으면)를 합쳐 돌려준다. */
export async function loadAdapters(): Promise<Adapter[]> {
  const list = await loadPublicAdapters();
  try {
    // 오버레이는 gitignore 라 공개 환경(CI 포함)에 존재하지 않는다. 문자열 리터럴로 import 하면
    // tsc 가 모듈 부재(TS2307)로 실패하므로 지정자를 런타임에 조립한다(해석은 동일 — 이 파일 기준 상대 경로).
    const overlay = ["..", "adapters", "private", "index.js"].join("/");
    const mod = (await import(overlay)) as { PRIVATE_ADAPTERS?: Adapter[] };
    if (Array.isArray(mod.PRIVATE_ADAPTERS)) list.push(...mod.PRIVATE_ADAPTERS);
  } catch {
    /* 비공개 오버레이 없음(공개 환경) — OSS 만 사용 */
  }
  return list;
}
