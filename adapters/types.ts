// 도구 어댑터 공통 계약 — 각 도구를 실행해 공통 ToolOutput 으로 정규화한다.
import type { ToolOutput, Grade, Axis } from "../core/schema.js";

export type InputKind = "source" | "sbom" | "binary" | "firmware" | "image";

export interface FixtureInput {
  fixture: string;
  kind: InputKind;
  path: string; // 소스 디렉토리, SBOM 파일, 바이너리/펌웨어 파일, 또는 이미지 참조
  category?: "source" | "dependency" | "image" | "firmware" | "reachability" | "aibom"; // 파일 라이선스(source) 모드 분기 등에 쓴다
  axes?: Axis[]; // fixture 가 한정한 평가 항목. 도달성 fixture 에서 호출 분석을 켜는 데 쓴다
}

export interface AdapterCtx {
  rawDir: string; // 원시 출력을 저장할 디렉토리(투명성 공개용)
}

export interface Adapter {
  tool: string;
  grade: Grade; // 1 자동재현, 2 인증, 3 벤더제출
  produces: Axis[]; // 이 도구가 채점에 기여하는 평가 항목
  // 특정 fixture 에서만 의미가 있는 전문 도구(예: 파일 단위 라이선스). true 면 fixture 가
  // tools 로 명시해 부른 경우에만 실행한다(매니페스트 fixture 에 끼어 0점으로 오염시키지 않도록).
  optIn?: boolean;
  // 재현 가능(grade 1)이지만 우리 측정 결과를 공개하지 않는 도구(예: 자체 보고 트랙 대기).
  // true 면 results/public 과 공개 리더보드에서 제외하고 results/private(내부)에만 남긴다.
  // 벤더가 vendor-submission 절차로 자기 결과를 제출하면 grade 3(자체 보고)으로 별도 공개한다.
  private?: boolean;
  supports(kind: InputKind): boolean;
  available(): Promise<boolean>; // 실행 가능한지(설치/인증 여부)
  run(input: FixtureInput, ctx: AdapterCtx): Promise<ToolOutput>;
  // 도구 실행 없이 보존된 원시 출력(raw)만으로 ToolOutput 을 복원한다(재채점용).
  // run 이 saveRaw 로 저장한 형식을 그대로 입력으로 받는다. durationMs/rawPath/toolVersion 등
  // 실행 관련 필드는 채우지 않으며(기본값), 호출부가 보존된 값으로 덧붙인다.
  parseRaw(rawContent: string, fixture: string): ToolOutput;
}
