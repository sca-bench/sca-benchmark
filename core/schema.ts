// 공통 스키마 — 모든 도구 출력과 정답 데이터를 이 모델로 정규화해 비교한다.

export type Scope = "direct" | "transitive" | "unknown";

/** 재현성 등급: 1=재현 가능(오픈소스, CI 재현), 2=라이선스 보유자 실행(비공개), 3=벤더 제출. */
export type Grade = 1 | 2 | 3;

export interface NormalizedComponent {
  purl: string; // 정규화된 purl (pkg:type/namespace/name@version)
  name: string;
  version: string;
  licenses: string[]; // 정규화된 SPDX 식별자 또는 표현식
  // 별칭 정규화 전의 표기. 정규화가 값을 바꿨을 때만 있다. "BSD" 를 BSD-3-Clause 로 바꾸는 것처럼 도구가 적지 않은 내용을
  // 더하는 별칭이 있어, 라이선스 구분 강화 규칙(core/scoring-rules.ts)은 이 표기를 본다.
  licensesRaw?: string[];
  scope: Scope;
  // 도구가 CycloneDX scope: optional(런타임에 필요 없음)로 표시했는가. 배포물에 실제로 들어가는 구성요소에
  // 이 표시가 붙으면 그것을 거르는 소비자(라이선스 고지, 취약점 게이트)가 실제 의존성을 놓친다.
  optional?: boolean;
}

export interface NormalizedVuln {
  cve: string; // CVE-YYYY-NNNN 또는 GHSA-... 등 상위 식별자
  affectedPurl?: string;
  // 도구가 취약점에 붙인 패키지 전부(bom-ref 는 컴포넌트의 purl 로 푼 값). affectedPurl(첫 번째 참조 그대로)과 다를 때만 있다.
  // 패키지 대조 규칙(vulnPackage)이 본다.
  affectedPurls?: string[];
  fixedVersion?: string;
  severity?: string;
  // 도달성 판정. false 면 도구가 "보고는 하되 호출되지 않는다"고 표시한 것. 없으면 판정 없음(보고 = 영향 있음으로 본다).
  reachable?: boolean;
}

/** 도구가 낸 AI 모델 구성요소(CycloneDX type machine-learning-model). */
export interface NormalizedModel {
  name: string;
  format?: string; // 정규화된 형식 이름(gguf, safetensors, onnx, pickle, pytorch)
  dangerous?: boolean; // 로드할 때 코드가 실행되는 위험 직렬화로 표시했는가
}

/** 도구가 보고한 실패나 경고 한 건. */
export interface ToolIssue {
  severity: "error" | "warning";
  source: string; // 어디에서 읽었는가(analyzer, analysisException, stderr, exit, format 등)
  message: string;
  // 원시 출력에서 읽은 항목. 재채점 때 parseRaw 가 다시 만들므로 이전 결과에서 가져오지 않는다.
  fromRaw?: true;
  omitted?: number; // 개수 제한으로 생략한 건수를 적는 요약 항목
}

/**
 * 실행 진단 기록. 채점 입력이 아니며 점수에 영향을 주지 않는다. exitCode, signal, timedOut, stderrTail 은
 * 원시 출력에 없어 run 에서만 채우고, 재채점은 이전 결과의 값을 보존한다.
 */
export interface Diagnostics {
  exitCode?: number; // 0 이 아닐 때만
  signal?: string;
  timedOut?: boolean;
  stderrTail?: string;
  toolIssues?: ToolIssue[];
  partial?: boolean; // ERROR 이슈가 있어 결과가 일부일 수 있다
  // 실행 진단이 나온 실행의 원시 출력 해시. 재채점은 raw 가 같을 때만 실행 진단을 보존한다.
  rawSha256?: string;
}

/** 한 도구가 한 fixture를 스캔한 정규화 결과. */
export interface ToolOutput {
  tool: string;
  toolVersion: string;
  fixture: string;
  axis: Axis; // 이 실행이 겨냥한 평가 항목(생성/매칭/라이선스 등 의미부여는 채점에서)
  grade: Grade;
  components: NormalizedComponent[];
  vulnerabilities: NormalizedVuln[];
  models?: NormalizedModel[];
  durationMs: number;
  rawPath?: string; // 원시 출력 파일 경로(투명성 공개용)
  error?: string;
  // 오류 전문(요약 error 는 표시용으로 짧게 자른다). 러너가 원시 출력 옆 <fixture>__<tool>.error.log 로 남기고
  // 점수나 outputs.json 에는 넣지 않는다. 원인을 나중에 확인하기 위한 것이다.
  errorDetail?: string;
  // 실행 프로필(SCAB_PROFILE, default 또는 recommended). 러너가 채운다. 두 프로필의 결과를 섞지 않기 위한 표시.
  profile?: "default" | "recommended";
  // 결과에 영향을 주는 실행 조건(켠 권장 설정, 호스트 툴체인 유무 등). 값은 사람이 읽는 짧은 문자열.
  settings?: Record<string, string>;
  // 실행 진단(도구가 보고한 실패). 러너는 outputs.json 이 아니라 옆의 diagnostics.json 에 남긴다.
  diagnostics?: Diagnostics;
}

export type Axis =
  | "component"
  | "license"
  | "vulnerability"
  | "binary-firmware"
  | "sbom-ingest"
  | "aibom"
  | "reachability";

/**
 * 원격 소스 입력(실제 애플리케이션 fixture). 이미지 fixture 가 ref 를 sha256 해시로 고정하듯 커밋과 압축 파일
 * 해시로 고정한다. 러너가 GitHub 의 커밋 압축 파일(tar.gz)을 받아 해시를 대조하고 풀어 도구에 넘긴다.
 */
export interface GitSource {
  url: string; // https://github.com/<owner>/<repo>
  commit: string; // 40자리 커밋 해시(태그나 브랜치 이름은 움직이므로 쓰지 않는다)
  archiveSha256: string; // codeload.github.com/<owner>/<repo>/tar.gz/<commit> 의 sha256
  subdir?: string; // 저장소 안에서 스캔할 하위 디렉토리(모노레포의 애플리케이션 경로). 없으면 저장소 루트
  // Software Heritage 식별자(SWHID). GitHub 저장소가 사라져도 같은 소스를 받을 수 있게 고정 커밋의 보관 상태를 적는다.
  // rev 는 swh:1:rev:<커밋 해시>(git 커밋 해시와 같은 값), dir 은 그 커밋의 최상위 트리(swh:1:dir:<git 트리 해시>).
  // archived 는 checked 날짜에 Software Heritage API 로 그 커밋이 보관돼 있었는가. 채점에는 영향이 없다.
  swh?: { rev: string; dir: string; archived: boolean; checked: string };
}

/** 정답 데이터(실제 빌드 결과에서 도출). expected/<fixture>.json */
export interface Expected {
  fixture: string;
  // ref: 저장소 안 입력 경로(fixtures/<name>) 또는 이미지 참조. git 이 있으면 입력은 저장소 밖에서 받은
  // 고정 커밋의 소스이고, ref 의 디렉토리에는 출처와 라이선스를 적은 README 만 둔다.
  input: { kind: "source" | "sbom" | "binary" | "firmware" | "image"; ref: string; git?: GitSource };
  dbSnapshot?: string; // 취약점 정답 기준 DB 스냅샷 날짜(YYYY-MM-DD)
  // 취약점 정답이 이 fixture 의 적용 CVE 전부를 담는가. false 면 precision 은 의미 없어 recall 만 채점한다.
  vulnComplete?: boolean;
  // 컴포넌트 정답이 전이 의존성까지 전부 담는가. false(예: 직접 의존성만)면 전이를 찾는 도구가
  // 과탐으로 불리해지므로 precision 대신 recall 만 채점한다.
  componentsComplete?: boolean;
  // 이 fixture 에 적용할 도구를 한정한다(예: 파일 단위 라이선스 fixture 는 scancode 등 특정 도구만).
  // 없으면 모든 도구가 적용된다.
  tools?: string[];
  // 이 fixture 에서 채점할 평가 항목을 한정한다(예: 라이선스 검출 fixture 는 license 만).
  axes?: Axis[];
  // holdout 전용: 이 비공개 검증 fixture(holdout) 가 대응하는 공개 fixture 이름. 과적합 대조를 같은 유형의
  // 쌍끼리 하기 위한 것(전체 평균 비교는 표본 구성 차이가 신호로 오검출된다).
  counterpart?: string;
  // 리더보드 종합 분류. 미지정 시 site 가 kind/axes/tools 로 추론(하위호환).
  category?: "source" | "dependency" | "image" | "firmware" | "reachability" | "aibom";
  // 소스 fixture 정답이 기준으로 삼는 빌드 타깃(예: "linux/amd64"). 정답은 이 타깃의 실제 빌드
  // 결과(실제 링크·설치되는 컴포넌트)다. 조건부 미링크(플랫폼 전용 전이 등)는 정답에서 제외한다.
  buildTarget?: string;
  // 스캔 대상 프로젝트 자기 자신의 purl(도구가 루트 모듈을 컴포넌트로 내는 경우가 있다 —
  // trivy 의 go 모듈, syft 의 npm 루트 등). 자기 자신은 제3자 컴포넌트가 아니므로 매칭에서
  // 제외한다(TP 도 FP 도 아님). 버전은 무시하고 이름 단위로 거른다.
  rootPurls?: string[];
  // 자주 나오는 과탐(FP)/미탐(FN)의 근거(정답 작성 시 기록). id 는 컴포넌트 purl(버전 무시 매칭)
  // 또는 취약점 식별자. axis 를 주면 그 평가 항목의 항목에만 적용된다(같은 purl 이라도 컴포넌트 미탐과
  // 라이선스 미탐은 원인이 다르다). 채점에는 영향이 없고, 리더보드 드릴다운이 항목 옆에
  // "왜 정답에서 제외됐는가"(과탐), "왜 놓쳤다고 보는가"(미탐)를 보여주는 데 쓴다.
  fpReasons?: { id: string; reason: string; axis?: Axis }[];
  fnReasons?: { id: string; reason: string; axis?: Axis }[];
  // 정의된 음성(negative): 입력에 선언되거나 해석되지만 배포물에는 없어 도구가 내면 안 되는 컴포넌트의 purl.
  // fpReasons 의 컴포넌트 항목 중 정답 컴포넌트와 이름이 겹치지 않는 것만 담는다(docs/methodology.md 의 규칙).
  // 매칭은 이름 단위(버전 무시)다. 있으면 컴포넌트 평가 항목에 fpr(음성 중 보고한 비율)과 youden(재현율 - fpr)을
  // 덧붙인다. precision, recall, f1 은 바꾸지 않는다.
  negatives?: string[];
  components: { purl: string; version: string; licenses: string[]; scope: Scope }[];
  // aliases: 같은 취약점의 다른 식별자(GHSA 등, 정답 작성 시 기록). 도구가 별칭으로 보고해도
  // 같은 취약점을 찾은 것이므로 TP 로 인정한다(식별자 체계 차이를 이중 벌점하지 않는다).
  // reachability: 도달성 정답. affected 는 취약 코드가 실제로 호출되는 것, not_affected 는 취약 패키지는
  // 들어 있지만 취약 함수가 호출되지 않거나(소스) 취약 패키지가 바이너리에 링크되지 않은 것(바이너리).
  // VEX 의 status 와 같은 이름을 쓴다. 하나라도 있으면 reachability 평가 항목을 채점한다.
  vulnerabilities: { cve: string; affectedPurl: string; fixedVersion?: string; aliases?: string[]; reachability?: "affected" | "not_affected" }[];
  // AI 모델 파일 정답(aibom 평가 항목). 파일마다 형식과, 로드할 때 코드가 실행되는가(dangerous)를 둔다.
  // names: 도구가 모델 이름으로 쓸 수 있는 값(파일 이름에서 확장자를 뺀 것, 메타데이터의 모델 이름).
  models?: { file: string; names: string[]; format: string; dangerous: boolean }[];
  notes?: string;
  // 아래 넷은 fixture 수용 기준(docs/fixture-quality-plan.md)의 기록이다. 채점에는 영향이 없다.
  // purpose: 이 fixture 가 드러내려는 도구 차이(한 문장).
  purpose?: string;
  // lockfile: 입력에 lockfile 을 두는가. "absent" 면 테스트가 lockfile 과 설치 산출물의 혼입을 막는다.
  // "n/a" 는 lockfile 개념이 없는 입력(이미지, 바이너리, 파일 단위 라이선스 등).
  lockfile?: "present" | "absent" | "n/a";
  // derivation: 정답을 만든 방법. script 는 저장소 기준 재도출 스크립트 경로(truth/<fixture>/ 아래).
  derivation?: { method: string; environment?: string; script?: string; date: string };
  // review: 작성자가 아닌 검토. method 가 independent-agent 면 초안을 보지 않은 에이전트가 정답을 따로
  // 도출해 대조하고, 어긋난 항목을 별도 에이전트가 근거로 판정한 것이다.
  review?: { method: "human" | "independent-agent"; by: string; date: string; notes?: string };
}

/** 한 (도구, fixture, 평가 항목) 채점 결과. */
export interface Score {
  tool: string;
  toolVersion: string;
  fixture: string;
  axis: Axis;
  grade: Grade;
  metrics: Record<string, number>; // precision, recall, f1, licenseMatchRate 등
  detail: {
    truePositives: string[];
    falsePositives: string[];
    falseNegatives: string[];
    // 컴포넌트 평가 항목: 정답(배포물)에 있는데 도구가 scope: optional 로 표시한 구성요소(정답 purl).
    scopeMislabeled?: string[];
  };
}
