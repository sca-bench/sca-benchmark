// 리더보드 정적 사이트 생성 — results/{scores,outputs}.json + expected/*.json 에서 여러 html 을 만든다.
// 데이터(JSON)가 단일 진실원이고 사이트는 그걸 표로 그릴 뿐이다(사람이 점수를 손대지 못하게).
// 멀티페이지: index.html(카테고리별 종합 리더보드) + analysis.html(도구 동작·원인 설명) + tools.html(도구별 모아 보기).
// 언어: 영어가 기본(<out>/*.html)이고 한국어판을 <out>/ko/*.html 에 함께 만든다. 각 페이지에 언어 전환 링크를 둔다.
import type { QualityRow } from "./quality.js";
import { META_FIELDS, COMPONENT_FIELDS } from "../core/quality.js";
import { readFile, writeFile, mkdir, readdir, rm, stat, cp } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Diagnostics, Score, Grade, Axis, Expected } from "../core/schema.js";
import { componentKey, normalizeVulnId } from "../core/normalize.js";
import { expectedAxes } from "../core/score.js";
import { OSS_ADAPTERS, loadAdapters } from "./registry.js";
import { isUnsupportedInputError } from "./rescore.js";
import { withPrivateTools } from "./expected-overlay.js";
import { validateExpected } from "../core/validate.js";
import { logger } from "../core/log.js";
import { runProfile, resultsDirName } from "../adapters/profile.js";
import type { PartialRun } from "./run-info.js";
import { attachDiagnostics, readDiagnostics, sortScores, sortOutputs } from "./rescore.js";
import { gateBlockReason, type GateReport } from "./gate.js";
import { CATEGORY_NOTE_EN, FIXTURE_DESC_EN, TOOL_TRAITS_EN, GUIDE_EN, TEXT_EN } from "./site-en.js";
import { activeSubmissions, isSubmissionKey, submissionKey, vulnDbOffsets, MANIFEST_FILE, type SubmissionManifest } from "./submission.js";

// 렌더링 언어. buildSite 가 언어마다 바꿔 가며 같은 데이터로 두 판을 만든다.
export type Lang = "en" | "ko";
let LANG: Lang = "en";
/** 현재 언어의 문구를 고른다(영어, 한국어 순). */
const L = (en: string, ko: string): string => (LANG === "ko" ? ko : en);
/** 사이트 루트(배포 묶음의 raw/, expected/ 가 있는 곳)까지의 상대 경로. 한국어판은 ko/ 아래에 있다. */
const up = (): string => (LANG === "ko" ? "../" : "");

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SITE_DIR = path.join(ROOT, "site");
const EXPECTED_DIR = path.join(ROOT, "expected");
// 공개 사이트는 results/public(OSS, 재현 가능)만 읽는다. 로컬에서 비공개 오버레이까지 포함한 전체를 보려면 --private.
// 실행 프로필(SCAB_PROFILE)이 default 가 아니면 그 프로필의 결과 디렉토리를 읽고, 공개판도 site/ 대신
// results/public-<프로필>/site 에 만든다(공개 리더보드인 site/ 는 default 프로필 결과만 담는다).
const PROFILE = runProfile();
const PUBLIC_RESULTS = path.join(ROOT, "results", resultsDirName("public", PROFILE));
const PRIVATE_RESULTS = path.join(ROOT, "results", resultsDirName("private", PROFILE));
const PUBLIC_SITE_DIR = PROFILE === "default" ? SITE_DIR : path.join(PUBLIC_RESULTS, "site");
// 공개 저장소 주소(fixture 입력 원본, 문서, 이슈 링크의 base).
const REPO_URL = "https://github.com/sca-bench/sca-benchmark";
/** 공개 저장소 문서 링크. 한국어판은 같은 문서의 한국어본(*.ko.md)으로 잇는다. */
const docHref = (file: string): string => `${REPO_URL}/blob/main/${LANG === "ko" ? file.replace(/\.md$/, ".ko.md") : file}`;
/** README 의 실행 절. */
const runHref = (): string => (LANG === "ko" ? `${REPO_URL}/blob/main/README.ko.md#실행` : `${REPO_URL}#running`);

// 배포 모드(site --deploy): 외부 정적 사이트에 공개 리더보드를 올릴 때 쓴다. 원시 출력과 정답은 페이지 옆
// (raw/, expected/)에 함께 올려 상대 경로로 잇는다(계정 경로를 지운 사본). 문서와 입력 원본은 공개 저장소로 잇는다.
export interface DeployOptions { home: string; homeLabel: string; homeKo?: string; homeLabelKo?: string }
let DEPLOY: DeployOptions | null = null;
const rawHref = (name: string): string => DEPLOY ? `${up()}raw/${encodeURIComponent(name)}` : `${REPO_URL}/blob/main/results/public/raw/${encodeURIComponent(name)}`;
// 사이트 안의 사본(상대 경로)은 같은 탭, 저장소 링크는 새 탭으로 연다.
const repoLinkAttrs = (href: string): string => href.startsWith("http") ? `href="${href}" target="_blank" rel="noopener"` : `href="${href}"`;

export interface OutputRow {
  tool: string;
  toolVersion: string;
  fixture: string;
  grade: Grade;
  durationMs: number;
  error?: string;
  errorPersistent?: boolean;
  components?: number;
  direct?: number;
  transitive?: number;
  unknownScope?: number;
  vulnerabilities?: number;
  // diagnostics.json 에서 붙인다. partialResult 가 참인 칸은 검증 대상 표에 표시한다.
  diagnostics?: Diagnostics;
}

/** 도구가 실패를 보고해 결과가 일부일 수 있는 칸인가(화면 표시용 데이터). */
export function partialResult(tool: string, fixture: string, outputs: OutputRow[]): boolean {
  return outputs.some((o) => o.tool === tool && o.fixture === fixture && o.diagnostics !== undefined
    && (o.diagnostics.partial === true || (o.diagnostics.toolIssues ?? []).some((i) => i.severity === "error")));
}

// ── 카테고리 모델 ───────────────────────────────────────────────
export type CatKey = "source" | "dependency" | "image" | "firmware" | "reachability" | "aibom";
// den: 이 열이 그 fixture 에서 몇 개의 정답을 대상으로 하는지. 카테고리 표는 fixture 를 합치느라
// 퍼센트를 쓸 수밖에 없어, 그 퍼센트가 몇 개에서 나왔는지를 함께 보이려고 센다.
// micro: 마이크로 평균을 낼 수 있는 열이면 그 방식(f1: 합산 개수로 F1, recall: 합산 재현율, match: 합산 일치율).
export interface GlanceCol { axis: Axis; h: string; get: (m: Record<string, number>) => number | undefined; den: (e: Expected) => number; micro?: "f1" | "recall" | "match" }
// 카테고리 표에는 종합(열 평균) 열을 두지 않는다. 의존성은 도구마다 값이 있는 열이 1~4개로 달라(생성 도구는 취약점 열이
// 없고 매칭 도구는 라이선스 열이 없다) 열 평균이 도구 사이에 비교되지 않는다. 도달성과 AI 모델 파일은 성질이 다른 열을
// 평균하게 되고, 열이 하나인 카테고리는 종합이 그 열과 같아 없애도 잃는 정보가 없다. 표는 첫 열(대표 지표)로 정렬하고
// 표 위에 정렬 기준을 적는다.
export interface Category { key: CatKey; label: string; cols: GlanceCol[]; showFound: boolean }

const nComp = (e: Expected): number => e.components.length;
const nLic = (e: Expected): number => e.components.filter((c) => (c.licenses ?? []).length > 0).length;
const nVuln = (e: Expected): number => e.vulnerabilities.length;
const nFixable = (e: Expected): number => e.vulnerabilities.filter((v) => v.fixedVersion).length;

export const COL_COMP: GlanceCol = { axis: "component", get h() { return L("Components", "컴포넌트"); }, get: (m) => m.f1 ?? m.recall, den: nComp, micro: "f1" };
export const COL_LIC: GlanceCol = { axis: "license", get h() { return L("Licenses", "라이선스"); }, get: (m) => m.licenseMatchRate, den: nLic, micro: "match" };
export const COL_VULN: GlanceCol = { axis: "vulnerability", get h() { return L("Vulnerabilities", "취약점"); }, get: (m) => m.recall, den: nVuln, micro: "recall" };
const COL_REM: GlanceCol = { axis: "vulnerability", get h() { return L("Remediation", "대응"); }, get: (m) => m.remediationRate, den: nFixable };
// score.ts 는 binary-firmware produces 도 axis "component" 로 Score 를 낸다(scoreComponents). 그래서 펌웨어 표도 "component" 평가 항목을 본다.
// 도달성: 실제로 호출되는 취약점을 숨기지 않았는가(안전), 호출되지 않는 취약점을 걸렀는가(노이즈 감소).
const nAffected = (e: Expected): number => e.vulnerabilities.filter((v) => v.reachability === "affected").length;
const nNotAffected = (e: Expected): number => e.vulnerabilities.filter((v) => v.reachability === "not_affected").length;
export const COL_REACH_KEPT: GlanceCol = { axis: "reachability", get h() { return L("Called vulns kept", "호출 취약점 유지"); }, get: (m) => m.affectedKept, den: nAffected };
export const COL_REACH_FILTER: GlanceCol = { axis: "reachability", get h() { return L("Uncalled vulns filtered", "미호출 취약점 거름"); }, get: (m) => m.notAffectedFiltered, den: nNotAffected };
// AI 모델 파일: 모델을 찾았는가, 형식을 맞혔는가, 위험 직렬화를 표시했는가.
const nModels = (e: Expected): number => (e.models ?? []).length;
const nDangerous = (e: Expected): number => (e.models ?? []).filter((m) => m.dangerous).length;
const COL_AI_FOUND: GlanceCol = { axis: "aibom", get h() { return L("Models found", "모델 검출"); }, get: (m) => m.modelRecall, den: nModels };
const COL_AI_FORMAT: GlanceCol = { axis: "aibom", get h() { return L("Format identified", "형식 식별"); }, get: (m) => m.formatAccuracy, den: nModels };
const COL_AI_DANGER: GlanceCol = { axis: "aibom", get h() { return L("Dangerous serialization flagged", "위험 직렬화 탐지"); }, get: (m) => m.dangerousRecall, den: nDangerous };
const COL_COMP_BF: GlanceCol = { axis: "component", get h() { return L("Components", "컴포넌트"); }, get: (m) => m.f1 ?? m.recall, den: nComp, micro: "f1" };

export const CATEGORIES: Category[] = [
  { key: "dependency", get label() { return L("Dependencies", "의존성"); }, cols: [COL_COMP, COL_LIC, COL_VULN, COL_REM], showFound: true },
  { key: "image", get label() { return L("Container images", "컨테이너 이미지"); }, cols: [COL_COMP], showFound: true },
  { key: "firmware", get label() { return L("Binaries and firmware", "바이너리와 펌웨어"); }, cols: [COL_COMP_BF], showFound: true },
  { key: "source", get label() { return L("File licenses (source code)", "파일 라이선스 (소스코드)"); }, cols: [COL_LIC], showFound: false },
  { key: "reachability", get label() { return L("Reachability (VEX verdicts)", "도달성 (VEX 판정)"); }, cols: [COL_REACH_KEPT, COL_REACH_FILTER], showFound: false },
  { key: "aibom", get label() { return L("AI model files (AIBOM)", "AI 모델 파일 (AIBOM)"); }, cols: [COL_AI_FOUND, COL_AI_FORMAT, COL_AI_DANGER], showFound: false },
];

/** 카테고리 표 위에 적는 정렬 기준과 종합 열이 없는 이유. */
function sortNote(cat: Category): string {
  const by = cat.cols[0]!.h;
  if (cat.cols.length === 1) return L(`Rows are sorted by ${by}; tools with the same value are listed by name, which is not a ranking. The category has one metric column, so there is no overall column.`, `행은 ${by} 순이고, 값이 같은 도구는 이름순이며 순위가 아니다. 지표 열이 하나라 종합 열은 두지 않는다.`);
  const why = cat.key === "dependency"
    ? L("tools have values in different numbers of columns (a generator has no vulnerability column, a matcher has no license column), so an average of the columns would not be comparable between tools", "도구마다 값이 있는 열의 수가 달라(생성 도구는 취약점 열이 없고 매칭 도구는 라이선스 열이 없다) 열 평균이 도구 사이에 비교되지 않기 때문이다")
    : L("the columns measure different things, and an average would hide the trade-off between them", "열마다 재는 성질이 달라 평균하면 열 사이의 차이가 가려지기 때문이다");
  return L(`Rows are sorted by ${by}; click a column header to sort by another column. Tools with the same value are listed by name, which is not a ranking. There is no overall column: ${why}. Read each column's ranking on its own.`,
    `행은 ${by} 순이고, 열 머리글을 누르면 그 열로 다시 정렬한다. 값이 같은 도구는 이름순이며 순위가 아니다. 종합 열은 두지 않는다. ${why}. 순위는 열마다 따로 읽는다.`);
}

// 라벨 붙인 항목형(개조식) 표시 — 카테고리, fixture, 분석 항목이 모두 같은 골격을 쓴다.
// 라벨을 고정하면 항목이 많아도 같은 자리에서 같은 종류의 정보를 읽게 된다.
type Spec = [string, string][];
const specList = (items: Spec, cls = "spec"): string =>
  `<dl class="${cls}">${items.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>`;

// 카테고리별 맥락 — 랭킹 표 위에 둔다. 무엇을 재고, 무엇이 도구를 가르고, 결과가 어떻게 갈리는지.
// 입력 유형별 참조(입력 관점)와 겹치지 않게 카테고리 관점으로 쓴다.
const CATEGORY_NOTE: Record<CatKey, Spec> = {
  source: [
    ["대상", "패키지 목록 파일이 없는 순수 소스"],
    ["변별", "파일 안에 적힌 라이선스를 읽는 능력"],
    ["결과", "scancode, bomlens 만 검출. 패키지를 읽는 도구는 0"],
  ],
  dependency: [
    ["대상", "언어별 의존성 선언과 lockfile"],
    ["변별", "lockfile 유무와 생태계별 해석 능력"],
    ["결과", "빌드를 해석하는 도구가 실제 배포 결과에 가깝다. 선언을 모두 담는 도구는 정밀도가 낮다"],
  ],
  image: [
    ["대상", "이미지에 설치된 OS 패키지와 그 취약점"],
    ["변별", "배포판 보안 데이터베이스로 백포트를 반영하는지"],
    ["결과", "상위 버전 범위로만 대조하는 도구는 이미 고쳐진 취약점까지 보고"],
  ],
  firmware: [
    ["대상", "소스 없는 바이너리와 펌웨어"],
    ["변별", "파일 식별, Go 빌드 정보 읽기, 펌웨어 풀기"],
    ["결과", "세 능력의 보유 여부로 갈린다"],
  ],
  aibom: [
    ["대상", "형식이 다른 AI 모델 파일 6종(GGUF, safetensors, ONNX, pickle, PyTorch). 그중 둘은 로드할 때 코드가 실행되는 위험 직렬화"],
    ["변별", "모델을 구성요소로 찾는지, 형식을 맞히는지, 위험 직렬화를 일반 pickle 과 구분해 표시하는지"],
    ["근거", "G7 AI SBOM 최소 요소의 모델 클러스터(이름, 형식)와 보안 속성 클러스터"],
  ],
  reachability: [
    ["대상", "취약한 버전의 Go 모듈을 쓰되, 취약한 함수를 호출하는 프로그램과 호출하지 않는 프로그램. 소스와 빌드한 바이너리 두 형태"],
    ["변별", "실제로 호출되는 취약점은 남기고, 호출되지 않거나 링크되지 않은 취약점은 거르는지(VEX 의 not_affected 판정)"],
    ["읽는 법", "호출 취약점 유지가 100% 미만이면 실제 위험을 숨긴 것이라 노이즈 감소보다 먼저 본다. 판정 기능이 없는 도구는 유지 100%, 거름 0% 로 나온다"],
  ],
};

// fixture 별 설명 — 각 fixture 블록 제목 아래에 둔다. 입력이 무엇이고(생태계, 빌드 시스템,
// lockfile 유무), 정답을 무엇으로 잡았고, 무엇이 도구를 가르는지. 새 fixture 를 추가하면 여기에도 적는다.
export const FIXTURE_DESC: Record<string, Spec> = {
  "rust-cargo": [
    ["입력", "Rust 바이너리 프로젝트. Cargo.toml 에 의존성 선언, 버전을 고정한 Cargo.lock 은 일부러 뺐다"],
    ["정답", "crate 이름으로 매칭. Cargo.toml 의 semver 범위라 실제 버전은 드리프트한다"],
    ["변별", "Cargo.lock 이 없어도 crate 를 잡는지. syft 는 검출 0"],
  ],
  "cpp-conan": [
    ["입력", "C/C++ 프로젝트. Conan 2 conanfile.txt 에 라이브러리 3개와 빌드 도구(ninja), lockfile 없음, 정적 링크"],
    ["정답", "실행 파일에 실제로 링크된 라이브러리 4개(전이 zlib 은 범위로 정해져 이름으로 매칭). 빌드 도구는 제외"],
    ["변별", "C/C++ 패키지 관리자 입력을 읽는지, 전이 의존성을 찾는지, 빌드 도구를 빼는지"],
  ],
  "go-mod": [
    ["입력", "Go 프로젝트. go.mod 와 go.sum 에 버전까지 고정"],
    ["정답", "빌드 타깃 linux/amd64 에 실제 링크되는 것"],
    ["변별", "선언 전체를 내는지, 실제 링크만 내는지"],
  ],
  "go-midsize": [
    ["입력", "실제 Go 프로그램(glow v3.1.0) 소스. go.mod 와 go.sum 에 버전까지 고정"],
    ["정답", "빌드 타깃 linux/amd64 의 실행 파일에 코드가 남는 모듈 64개"],
    ["변별", "규모가 있을 때 빠짐없이 찾는지, go.sum 에만 있는 windows 전용, 테스트 의존성을 빼는지"],
  ],
  "app-caddy": [
    ["입력", "실제 애플리케이션 Caddy v2.11.9 소스(원격 소스, 커밋과 압축 파일 sha256 으로 고정). go.mod 와 go.sum 은 원 저장소 그대로"],
    ["정답", "빌드 타깃 linux/amd64 의 ./cmd/caddy 실행 파일에 코드가 남은 모듈 155개"],
    ["변별", "실제 애플리케이션 규모에서 빠짐없이 찾는지, 테스트, 개발 도구, windows 전용 모듈과 링커가 지운 모듈을 빼는지, 복합 라이선스를 모두 내는지"],
  ],
  "app-saleor": [
    ["입력", "실제 애플리케이션 Saleor 3.23.54 소스(원격 소스, 커밋과 압축 파일 sha256 으로 고정). pyproject.toml 과 uv.lock 은 원 저장소 그대로"],
    ["정답", "빌드 타깃 linux/amd64, Python 3.12 에서 uv.lock 으로 운영 설치(--no-dev)한 배포판 151개"],
    ["변별", "실제 애플리케이션 규모에서 uv.lock 의 개발 그룹 83개, windows 전용 항목, 릴리스 도구용 npm lockfile 을 빼는지, 비표준 라이선스 메타데이터를 SPDX 로 내는지"],
  ],
  "app-bat": [
    ["입력", "실제 애플리케이션 bat v0.27.0 소스(원격 소스, 커밋과 압축 파일 sha256 으로 고정). Cargo.toml 과 Cargo.lock 은 원 저장소 그대로"],
    ["정답", "빌드 타깃 linux/amd64 의 release 실행 파일에 코드가 남는 crate 142개"],
    ["변별", "실제 애플리케이션 규모에서 빠짐없이 찾는지, Cargo.lock 에만 있고 실행 파일에 들어가지 않는 crate(개발, 빌드 의존성, 다른 플랫폼 전용 등)를 빼는지"],
  ],
  "app-bookstack": [
    ["입력", "실제 애플리케이션 BookStack v26.12 소스(원격 소스, 커밋과 압축 파일 sha256 으로 고정). composer.lock, package-lock.json 과 빌드해 커밋한 public/dist 는 원 저장소 그대로"],
    ["정답", "운영 배포물의 제3자 코드 165개(Composer 패키지, 커밋된 JavaScript 묶음에 들어간 npm 패키지, 복사해 포함한 JavaScript)"],
    ["변별", "개발 의존성을 빼는지, 커밋된 묶음과 복사해 포함한 코드를 찾는지"],
  ],
  "go-vuln-subpackage": [
    ["입력", "Go 소스. github.com/jackc/pgx/v5 v5.5.1 의 하위 패키지 pgconn 만 import"],
    ["정답", "링크되는 모듈 5개와 적용 권고 5건 전부(그중 1건은 CVE 별칭이 없는 GHSA)"],
    ["변별", "CVE 가 없는 권고를 식별자로 잇는지, 같은 모듈의 하위 패키지별 권고를 구분하는지"],
  ],
  "gradle-samename-subproject": [
    ["입력", "Gradle 프로젝트, lockfile 없음. 루트와 하위 프로젝트의 이름, group, version 이 같고 의존성은 하위 프로젝트에만 선언"],
    ["정답", "하위 프로젝트의 runtimeClasspath(guava 와 전이 5개)"],
    ["변별", "하위 프로젝트의 의존성을 빠뜨리지 않는지"],
  ],
  "gradle-distinct-subproject": [
    ["입력", "gradle-samename-subproject 와 같고 루트 프로젝트 이름만 다르다"],
    ["정답", "gradle-samename-subproject 와 같다"],
    ["변별", "두 검증 대상의 차이가 이름이 같다는 조건의 영향이다"],
  ],
  "gradle-toolchain25": [
    ["입력", "Gradle 프로젝트, lockfile 없음. Java 25 툴체인을 선언"],
    ["정답", "JDK 25 로 해석한 runtimeClasspath"],
    ["변별", "실행 환경에 툴체인 JDK 가 없어 해석이 실패하는지, 직접 의존성만 내는지"],
  ],
  "gradle-wrapper-legacy": [
    ["입력", "Gradle 6.9.4 wrapper 프로젝트, lockfile 과 툴체인 선언 없음"],
    ["정답", "JDK 11 로 해석한 runtimeClasspath"],
    ["변별", "wrapper 버전에 맞는 JDK 를 골라 해석하는지(JDK 17 이상에서는 빌드 스크립트 컴파일이 실패)"],
  ],
  "maven-duplicate-dependency": [
    ["입력", "Maven 프로젝트. 같은 test 의존성(junit)을 두 번 선언한 POM"],
    ["정답", "Maven 3.9.16 이 해석한 runtime 의존성(guava 와 전이 5개)"],
    ["변별", "해석에 실패해 POM 에 적힌 직접 의존성만 내지 않는지"],
  ],
  "maven-scope-mix": [
    ["입력", "Maven war 프로젝트. compile, optional, provided, system, test 를 섞어 선언"],
    ["정답", "war 의 WEB-INF/lib 에 들어간 JAR 5개"],
    ["변별", "scope 와 optional 을 배포물 기준으로 구분하는지"],
  ],
  "java-maven": [
    ["입력", "Java Maven 프로젝트"],
    ["정답", "배포물에 들어가는 compile, runtime 범위"],
    ["변별", "pom.xml 을 Maven 으로 해석하고 test, provided 범위를 걸러내는지"],
  ],
  "gradle-lock": [
    ["입력", "Java Gradle 프로젝트. gradle.lockfile 로 간접 의존성까지 버전 고정"],
    ["변별", "고정된 의존성을 정확히 읽는지"],
  ],
  "gradle-nolock": [
    ["입력", "Java Gradle 프로젝트. 버전을 고정한 lockfile 없음"],
    ["변별", "빌드를 해석해 간접 의존성까지 찾는지"],
  ],
  "android-app": [
    ["입력", "Android 앱 소스. Android Gradle Plugin 빌드, lockfile 없음"],
    ["정답", "R8 축소를 켠 release APK 의 실제 구성"],
    ["변별", "빌드에 들어가지 않는 의존성을 걸러내는지"],
  ],
  "android-flavor": [
    ["입력", "Android 앱 소스. 한 코드에서 무료판(free)과 유료판(paid)을 만드는 Gradle product flavor"],
    ["정답", "배포본별 의존성"],
    ["변별", "유료판 전용 라이브러리를 무료판에 섞지 않는지"],
  ],
  "node-lock": [
    ["입력", "Node.js(npm) 프로젝트. package-lock.json 에 버전까지 고정"],
    ["변별", "고정된 의존성을 정확히 읽는지"],
  ],
  "npm-nolock": [
    ["입력", "Node.js(npm) 프로젝트. package.json 만 있고 lockfile 없음"],
    ["변별", "설치를 해석해 간접 의존성까지 찾는지"],
  ],
  "npm-vuln-pinned": [
    ["입력", "Node.js(npm) 프로젝트. 취약한 버전의 lodash 를 고정"],
    ["변별", "취약점을 찾고 고칠 버전을 제시하는지"],
  ],
  "maven-vuln-pinned": [
    ["입력", "Maven 프로젝트. commons-fileupload 1.4, httpclient 4.5.12 를 고정하고 test scope 에 junit 4.12"],
    ["정답", "런타임 컴포넌트 6개와 적용 CVE 5건 전부(전이 commons-io 2건 포함). junit 의 CVE 는 배포물에 없어 과탐"],
    ["변별", "전이 의존성의 취약점을 찾는지, test scope 취약점을 빼는지"],
  ],
  "maven-shaded-dependency": [
    ["입력", "Maven 프로젝트. 직접 의존성은 Netty 를 패키지 이름을 바꿔(relocation) 내장한 grpc-netty-shaded 1.70.0 하나"],
    ["정답", "런타임 컴포넌트 16개와 JAR 안에 내장된 원본 17개(grpc-netty, Netty 4.1.110.Final 모듈, netty-tcnative, Netty 가 다시 내장한 jctools-core), 적용 CVE 39건 전부. 내장 원본은 어떤 POM 에도 선언돼 있지 않다"],
    ["변별", "의존성 JAR 안에 내장된 컴포넌트와 그 취약점을 원래 좌표로 찾는지. 의존성 해석만 하면 컴포넌트 절반, CVE 2건이 최대다"],
  ],
  "npm-vuln-transitive": [
    ["입력", "Node.js(npm) 프로젝트. 취약하지 않은 직접 의존성 3개 아래 전이 의존성에 취약 버전을 고정(같은 이름의 중첩 설치 포함), 개발 의존성에 lodash"],
    ["정답", "운영 컴포넌트 9개와 적용 CVE 전부. 개발 의존성의 CVE 와 철회된 권고는 과탐"],
    ["변별", "전이와 중첩 설치의 취약점을 찾는지, 개발 의존성과 철회 권고를 빼는지"],
  ],
  "py-vuln-pinned": [
    ["입력", "Python 프로젝트. requirements.txt 에 requests 2.31.0, jinja2 3.1.2 와 전이까지 == 로 고정"],
    ["정답", "설치 컴포넌트 7개와 적용 CVE 8건 전부"],
    ["변별", "취약점 과탐과 미탐, 고칠 버전 제시"],
  ],
  "license-metadata-hard": [
    ["입력", "Python 프로젝트. uv.lock 으로 12개 고정. 라이선스 메타데이터가 비었거나 비표준이거나 LICENSE 본문과 다른 패키지"],
    ["정답", "배포물의 LICENSE 본문 기준 라이선스(이중 라이선스, 예외 표현 포함). 라이선스 평가 항목만 채점"],
    ["변별", "메타데이터 문자열을 그대로 옮기는지, 라이선스 파일을 읽어 판정하는지"],
  ],
  "py-pinned": [
    ["입력", "Python 프로젝트. requirements.txt 에 직접 의존성 4개만 버전 고정, 간접 7개는 고정하지 않음"],
    ["정답", "pip 해석 기준 11개. 직접은 버전까지, 간접은 이름으로 매칭한다"],
    ["변별", "직접 선언만 읽는 도구와 간접 의존성까지 해석하는 도구를 가른다"],
  ],
  "py-range": [
    ["입력", "Python 프로젝트. requirements.txt 에 버전 범위(>=)로 선언"],
    ["변별", "범위에서 실제 설치 버전을 정하는지"],
  ],
  "binary-busybox": [
    ["입력", "정적 링크된 ELF 실행 파일(busybox)"],
    ["변별", "소스 없이 실행 파일 안의 오픈소스를 식별하는지"],
  ],
  "binary-go": [
    ["입력", "정적 링크된 Go 실행 파일(CGO_ENABLED=0)"],
    ["정답", "빌드에 실제 포함된 cobra 와 pflag. mousetrap 은 windows 전용이라 제외"],
    ["변별", "바이너리에 새겨진 빌드 정보에서 모듈과 버전을 읽는지"],
  ],
  "maven-uber-jar": [
    ["입력", "Maven 앱을 maven-shade-plugin 으로 합친 uber JAR 하나(relocation 없음). 라이브러리마다 META-INF/maven 의 pom.properties 가 남아 있다"],
    ["정답", "JAR 에 클래스가 들어간 라이브러리 6개(전이 2개 포함)와 적용 CVE 3건 전부. provided, test scope 의존성은 프로젝트 pom.xml 에 선언만 남아 과탐"],
    ["변별", "합쳐진 JAR 안의 라이브러리와 취약점을 찾는지, 선언만 남은 의존성을 빼는지"],
  ],
  "maven-uber-jar-bare": [
    ["입력", "maven-uber-jar 와 같은 JAR 에서 META-INF/maven 과 MANIFEST.MF 만 지운 것. 라이브러리 이름과 버전이 JAR 어디에도 없다"],
    ["정답", "maven-uber-jar 와 같다(클래스 파일 SHA-1 을 Maven Central 원본과 대조해 확인)"],
    ["변별", "메타데이터 없이 클래스 내용으로 라이브러리를 식별하는지. maven-uber-jar 와의 차이가 메타데이터 의존도다"],
  ],
  "maven-shade-relocated": [
    ["입력", "maven-uber-jar 와 같은 앱을 maven-shade-plugin 으로 합치면서 라이브러리 패키지를 scab.shaded 아래로 relocation 한 JAR 하나. META-INF/maven 의 pom.properties 는 남아 있다"],
    ["정답", "maven-uber-jar 와 같다(라이브러리 6개와 적용 CVE 3건). relocation 을 되돌린 클래스의 javap 출력을 Maven Central 원본과 대조해 확인"],
    ["변별", "패키지 이름이 바뀐 라이브러리와 취약점을 찾는지. maven-uber-jar 와의 차이가 relocation 의 영향이다"],
  ],
  "maven-patched-fork": [
    ["입력", "maven-uber-jar 와 같은 앱의 uber JAR 하나. commons-text 1.9 는 CVE-2022-42889 수정을 백포트해 소스에서 다시 빌드한 것이고, 좌표와 버전(1.9), pom.properties 는 Maven Central 판과 같다"],
    ["정답", "maven-uber-jar 와 같은 라이브러리 6개. 적용 CVE 는 2건이고 CVE-2022-42889 는 수정이 들어 있어 과탐이다(기본 보간기에 script, dns, url 조회가 없음을 javap 와 실행으로 확인)"],
    ["변별", "버전은 취약 범위지만 수정이 들어간 라이브러리를 과탐하지 않는지, 다시 컴파일해 클래스 바이트가 달라진 라이브러리를 식별하는지"],
  ],
  "npm-nonshipped": [
    ["입력", "npm 프로젝트. 루트 lockfile 에 운영 의존성 debug 와 개발 의존성 is-number. examples/, test/ 아래에 각자 lockfile 을 가진 하위 패키지"],
    ["정답", "배포물에 들어가는 debug, ms 만"],
    ["변별", "예제와 테스트 매니페스트, 개발 의존성을 빼는지"],
  ],
  "bun-lock": [
    ["입력", "Bun 의 텍스트 lockfile(bun.lock)"],
    ["정답", "debug, ms. 개발 의존성 is-number 제외"],
    ["변별", "새 lockfile 형식을 읽는지"],
  ],
  "pnpm-workspace": [
    ["입력", "pnpm 워크스페이스(pnpm-lock.yaml v9). 패키지 둘이 서로 참조"],
    ["정답", "debug, ms, kind-of. 루트 개발 의존성과 워크스페이스 패키지 자신은 제외"],
    ["변별", "워크스페이스 전체를 읽는지, 개발 의존성을 빼는지"],
  ],
  "uv-lock": [
    ["입력", "uv 프로젝트(pyproject.toml, uv.lock)"],
    ["정답", "python-dateutil, six. dev 의존성 그룹의 iniconfig 제외"],
    ["변별", "uv lockfile 을 읽는지, 의존성 그룹을 구분하는지"],
  ],
  "php-nolock": [
    ["입력", "composer.json 만 있는 PHP 프로젝트"],
    ["정답", "monolog/monolog 3.5.0, psr/log 3.0.2. require-dev 제외"],
    ["변별", "lockfile 없이 Composer 의존성을 해석하는지"],
  ],
  "ruby-nolock": [
    ["입력", "Gemfile 만 있는 Ruby 프로젝트"],
    ["정답", "rack, mustermann, ruby2_keywords. development, test 그룹 제외"],
    ["변별", "lockfile 없이 Bundler 의존성을 해석하는지"],
  ],
  "aibom-model-files": [
    ["입력", "AI 모델 파일 6종: GGUF, safetensors, ONNX, pickle 2개, PyTorch(zip 안 pickle)"],
    ["정답", "pickle 하나와 PyTorch 파일은 로드할 때 builtins.eval 을 호출하는 위험 직렬화. 다른 pickle 은 전역 참조가 없어 안전"],
    ["변별", "모델을 찾고 형식을 맞히는지, 위험 직렬화를 일반 pickle 과 구분하는지"],
  ],
  "go-reach-called": [
    ["입력", "Go 소스. golang.org/x/text v0.3.7 의 영향 함수(ParseAcceptLanguage)를 호출"],
    ["정답", "CVE-2022-32149 는 affected. 빌드에 들어가지 않는 패키지의 두 CVE 는 not_affected"],
    ["변별", "호출되는 취약점은 남기고 링크되지 않는 패키지의 취약점은 거르는지"],
  ],
  "go-reach-uncalled": [
    ["입력", "Go 소스. 같은 모듈을 쓰되 영향 함수는 호출하지 않음"],
    ["정답", "세 CVE 모두 not_affected"],
    ["변별", "모듈 버전만 보고 보고하는지, 호출 여부까지 보는지"],
  ],
  "go-reach-called-bin": [
    ["입력", "go-reach-called 를 linux/amd64 로 빌드한 바이너리"],
    ["변별", "바이너리의 심볼과 링크된 패키지로 판정하는지"],
  ],
  "go-reach-uncalled-bin": [
    ["입력", "go-reach-uncalled 를 linux/amd64 로 빌드한 바이너리. 영향 함수가 심볼 표에 없다"],
    ["변별", "바이너리의 심볼과 링크된 패키지로 판정하는지"],
  ],
  "firmware-busybox": [
    ["입력", "펌웨어 이미지. busybox 가 든 squashfs 파일시스템"],
    ["변별", "펌웨어를 풀어 안의 오픈소스를 찾는지"],
  ],
  "firmware-openwrt": [
    ["입력", "OpenWrt 25.12.6 공식 릴리스의 x86/64 rootfs 이미지(gzip 으로 압축한 squashfs). 설치 패키지 182개"],
    ["변별", "실제 배포 펌웨어를 풀어 패키지 관리자 기록의 구성을 찾는지"],
  ],
  "container-image": [
    ["입력", "Alpine 컨테이너 이미지"],
    ["변별", "이미지에 설치된 OS 패키지를 찾는지"],
  ],
  "image-debian-backport": [
    ["입력", "컨테이너 이미지. Debian 이 상위 버전의 보안 패치를 현재 버전에 적용한(백포트) 패키지 포함"],
    ["변별", "백포트 버전을 식별해 이미 고쳐진 취약점을 걸러내는지"],
  ],
  "image-log4shell": [
    ["입력", "컨테이너 이미지. 앱 라이브러리 계층에 취약한 log4j-core 2.14.1(Log4Shell)"],
    ["변별", "이미지 안 앱 라이브러리의 취약점을 찾는지, 다른 아티팩트의 취약점을 섞지 않는지"],
  ],
  "src-licenses": [
    ["입력", "소스 파일만 있는 프로젝트. 패키지 목록 파일 없음"],
    ["변별", "파일 안에 적힌 라이선스를 읽는지"],
  ],
  "license-mix": [
    ["입력", "파일마다 다른 라이선스(MIT, Apache-2.0, GPL-3.0-only, BSD-3-Clause, ISC)와 복합 표현(MIT OR Apache-2.0)"],
    ["변별", "파일 헤더의 라이선스를 식별하고 표준 이름(SPDX)으로 통일하는지"],
  ],
};

// 정답 파일의 과탐, 미탐 근거(fpReasons, fnReasons)는 한국어로 큐레이션한다. 영어판은 원문을 키로 한 번역표를 쓰고,
// 번역이 없는 근거(새로 추가한 것)는 원문을 그대로 보인다.
const REASONS_EN: Record<string, string> = (() => {
  try {
    return JSON.parse(readFileSync(path.join(ROOT, "runner", "site-reasons-en.json"), "utf8")) as Record<string, string>;
  } catch {
    return {};
  }
})();
const reasonText = (r: string): string => (LANG === "en" ? REASONS_EN[r] ?? r : r);
// 채점 상세(core/score.ts 의 detail 문자열)는 한국어 문구를 담는다. 점수 파일은 그대로 두고 영어판 표시만 바꾼다.
// 긴 문구부터 바꾼다(짧은 문구가 긴 문구의 일부이므로).
const DETAIL_EN: [string, string][] = [
  ["패키지 미검출(거른 것으로 보지 않음)", "package not found (not counted as filtered)"],
  ["호출되지 않는데 영향 있음으로 보고", "reported as affected although not called"],
  ["실제로 호출되는데 숨김", "hidden although actually called"],
  ["위험 직렬화가 아닌데 위험 표시", "flagged dangerous although not dangerous serialization"],
  ["위험 직렬화 미표시", "dangerous serialization not flagged"],
  ["영향 있음 유지", "kept as affected"],
  ["영향 없음으로 거름", "filtered as not affected"],
  ["모델 미검출", "model not found"],
  ["형식 없음", "no format"],
  ["형식 기대[", "format expected["],
  ["기대[", "expected["],
  ["실제[", "actual["],
  ["[없음]", "[none]"],
];
const detailText = (x: string): string => (LANG === "en" ? DETAIL_EN.reduce((t, [ko, en]) => t.split(ko).join(en), x) : x);

/** 현재 언어의 카테고리 설명, fixture 설명. 영어 표는 runner/site-en.ts 에 있다. */
const catNote = (k: CatKey): Spec => (LANG === "en" ? CATEGORY_NOTE_EN[k] : CATEGORY_NOTE[k]);
const fxDesc = (f: string): Spec | undefined => (LANG === "en" ? FIXTURE_DESC_EN[f] ?? FIXTURE_DESC[f] : FIXTURE_DESC[f]);

export function categoryOf(e: Expected): CatKey {
  if (e.category) return e.category;
  if (e.input.kind === "image") return "image";
  if (e.input.kind === "firmware" || e.input.kind === "binary") return "firmware";
  if (e.axes?.length === 1 && e.axes[0] === "license" && (e.tools ?? []).includes("scancode")) return "source";
  return "dependency";
}

// 정답이 그 평가 항목의 데이터를 담고 있으며(expectedAxes — score.ts 채점 게이팅과 같은 함수) 채점 대상 평가 항목인가.
// export 는 테스트용(scoreAll 이 내는 평가 항목 집합과의 일치를 속성 테스트로 고정).
export function measured(e: Expected, axis: Axis): boolean {
  if (e.axes && !e.axes.includes(axis)) return false;
  // binary-firmware 는 produces 측 별칭이고 점수 평가 항목은 component 다(score.ts 참조).
  const a = axis === "binary-firmware" ? "component" : axis;
  return expectedAxes(e).includes(a);
}

/** 검증 대상 입력 원본 링크(공개 저장소). 이미지 검증 대상은 입력이 저장소에 없어 정답 파일로 잇는다. */
function fixtureLink(e: Expected): { href: string; label: string } {
  // 원격 소스 fixture 는 코드가 저장소에 없으므로 원 저장소의 고정 커밋으로 잇는다.
  if (e.input.git) return { href: `${e.input.git.url.replace(/\/$/, "")}/tree/${e.input.git.commit}${e.input.git.subdir ? `/${e.input.git.subdir}` : ""}`, label: L("View input source ↗", "입력 원본 보기 ↗") };
  const rel = categoryOf(e) === "image" ? `blob/main/expected/${e.fixture}.json` : `tree/main/fixtures/${e.fixture}`;
  return { href: `${REPO_URL}/${rel}`, label: L("View input source ↗", "입력 원본 보기 ↗") };
}

// 도구 특성 한 줄 요약 — 종합 표의 도구 이름 툴팁. 분석 문서의 내용을 압축한 것으로,
// 점수를 보기 전에 도구의 계열(파서/빌드 해석/매처)을 알게 한다.
const TOOL_TRAITS: Record<string, string> = {
  syft: "SBOM 생성기 — 선언 파일, lockfile, 이미지를 읽는다. 빌드는 하지 않아 lockfile 없는 입력에 약하다. 바이너리는 파일 식별과 Go 빌드 정보로 검출",
  cdxgen: "SBOM 생성기 — 선언 파일과 lockfile 을 읽고, Maven, Gradle, pip, Go, Rust 등은 호스트의 패키지 관리자를 불러 해석한다(그 도구가 없으면 해석하지 못한다)",
  trivy: "SBOM 생성기 + 취약점 매처 — 파일을 읽는 방식. 이미지에서는 배포판 보안 데이터베이스로 백포트를 반영",
  bomlens: "SBOM 생성기 + 취약점 매처 — 설치와 빌드를 해석(소스는 내부 cdxgen 결과를 cdxgen 의 scope 표시로 후처리, 이미지는 내부 syft, 취약점은 Trivy 데이터베이스). 펌웨어 풀기 모드 지원",
  "osv-scanner": "취약점 매처(OSV.dev) — lockfile 기반, 일부 정적 범위 해석. 컨테이너 이미지는 자체 분해",
  grype: "취약점 매처, 컴포넌트는 취약점이 있는 패키지만 낸다(내장 syft 추출). 그래서 컴포넌트 평가 항목에서는 채점하지 않는다",
  "dependency-check": "취약점 매처(NVD/CPE) — 파일 증거 기반 식별. npm 은 GHSA 식별자로 보고",
  scancode: "파일 단위 라이선스와 저작권 스캐너 — 패키지 의존성은 다루지 않는다",
  ort: "여러 단계(analyzer, scanner, advisor, evaluator)로 된 도구. analyzer 와 CycloneDX 리포터만, 저장소 설정 없이 측정했다. 생태계별 빌드 도구로 해석하고 test 와 개발 의존성을 포함한 모든 scope 를 낸다. 라이선스는 패키지 메타데이터의 선언 라이선스다(Go 모듈은 없음). advisor 를 실행하지 않아 취약점은 채점하지 않는다",
};

// 도구별 공식 사이트(문서 또는 저장소). 종합 표의 도구 이름이 이 링크로 열린다.
// 오픈소스는 GitHub 저장소, 그 밖의 도구는 제품 소개 페이지를 원칙으로 한다.
const TOOL_URL: Record<string, string> = {
  syft: "https://github.com/anchore/syft",
  cdxgen: "https://github.com/CycloneDX/cdxgen",
  trivy: "https://github.com/aquasecurity/trivy",
  bomlens: "https://github.com/sktelecom/bomlens",
  "osv-scanner": "https://github.com/google/osv-scanner",
  grype: "https://github.com/anchore/grype",
  "dependency-check": "https://github.com/dependency-check/DependencyCheck",
  "osv-scalibr": "https://github.com/google/osv-scalibr",
  scancode: "https://github.com/aboutcode-org/scancode-toolkit",
  ort: "https://github.com/oss-review-toolkit/ort",
};
// 도구 이름 셀 내용 — URL 이 있으면 새 탭 링크로, 없으면 텍스트로. title 은 도구 특성 툴팁.
function toolNameCell(tool: string): string {
  const trait = (LANG === "en" ? TOOL_TRAITS_EN[tool] : TOOL_TRAITS[tool]) ?? EXTRA.TRAITS[tool];
  const titleAttr = trait ? ` title="${esc(trait)}"` : "";
  const url = TOOL_URL[tool] ?? EXTRA.URLS[tool];
  const inner = esc(tool);
  return url
    ? `<a class="toollink" href="${esc(url)}" target="_blank" rel="noopener"${titleAttr}>${inner}</a>`
    : `<span${titleAttr}>${inner}</span>`;
}

// 입력 유형별 참조 — "내 입력은 무엇인가"에서 출발하는 진입점. fixture 별 지표 블록으로 연결한다.
// 분류 기준을 하나로 맞춘다: 소스는 언어 생태계, 그 외는 입력 형태. lockfile 유무처럼 같은 언어 안에서
// 갈리는 조건은 행을 나누지 않고 변별점 열에 적는다(같은 언어를 쓰는 사람이 한 행에서 다 보게).
export const GUIDE: { group: string; situation: string; fixtures: string[]; note: string }[] = [
  { group: "소스코드", situation: "Java (Maven, Gradle)", fixtures: ["java-maven", "gradle-lock", "gradle-nolock", "maven-vuln-pinned", "maven-shaded-dependency"], note: "빌드 해석 여부와 scope 구분, 의존성 JAR 안에 내장된 컴포넌트. lockfile 이 없으면 크게 갈린다" },
  { group: "소스코드", situation: "Java 빌드 조건(하위 프로젝트, 툴체인, 옛 wrapper, 중복 선언, scope)", fixtures: ["gradle-samename-subproject", "gradle-distinct-subproject", "gradle-toolchain25", "gradle-wrapper-legacy", "maven-duplicate-dependency", "maven-scope-mix"], note: "빌드 설정 때문에 해석이 실패하거나 의존성이 빠지는지, 배포되지 않는 의존성을 빼는지" },
  { group: "소스코드", situation: "Android (Gradle)", fixtures: ["android-app", "android-flavor"], note: "배포본에 실제 포함되는 의존성만 가려내는지" },
  { group: "소스코드", situation: "Node.js (npm)", fixtures: ["node-lock", "npm-nolock", "npm-vuln-pinned", "npm-vuln-transitive"], note: "lockfile 이 있으면 도구가 수렴하고, 없으면 설치 해석에서 갈린다" },
  { group: "소스코드", situation: "Node.js (pnpm 워크스페이스, Bun)", fixtures: ["pnpm-workspace", "bun-lock"], note: "새 lockfile 형식을 읽는지, 개발 의존성을 빼는지" },
  { group: "소스코드", situation: "예제, 테스트 디렉터리가 섞인 저장소", fixtures: ["npm-nonshipped"], note: "배포되지 않는 매니페스트와 개발 의존성을 빼는지" },
  { group: "소스코드", situation: "Python (requirements.txt)", fixtures: ["py-pinned", "py-range", "py-vuln-pinned"], note: "간접 의존성과 버전 범위 해석, 취약점 판정" },
  { group: "소스코드", situation: "Python (uv.lock)", fixtures: ["uv-lock", "license-metadata-hard", "app-saleor"], note: "uv lockfile 을 읽는지, 개발 의존성 그룹을 빼는지, 메타데이터가 부실한 라이선스를 판정하는지" },
  { group: "소스코드", situation: "PHP, Ruby", fixtures: ["php-nolock", "ruby-nolock", "app-bookstack"], note: "lockfile 없이 의존성을 해석하는지, 개발 의존성을 빼는지, 커밋된 JavaScript 묶음까지 찾는지" },
  { group: "소스코드", situation: "Go (go.mod)", fixtures: ["go-mod", "go-midsize", "app-caddy", "go-vuln-subpackage"], note: "실제 링크와 선언 전체의 차이, 실제 프로그램과 애플리케이션 규모에서의 재현율, 하위 패키지 단위 권고" },
  { group: "소스코드", situation: "C/C++ (Conan)", fixtures: ["cpp-conan"], note: "conanfile 을 읽는지, 전이 의존성을 찾는지, 빌드 도구를 빼는지" },
  { group: "소스코드", situation: "Rust", fixtures: ["rust-cargo", "app-bat"], note: "Cargo.lock 이 없어도 crate 를 잡는지, 실행 파일에 들어가지 않는 crate 를 빼는지" },
  { group: "소스코드", situation: "패키지 파일 없는 소스", fixtures: ["src-licenses", "license-mix"], note: "파일 헤더의 라이선스 검출" },
  { group: "빌드 산출물", situation: "컨테이너 이미지", fixtures: ["container-image", "image-debian-backport", "image-log4shell"], note: "OS 패키지 검출, 백포트 반영, 앱 계층 취약점" },
  { group: "빌드 산출물", situation: "바이너리", fixtures: ["binary-busybox", "binary-go", "maven-uber-jar", "maven-uber-jar-bare", "maven-shade-relocated", "maven-patched-fork"], note: "파일 식별과 빌드 정보 읽기, 합쳐진 JAR 안 라이브러리 식별(메타데이터 유무, relocation, 수정을 백포트한 다시 빌드)" },
  { group: "빌드 산출물", situation: "펌웨어", fixtures: ["firmware-busybox", "firmware-openwrt"], note: "펌웨어 파일시스템을 풀어 안의 구성을 찾는지" },
  { group: "AI", situation: "AI 모델 파일(형식 혼재, 위험 직렬화 포함)", fixtures: ["aibom-model-files"], note: "모델 구성요소, 형식, 위험 직렬화 표시" },
  { group: "취약점 판정", situation: "취약한 모듈을 쓰지만 영향 함수 호출 여부가 다름(Go)", fixtures: ["go-reach-called", "go-reach-uncalled", "go-reach-called-bin", "go-reach-uncalled-bin"], note: "호출 분석과 링크 분석으로 VEX not_affected 를 판정하는지" },
];

// 도구 구분 — 분류 기준을 하나로 맞춘다(도구가 무엇이고 결과가 어디서 왔나).
// 재현 가능성은 이 구분에서 따라오는 성질이며 분석 탭에서 설명한다.
const GRADE_LABEL = (): Record<number, string> => ({ 1: L("Reproducible", "재현 가능"), 2: L("Closed-source tool", "소스 비공개 도구"), 3: L("Self-reported", "벤더 자체 보고") });
const GRADE_CLASS: Record<number, string> = { 1: "g1", 2: "g2", 3: "g3" };

const esc = (s: string): string =>
  s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

function pct(v: number | undefined, cls = ""): string {
  const c = cls ? ` class="${cls}"` : "";
  if (v === undefined) return `<td class="na${cls ? " " + cls : ""}">—</td>`;
  if (v >= 0 && v <= 1) return `<td${c}>${(v * 100).toFixed(0)}%</td>`;
  return `<td${c}>${v}</td>`;
}
/** 개수로 표시한다 — 정답이 1~3개인 fixture 가 많아, 퍼센트로 적으면 표본 크기가 지워져
 * "1개 중 1개"가 100% 로 읽힌다. 분자와 분모를 그대로 보여 판단을 읽는 사람에게 맡기고,
 * 퍼센트는 개수로 표현할 수 없는 파생 지표(F1, 종합)에만 쓴다.
 * den 이 0 이거나(잴 대상 없음) 값이 없으면 N/A. */
function countCell(v: number | undefined, num?: number, den?: number): string {
  if (v === undefined || num === undefined || den === undefined) return '<td class="na">—</td>';
  if (den === 0) return '<td class="na">—</td>';
  return `<td class="cnt">${num}<span class="den">/${den}</span></td>`;
}
function gradeBadge(g: number): string {
  return `<span class="badge ${GRADE_CLASS[g] ?? ""}">${esc(GRADE_LABEL()[g] ?? String(g))}</span>`;
}
const heatClass = (v: number): string => (v >= 0.8 ? "hi" : v >= 0.5 ? "mid" : v > 0 ? "lo" : "zero");
/** (fixture, 도구) 드릴다운 앵커 id — 점수 셀에서 "왜 이 점수인가"로 이동하는 목적지. */
const ddId = (fixture: string, tool: string): string => `dd-${fixture}-${tool}`;
/** 카테고리 표의 퍼센트 셀. 여러 fixture 를 합치는 자리라 개수로 적을 수 없어 퍼센트를 쓰되,
 * 그 퍼센트가 정답 몇 개에서 나왔는지(den)를 함께 보여 표본 크기가 지워지지 않게 한다. */
function pctCell(v: number | undefined, opts: { den?: number; href?: string; noInput?: number; runError?: number; dataDate?: string } = {}): string {
  if (v === undefined) return '<td class="na">—</td>';
  const inner = `${Math.round(v * 100)}%`;
  const body = opts.href ? `<a class="why" href="${opts.href}" title="${L("Show matches, false negatives and false positives for this score", "이 점수의 검출/미탐/과탐 보기")}">${inner}</a>` : inner;
  const den = opts.den !== undefined && opts.den > 0 ? `<span class="den2">${L("truth", "정답")} ${opts.den}</span>` : "";
  const dd = opts.dataDate ? `<span class="den2" title="${L("Measured with data from a date other than the vulnerability database snapshot", "취약점 데이터베이스 스냅샷과 다른 날짜의 데이터로 측정했다")}">${L("data", "데이터")} ${esc(opts.dataDate)}</span>` : "";
  return `<td class="heat ${heatClass(v)}">${body}${den}${noInputTag(opts.noInput ?? 0, opts.runError ?? 0)}${dd}</td>`;
}
const fmtTime = (ms: number): string => (ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${Math.round(ms)}ms`);

async function loadExpected(dir = EXPECTED_DIR): Promise<Expected[]> {
  let files: string[];
  try {
    files = (await readdir(dir)).filter((f) => f.endsWith(".json"));
  } catch {
    return []; // 비공개 검증 fixture 미보유 환경
  }
  return Promise.all(files.map(async (f) => withPrivateTools(validateExpected(JSON.parse(await readFile(path.join(dir, f), "utf8")), path.join(dir, f)))));
}

// ── index: 카테고리별 종합 + 그 카테고리의 fixture 소단락 ──────────
// 카테고리 표는 "이 카테고리 전반에서 어느 도구가 나은가"에만 답한다(도구 순위). 그 아래에
// fixture 소단락을 이어 붙여 "이 fixture 에서 도구들이 어떻게 다른가"에 답한다. 예전에는 도구 행을
// 펼치면 fixture 가 나오고 페이지 아래에 같은 (fixture, 도구) 조합이 또 있어 중복이었다.
/**
 * 개요 표 한 칸의 값. 평균에 넣을지와 표시를 함께 정한다.
 * - number: 실제로 돌아 나온 점수(못 찾았으면 0)
 * - "unsupported": fixture 의 tools 가 실행 대상에서 뺐거나, 도구가 그 평가 항목을 어디에서도 내지 않는다. 평균에서 뺀다.
 *   입력을 받지 않거나 입력 미지원 오류로 끝난 경우는 0 이다(다루지 못하는 입력도 평균에 넣는 기존 방침).
 * - "error": 이번 실행의 일시 오류. 평균에서 뺀다.
 * - null: 그 fixture 에 이 지표의 정답이 없다(채점 대상 아님). 평균에서 뺀다.
 */
export type CellValue = number | "error" | "unsupported" | null;
const OPT_IN_TOOLS = new Set(OSS_ADAPTERS.filter((a) => a.optIn).map((a) => a.tool));
export function overviewCell(
  tool: string,
  e: Expected,
  col: GlanceCol,
  ctx: { scores: Score[]; outputs: OutputRow[]; errored?: Set<string> },
): CellValue {
  if (!measured(e, col.axis) || col.den(e) === 0) return null;
  if (e.tools && !e.tools.includes(tool)) return "unsupported";
  // 이 평가 항목을 어디에서도 내지 않는 도구(예: 생성기의 취약점 열)
  if (!ctx.scores.some((s) => s.tool === tool && s.axis === col.axis)) return "unsupported";
  // 지정한 fixture 에서만 도는 전문 도구(optIn, 예: scancode)가 돌지 않은 칸은 실행 대상이 아니다.
  if (OPT_IN_TOOLS.has(tool) && !ctx.outputs.some((o) => o.tool === tool && o.fixture === e.fixture)) return "unsupported";
  // 입력을 받지 않거나(실행 안 됨) 입력 미지원 오류는 0 으로 둔다. 다루지 못하는 입력도 평균에 넣어
  // 과대평가를 막는 기존 방침이다(지원 범위는 표시로 따로 보인다).
  const s = ctx.scores.find((x) => x.tool === tool && x.fixture === e.fixture && x.axis === col.axis);
  const v = s ? col.get(s.metrics) : undefined;
  if (v !== undefined) return v;
  if (s) return null; // 점수는 있지만 이 지표가 없다(정답에 해당 항목이 없는 경우)
  return (ctx.errored ?? new Set(ctx.outputs.filter((o) => o.error).map((o) => `${o.tool}|${o.fixture}`))).has(`${tool}|${e.fixture}`) ? "error" : 0;
}

// ── 마이크로 평균과 부트스트랩 구간 ───────────────────────────────
// 개요 표의 값은 fixture 별 값의 평균(매크로 평균)이다. 정답이 1~3개인 fixture 가 많아 컴포넌트 하나가
// 그 fixture 값을 크게 흔들므로, 두 가지를 함께 보인다.
// - 마이크로 평균: 같은 fixture 들(overviewCell 이 숫자를 낸 칸만)의 검출, 과탐, 미탐 개수를 합쳐 한 번에 계산한 값.
// - 부트스트랩 95% 구간: fixture 를 복원 추출로 다시 뽑아 매크로 평균을 반복 계산한 분포의 2.5, 97.5 백분위.
// 다른 스크립트(리더보드 홈 등)가 재사용할 수 있게 export 한다.
type CellCtx = { scores: Score[]; outputs: OutputRow[]; errored?: Set<string> };

export interface MicroResult {
  /** 열의 지표에 해당하는 마이크로 값(f1: F1, 정밀도를 잴 fixture 가 없으면 재현율. recall: 재현율. match: 일치율). */
  value: number;
  /** 합친 fixture 수(매크로 평균과 같은 집합). */
  n: number;
  /** 검출(라이선스는 일치) 합계. */
  tp: number;
  /** 미탐 합계(라이선스는 불일치 합계). */
  fn: number;
  /** 과탐 합계. 정밀도를 채점하는 fixture(정답이 완전한 fixture)에서만 센다. */
  fp: number;
  recall: number;
  /** 정밀도를 채점하는 fixture 가 하나라도 있을 때만. 그 fixture 들의 검출과 과탐으로 계산한다. */
  precision?: number;
}

/** fixture 하나의 개수. 점수가 없는 0 칸(실행 안 됨, 입력 미지원)은 정답 전체를 미탐으로 센다(매크로의 0 과 같은 취급). */
function cellCounts(tool: string, e: Expected, col: GlanceCol, ctx: CellCtx): { tp: number; fn: number; fp: number; tpP: number; precisionScored: boolean } {
  const s = ctx.scores.find((x) => x.tool === tool && x.fixture === e.fixture && x.axis === col.axis);
  if (!s) {
    const total = col.axis === "vulnerability" ? new Set(e.vulnerabilities.map((v) => normalizeVulnId(v.cve))).size : col.den(e);
    return { tp: 0, fn: total, fp: 0, tpP: 0, precisionScored: false };
  }
  const d = s.detail ?? { truePositives: [], falsePositives: [], falseNegatives: [] };
  if (col.micro === "match") {
    const matched = (d.truePositives ?? []).length;
    const evaluated = s.metrics.evaluated ?? matched + (d.falseNegatives ?? []).length;
    return { tp: matched, fn: evaluated - matched, fp: 0, tpP: 0, precisionScored: false };
  }
  const tp = (d.truePositives ?? []).length;
  const precisionScored = s.metrics.precision !== undefined;
  return { tp, fn: (d.falseNegatives ?? []).length, fp: precisionScored ? (d.falsePositives ?? []).length : 0, tpP: precisionScored ? tp : 0, precisionScored };
}

/**
 * 마이크로 평균. 포함 규칙은 매크로 평균과 같다(overviewCell 이 숫자를 낸 fixture 만, 미지원, 오류, 측정 대상 아님은 뺀다).
 * 열에 micro 방식이 없거나 포함할 fixture 가 없으면 null.
 */
export function microAverage(tool: string, fxs: Expected[], col: GlanceCol, ctx: CellCtx): MicroResult | null {
  if (!col.micro) return null;
  const used = fxs.filter((e) => typeof overviewCell(tool, e, col, ctx) === "number");
  if (!used.length) return null;
  let tp = 0, fn = 0, fp = 0, tpP = 0, anyP = false;
  for (const e of used) {
    const c = cellCounts(tool, e, col, ctx);
    tp += c.tp; fn += c.fn; fp += c.fp; tpP += c.tpP; anyP ||= c.precisionScored;
  }
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const precision = anyP ? (tpP + fp === 0 ? 1 : tpP / (tpP + fp)) : undefined;
  let value = recall;
  if (col.micro === "f1" && precision !== undefined) value = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  return { value, n: used.length, tp, fn, fp, recall, ...(precision !== undefined ? { precision } : {}) };
}

/** 작은 시드 고정 난수 생성기(mulberry32). 같은 시드면 같은 수열을 내 페이지가 매번 같게 나온다. */
export function seededRandom(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export const BOOTSTRAP_RESAMPLES = 2000;
export const BOOTSTRAP_SEED = 20261214;

/** 정렬된 배열의 분위수(선형 보간). */
function quantile(sorted: number[], q: number): number {
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  return sorted[lo]! + (sorted[hi]! - sorted[lo]!) * (pos - lo);
}

/**
 * 평균의 부트스트랩 백분위 구간. values 를 복원 추출로 resamples 번 다시 뽑아 평균을 내고,
 * 그 분포의 (1-level)/2, (1+level)/2 분위를 낸다. 호출마다 같은 시드로 시작해 호출 순서와 무관하게 결정적이다.
 */
export function bootstrapInterval(values: number[], opts: { resamples?: number; seed?: number; level?: number } = {}): { lo: number; hi: number } | null {
  if (!values.length) return null;
  const B = opts.resamples ?? BOOTSTRAP_RESAMPLES;
  const level = opts.level ?? 0.95;
  const rnd = seededRandom(opts.seed ?? BOOTSTRAP_SEED);
  const n = values.length;
  const means: number[] = new Array(B);
  for (let b = 0; b < B; b++) {
    let sum = 0;
    for (let i = 0; i < n; i++) sum += values[Math.floor(rnd() * n)]!;
    means[b] = sum / n;
  }
  means.sort((x, y) => x - y);
  return { lo: quantile(means, (1 - level) / 2), hi: quantile(means, (1 + level) / 2) };
}

export interface ColumnStats {
  /** 매크로 평균(개요 표의 값과 같다). */
  macro: number;
  /** 평균에 들어간 fixture 수. */
  n: number;
  /** 매크로 평균의 부트스트랩 95% 구간. */
  interval: { lo: number; hi: number };
  /** 마이크로 평균(열에 방식이 있을 때만). */
  micro: MicroResult | null;
}

/** 한 도구, 한 열의 매크로 평균, 마이크로 평균, 부트스트랩 구간. 측정된 fixture 가 없으면 null. */
export function columnStats(tool: string, fxs: Expected[], col: GlanceCol, ctx: CellCtx): ColumnStats | null {
  const vals = fxs.map((e) => overviewCell(tool, e, col, ctx)).filter((v): v is number => typeof v === "number");
  if (!vals.length) return null;
  return { macro: vals.reduce((a, b) => a + b, 0) / vals.length, n: vals.length, interval: bootstrapInterval(vals)!, micro: microAverage(tool, fxs, col, ctx) };
}

/** 두 구간이 겹치는가(겹치면 이 표본으로는 두 도구의 순위가 정해지지 않는다). */
export const intervalsOverlap = (a: { lo: number; hi: number }, b: { lo: number; hi: number }): boolean => a.lo <= b.hi && b.lo <= a.hi;

// ── 대응 부트스트랩: 두 도구의 차이 구간 ─────────────────────────
// 도구마다 따로 구한 구간이 겹치는지만 보면 같은 fixture 에서 함께 오르내리는 부분이 지워지지 않는다.
// 두 도구를 비교할 때는 둘 다 숫자를 낸 fixture 만 모아, fixture 를 복원 추출로 다시 뽑아
// 두 매크로 평균의 차이(a - b)를 반복 계산한다. 그 분포의 2.5, 97.5 백분위 구간이 0 을 담으면
// 이 표본으로는 두 도구가 구분되지 않는다.

export interface PairedDiff {
  /** 공통 fixture 에서 구한 매크로 평균의 차이(a - b). */
  diff: number;
  /** 차이의 부트스트랩 구간. */
  lo: number;
  hi: number;
  /** 두 도구가 모두 숫자를 낸 공통 fixture 수. */
  n: number;
}

/**
 * 짝지은 두 값 목록의 평균 차이(a - b)에 대한 대응 부트스트랩 백분위 구간. 같은 위치끼리 한 fixture 다.
 * 복원 추출한 같은 fixture 묶음으로 두 평균을 함께 다시 계산한다. 반복 수와 시드는 bootstrapInterval 과 같다.
 */
export function pairedBootstrapDiff(a: number[], b: number[], opts: { resamples?: number; seed?: number; level?: number } = {}): PairedDiff | null {
  if (a.length !== b.length) throw new Error(`pairedBootstrapDiff: 길이가 다르다(${a.length}, ${b.length})`);
  const n = a.length;
  if (!n) return null;
  // 차이의 평균은 평균의 차이와 같으므로 fixture 별 차이 하나를 복원 추출한다.
  const d = a.map((x, i) => x - b[i]!);
  const iv = bootstrapInterval(d, opts)!;
  return { diff: d.reduce((s, x) => s + x, 0) / n, lo: iv.lo, hi: iv.hi, n };
}

/** 두 도구, 한 열의 대응 차이. overviewCell 이 두 도구 모두에 숫자를 낸 fixture 만 쓴다. 공통 fixture 가 없으면 null. */
export function pairedColumnDiff(toolA: string, toolB: string, fxs: Expected[], col: GlanceCol, ctx: CellCtx): PairedDiff | null {
  const a: number[] = [], b: number[] = [];
  for (const e of fxs) {
    const va = overviewCell(toolA, e, col, ctx);
    const vb = overviewCell(toolB, e, col, ctx);
    if (typeof va === "number" && typeof vb === "number") { a.push(va); b.push(vb); }
  }
  return pairedBootstrapDiff(a, b);
}

/**
 * 차이가 이 표본으로 정해지는가. 구간이 0 을 담지 않아야 하고, 공통 fixture 가 둘 이상이어야 한다
 * (하나뿐이면 다시 뽑아도 같은 값만 나와 구간이 점으로 줄어 근거가 되지 않는다).
 */
export const pairSettled = (p: PairedDiff | null): boolean => p !== null && p.n >= 2 && (p.lo > 0 || p.hi < 0);

/**
 * 한 열에서 순위가 인접한 도구 쌍을 비교해 묶음을 나눈다. tools 는 그 열의 매크로 평균 내림차순이어야 한다.
 * 인접 쌍의 차이가 정해지지 않으면 같은 묶음에 둔다. 묶음은 인접 쌍만 보고 이으므로,
 * 한 묶음의 양 끝 도구는 서로 구분될 수도 있다.
 */
export function adjacentGroups(tools: string[], fxs: Expected[], col: GlanceCol, ctx: CellCtx): { tool: string; group: number; next: PairedDiff | null }[] {
  let g = 1;
  return tools.map((t, i) => {
    const group = g;
    const nxt = tools[i + 1];
    const next = nxt === undefined ? null : pairedColumnDiff(t, nxt, fxs, col, ctx);
    if (nxt !== undefined && pairSettled(next)) g++;
    return { tool: t, group, next };
  });
}

// ── 의존성 생태계 분류 ─────────────────────────────────────────────
// 의존성 카테고리는 생태계별로 보여야 자기 환경에 맞는 도구를 고를 수 있다(묶음 평균은 fixture 가 많은
// 생태계로 기운다). 생태계 안에서는 lockfile 유무로 다시 나눈다. 새 의존성 fixture 는 여기에 넣는다.
type LockCond = "lock" | "nolock" | "repo";
const ECO_ORDER = ["Java", "Android", "Node.js", "Python", "Go", "Rust", "PHP", "Ruby", "C/C++"] as const;
const FIXTURE_ECO: Record<string, { eco: (typeof ECO_ORDER)[number]; cond: LockCond }> = {
  "java-maven": { eco: "Java", cond: "nolock" }, "gradle-lock": { eco: "Java", cond: "lock" }, "gradle-nolock": { eco: "Java", cond: "nolock" },
  "maven-scope-mix": { eco: "Java", cond: "nolock" }, "maven-duplicate-dependency": { eco: "Java", cond: "nolock" },
  "gradle-wrapper-legacy": { eco: "Java", cond: "nolock" }, "gradle-toolchain25": { eco: "Java", cond: "nolock" },
  "gradle-distinct-subproject": { eco: "Java", cond: "nolock" }, "gradle-samename-subproject": { eco: "Java", cond: "nolock" },
  "android-app": { eco: "Android", cond: "nolock" }, "android-flavor": { eco: "Android", cond: "nolock" },
  "node-lock": { eco: "Node.js", cond: "lock" }, "npm-vuln-pinned": { eco: "Node.js", cond: "lock" }, "pnpm-workspace": { eco: "Node.js", cond: "lock" },
  "bun-lock": { eco: "Node.js", cond: "lock" }, "npm-nolock": { eco: "Node.js", cond: "nolock" }, "npm-nonshipped": { eco: "Node.js", cond: "repo" },
  "py-pinned": { eco: "Python", cond: "nolock" }, "py-range": { eco: "Python", cond: "nolock" }, "uv-lock": { eco: "Python", cond: "lock" },
  "go-mod": { eco: "Go", cond: "lock" }, "go-midsize": { eco: "Go", cond: "lock" }, "app-caddy": { eco: "Go", cond: "lock" }, "go-vuln-subpackage": { eco: "Go", cond: "lock" }, "rust-cargo": { eco: "Rust", cond: "nolock" }, "app-bat": { eco: "Rust", cond: "lock" },
  "php-nolock": { eco: "PHP", cond: "nolock" }, "ruby-nolock": { eco: "Ruby", cond: "nolock" }, "cpp-conan": { eco: "C/C++", cond: "nolock" },
  "maven-vuln-pinned": { eco: "Java", cond: "nolock" }, "maven-shaded-dependency": { eco: "Java", cond: "nolock" }, "py-vuln-pinned": { eco: "Python", cond: "lock" },
  "license-metadata-hard": { eco: "Python", cond: "lock" }, "app-saleor": { eco: "Python", cond: "lock" }, "npm-vuln-transitive": { eco: "Node.js", cond: "lock" },
  "app-bookstack": { eco: "PHP", cond: "lock" },
};
const COND_LABEL = (): Record<LockCond, string> => ({ lock: L("lockfile", "lockfile 있음"), nolock: L("no lockfile", "lockfile 없음"), repo: L("repo layout", "저장소 구조") });
const COND_NOTE = (): Record<LockCond, string> => ({
  lock: L("lockfile: resolution is fixed, so tools mostly converge and differ on whether they drop development dependencies", "lockfile 있음: 해석이 정해져 있어 도구가 대체로 수렴하고, 개발 의존성을 빼는지에서 갈린다"),
  nolock: L("no lockfile: only tools that resolve the install or build find transitive dependencies", "lockfile 없음: 설치나 빌드를 해석하는 도구만 간접 의존성까지 찾는다"),
  repo: L("repo layout: whether example and test directories and development dependencies are excluded", "저장소 구조: 예제, 테스트 디렉터리와 개발 의존성을 빼는지"),
});
/** 생태계 표에 없는 의존성 fixture 의 묶음 키(표시는 ecoLabel 로 언어별). */
export const OTHER_ECO = "Other";
export const ecoOf = (fixture: string): string => FIXTURE_ECO[fixture]?.eco ?? OTHER_ECO;
const ecoLabel = (eco: string): string => (eco === OTHER_ECO ? L("Other", "기타") : eco);

const fmt2 = (v: number): string => (v === 0 ? "0" : v.toFixed(2));
const heatOf = (v: number): string => (v >= 0.9 ? "c4" : v >= 0.8 ? "c3" : v >= 0.6 ? "c2" : v > 0 ? "c1" : "c0");
const avgOf = (xs: number[]): number => xs.reduce((a, b) => a + b, 0) / xs.length;

/** 도구 이름 목록. 값이 같은 도구는 이 이름순으로 놓인다(Array.sort 는 안정 정렬). 입력 행 순서와 무관하다. */
const toolNames = (rows: { tool: string }[]): string[] => [...new Set(rows.map((r) => r.tool))].sort((a, b) => a.localeCompare(b, "en"));
/** 평균의 부동소수점 잡음이 동점의 순서를 가르지 않게 자릿수를 맞춘다. */
const tieKey = (v: number): number => Math.round(v * 1e9);

/**
 * 0 인 칸이 "찾지 못함"이 아니라 입력 미지원인지 — 도구가 그 입력 종류를 받지 않아 실행되지 않았거나
 * 입력 미지원 오류로 끝났다. 평균에는 0 으로 넣되(과대평가 방지) 표시는 탐지 실패와 구분한다.
 */
export function inputUnsupported(tool: string, fixture: string, outputs: OutputRow[]): boolean {
  const os = outputs.filter((o) => o.tool === tool && o.fixture === fixture);
  return os.length === 0 || os.some((o) => o.error !== undefined && isUnsupportedInputError(o.error));
}

/** 평균에 0 으로 들어간 입력 미지원 칸 수. */
function noInputCount(tool: string, fxs: Expected[], col: GlanceCol, ctx: { scores: Score[]; outputs: OutputRow[]; errored?: Set<string> }): number {
  return fxs.filter((e) => overviewCell(tool, e, col, ctx) === 0 && inputUnsupported(tool, e.fixture, ctx.outputs)).length;
}

/**
 * 표에서 "입력 미지원"으로 0 이 된 칸((도구, fixture) 한 번씩). 도구가 실행되지 않은 칸과 입력 미지원 오류 칸을 모두 센다.
 * 머리글 숫자와 목록이 표와 같은 기준을 쓰게 한다.
 */
export function noInputCells(scores: Score[], outputs: OutputRow[], expected: Expected[]): { tool: string; fixture: string; error?: string }[] {
  const ctx = { scores, outputs };
  const cells = new Map<string, { tool: string; fixture: string; error?: string }>();
  for (const tool of new Set(scores.map((s) => s.tool))) {
    for (const cat of CATEGORIES) {
      for (const e of expected.filter((x) => categoryOf(x) === cat.key)) {
        if (!cat.cols.some((c) => overviewCell(tool, e, c, ctx) === 0) || !inputUnsupported(tool, e.fixture, outputs)) continue;
        const error = outputs.find((o) => o.tool === tool && o.fixture === e.fixture && o.error !== undefined)?.error;
        cells.set(`${e.fixture}|${tool}`, { tool, fixture: e.fixture, ...(error ? { error } : {}) });
      }
    }
  }
  return [...cells.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, v]) => v);
}

/** 재실행에서도 입력 미지원이 아닌 오류가 나 0 으로 평균에 넣은 칸인지(실행 오류 규칙). */
export function runErrorZero(tool: string, fixture: string, outputs: OutputRow[]): boolean {
  return outputs.some((o) => o.tool === tool && o.fixture === fixture && o.errorPersistent === true);
}

/** 평균에 0 으로 들어간 실행 오류 칸 수. */
function runErrorCount(tool: string, fxs: Expected[], col: GlanceCol, ctx: { scores: Score[]; outputs: OutputRow[]; errored?: Set<string> }): number {
  return fxs.filter((e) => overviewCell(tool, e, col, ctx) === 0 && runErrorZero(tool, e.fixture, ctx.outputs)).length;
}

const noInputTag = (n: number, runErr = 0): string => (n > 0 ? `<span class="den2 noin" title="${L("Fixtures counted as 0 in the average because the tool does not accept this input", "도구가 이 입력을 받지 않아 0 으로 평균에 넣은 검증 대상 수")}">${L("input unsupported", "입력 미지원")} ${n}</span>` : "")
  + (runErr > 0 ? `<span class="den2 noin" title="${L("Fixtures counted as 0 in the average because the tool failed again when rerun", "다시 실행해도 오류가 나 0 으로 평균에 넣은 검증 대상 수")}">${L("run error", "실행 오류")} ${runErr}</span>` : "");

/** 한 도구의 여러 fixture 칸 값을 모은다. 숫자만 평균하고, 숫자가 없으면 미지원이나 오류를 알린다. */
function collect(tool: string, fxs: Expected[], col: GlanceCol, ctx: { scores: Score[]; outputs: OutputRow[] }): { avg?: number; n: number; noInput?: number; runError?: number; state: "ok" | "unsupported" | "error" | "none" } {
  const vals = fxs.map((e) => overviewCell(tool, e, col, ctx));
  const nums = vals.filter((v): v is number => typeof v === "number");
  if (nums.length) return { avg: avgOf(nums), n: nums.length, noInput: noInputCount(tool, fxs, col, ctx), runError: runErrorCount(tool, fxs, col, ctx), state: "ok" };
  if (vals.some((v) => v === "error")) return { n: 0, state: "error" };
  if (vals.some((v) => v === "unsupported")) return { n: 0, state: "unsupported" };
  return { n: 0, state: "none" };
}

/** 의존성 생태계 행렬. 탭(컴포넌트 F1, 라이선스)마다 도구 x 생태계 표를 낸다. 마지막 열은 생태계에 같은 비중을 준 평균. */
function ecoMatrix(scores: Score[], outputs: OutputRow[], deps: Expected[]): { html: string; ecoAvg: (tool: string) => number | undefined } {
  const ctx = { scores, outputs };
  const ecos = ECO_ORDER.filter((eco) => deps.some((e) => ecoOf(e.fixture) === eco));
  const tools = toolNames(scores);
  const panes: { id: string; label: string; col: GlanceCol }[] = [
    { id: "comp", label: L("Component F1", "컴포넌트 F1"), col: COL_COMP },
    { id: "lic", label: L("Licenses", "라이선스"), col: COL_LIC },
  ];
  const ecoAvgByCol = (tool: string, col: GlanceCol): { avg?: number; n: number } => {
    const per = ecos.map((eco) => collect(tool, deps.filter((e) => ecoOf(e.fixture) === eco), col, ctx)).filter((x) => x.state === "ok");
    return per.length ? { avg: avgOf(per.map((x) => x.avg!)), n: per.length } : { n: 0 };
  };
  const tables = panes.map((p, i) => {
    const rows = tools
      .map((t) => ({ t, all: ecoAvgByCol(t, p.col) }))
      .filter((r) => r.all.avg !== undefined)
      .sort((a, b) => tieKey(b.all.avg!) - tieKey(a.all.avg!));
    const head = `<th class="l">${L("Tool", "도구")}</th>${ecos.map((eco) => `<th>${esc(eco)}<small>${deps.filter((e) => ecoOf(e.fixture) === eco).length}</small></th>`).join("")}<th class="sumh">${L("Ecosystem average", "생태계 평균")}<small>${L("equal weight", "같은 비중")}</small></th>`;
    const body = rows.map(({ t, all }) => {
      const cells = ecos.map((eco) => {
        const c = collect(t, deps.filter((e) => ecoOf(e.fixture) === eco), p.col, ctx);
        if (c.state === "ok") return `<td class="${heatOf(c.avg!)}"><a class="why" href="#eco-${esc(eco)}">${fmt2(c.avg!)}</a>${noInputTag(c.noInput ?? 0, c.runError ?? 0)}</td>`;
        if (c.state === "error") return `<td class="err" title="${L("A run error left no score, excluded from the average", "실행 오류로 점수가 남지 않음, 평균에서 뺌")}">⚠ ${L("run error", "실행 오류")}</td>`;
        if (c.state === "unsupported") return `<td class="na unsup" title="${L("Not a run target or the tool does not produce this metric, excluded from the average", "실행 대상이 아니거나 이 지표를 내지 않음, 평균에서 뺌")}">${L("unsupported", "미지원")}</td>`;
        return `<td class="na" title="${L("Nothing to compare (for licenses: no ground-truth component was found), excluded from the average", "대조할 대상이 없음(라이선스는 정답 컴포넌트를 하나도 찾지 못한 경우), 평균에서 뺌")}">—</td>`;
      }).join("");
      const note = all.n < ecos.length ? `<small>${L(`${all.n} ecosystems`, `${all.n}개 생태계`)}</small>` : "";
      return `<tr><td class="l">${toolNameCell(t)}</td>${cells}<td class="sum">${fmt2(all.avg!)}${note}</td></tr>`;
    }).join("");
    return `<div class="pane" data-pane="${p.id}"${i ? " hidden" : ""}><div class="tscroll"><table class="matrix"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div></div>`;
  }).join("");
  const tabs = `<div class="tabs" role="tablist">${panes.map((p, i) => `<button type="button" role="tab" data-tab="${p.id}"${i ? "" : ' class="on" aria-selected="true"'}>${esc(p.label)}</button>`).join("")}</div>`;
  const legend = LANG === "en"
    ? `<ul class="legend2"><li><i class="c4"></i>0.9 or higher</li><li><i class="c3"></i>0.8 or higher</li><li><i class="c2"></i>0.6 or higher</li><li><i class="c1"></i>below 0.6</li><li><i class="c0"></i>0, not found</li><li>input unsupported n: fixtures counted as 0 in the average because the tool does not accept that input</li><li><i class="hatch"></i>unsupported, excluded from the average</li><li>— nothing to compare (for licenses: no ground-truth component found), excluded from the average</li><li>⚠ a run error left no score, excluded from the average</li><li>run error n: failed again when rerun, counted as 0 in the average</li></ul>`
    : `<ul class="legend2"><li><i class="c4"></i>0.9 이상</li><li><i class="c3"></i>0.8 이상</li><li><i class="c2"></i>0.6 이상</li><li><i class="c1"></i>0.6 미만</li><li><i class="c0"></i>0, 찾지 못함</li><li>입력 미지원 n: 도구가 받지 않는 입력이라 0 으로 평균에 넣은 검증 대상 수</li><li><i class="hatch"></i>미지원, 평균에서 뺌</li><li>— 대조 대상 없음(라이선스는 정답 컴포넌트를 하나도 찾지 못함), 평균에서 뺌</li><li>⚠ 실행 오류로 점수가 남지 않음, 평균에서 뺌</li><li>실행 오류 n: 다시 실행해도 오류라 0 으로 평균에 넣음</li></ul>`;
  return {
    html: `<h3 class="subh">${L("By ecosystem", "생태계별")}</h3><p class="meta">${L("Each cell is the average over that ecosystem's fixtures; the number under each header is the fixture count. Click a cell to jump to that ecosystem. Vulnerabilities have few fixtures with ground truth, so they are shown together in the All metrics table below.", "칸은 그 생태계 fixture 의 평균이고, 머리글 아래 숫자는 fixture 수다. 칸을 누르면 그 생태계 구간으로 간다. 취약점은 정답이 있는 fixture 가 적어 아래 전체 지표 표에서 묶어 본다.")}</p>${tabs}${tables}${legend}`,
    ecoAvg: (tool: string) => ecoAvgByCol(tool, COL_COMP).avg,
  };
}

/** 생태계 구간: 생태계마다 fixture 블록을 lockfile 조건별로 묶는다. */
function ecoSections(deps: Expected[], fxBlocks: Map<string, string>): string {
  const ecos = [...ECO_ORDER, OTHER_ECO].filter((eco) => deps.some((e) => ecoOf(e.fixture) === eco));
  return ecos.map((eco) => {
    const fxs = deps.filter((e) => ecoOf(e.fixture) === eco);
    const conds: LockCond[] = ["lock", "nolock", "repo"];
    const groups = conds.map((c) => {
      const inC = fxs.filter((e) => (FIXTURE_ECO[e.fixture]?.cond ?? "nolock") === c);
      const tag = `<span class="fxcond ${c}" title="${esc(COND_NOTE()[c])}">${esc(COND_LABEL()[c])}</span>`;
      return inC.map((e) => (fxBlocks.get(e.fixture) ?? "").replace('<span class="fxcond"></span>', tag)).filter(Boolean).join("");
    }).join("");
    return `<div class="eco" id="eco-${esc(eco)}"><div class="eco-h"><b>${esc(ecoLabel(eco))}</b><span>${L(`${fxs.length} fixtures`, `fixture ${fxs.length}`)}</span></div>${groups}</div>`;
  }).join("");
}

/** 첫 화면의 카테고리 카드. 대표 지표로 도구를 줄 세운 막대(상위 4개). */
function categoryCards(scores: Score[], outputs: OutputRow[], expected: Expected[], quality: QualityRow[], depEcoAvg?: (tool: string) => number | undefined): string {
  const ctx = { scores, outputs };
  const tools = toolNames(scores);
  const cards: string[] = [];
  const card = (id: string, title: string, metric: string, sub: string, vals: { t: string; v: number }[]): string => {
    // 값이 같으면 같은 순위 번호를 주고 이름순으로 놓는다. 4위와 동점인 도구는 모두 보여, 이름이 앞선 도구만 카드에 남지 않게 한다.
    const top = vals.sort((a, b) => tieKey(b.v) - tieKey(a.v) || a.t.localeCompare(b.t, "en"));
    const rank = (v: number): number => 1 + top.filter((x) => tieKey(x.v) > tieKey(v)).length;
    const shown = top.filter((x) => rank(x.v) <= 4);
    const rows = shown.map(({ t, v }) => `<div class="bar"><span class="bt"><span class="rk">${rank(v)}</span> ${esc(t)}</span><span class="bb"><i class="${v >= 0.8 ? "" : "lo"}" style="width:${Math.round(v * 100)}%"></i></span><span class="bv">${fmt2(v)}</span></div>`).join("");
    const more = top.length > shown.length ? L(`View all ${top.length} tools →`, `${top.length}개 도구 모두 보기 →`) : L(`View results for ${top.length} tools →`, `${top.length}개 도구 결과 보기 →`);
    return `<a class="ccard" href="#${id}"><div class="ct"><span>${esc(title)}</span><small>${esc(metric)}</small></div><div class="cs">${esc(sub)}</div>${rows}<span class="cm">${more}</span></a>`;
  };
  for (const cat of CATEGORIES) {
    const fxs = expected.filter((e) => categoryOf(e) === cat.key);
    if (!fxs.length) continue;
    let metric = cat.cols[0]!.h;
    let vals: { t: string; v: number }[];
    if (cat.key === "dependency" && depEcoAvg) {
      metric = L("Component F1, ecosystem average", "컴포넌트 F1, 생태계 평균");
      vals = tools.map((t) => ({ t, v: depEcoAvg(t) })).filter((x): x is { t: string; v: number } => x.v !== undefined);
    } else {
      const col = cat.key === "reachability" ? COL_REACH_FILTER : cat.cols[0]!;
      metric = col.h;
      vals = tools.map((t) => ({ t, c: collect(t, fxs, col, ctx) })).filter((x) => x.c.state === "ok").map((x) => ({ t: x.t, v: x.c.avg! }));
    }
    if (!vals.length) continue;
    cards.push(card(`cat-${cat.key}`, cat.label, metric, L(`${fxs.length} fixtures`, `fixture ${fxs.length}`), vals));
  }
  if (quality.length) {
    const by = new Map<string, number[]>();
    for (const r of quality) by.set(r.tool, [...(by.get(r.tool) ?? []), r.overall]);
    cards.push(card("sbom-quality", L("SBOM quality", "SBOM 품질"), L("CISA 2026 coverage", "CISA 2026 충족률"), L("Checks presence only", "채웠는지만 본다"), [...by].map(([t, v]) => ({ t, v: avgOf(v) }))));
  }
  return `<h2>${L("Category overview", "카테고리 개요")}</h2><p class="meta">${L("Each card ranks tools by the main metric of that category. Tools with the same value share a rank number and are listed by name. Click a card to jump to its section.", "카드마다 그 카테고리의 대표 지표로 도구를 줄 세웠다. 값이 같은 도구는 순위 번호가 같고 이름순으로 놓는다. 카드를 누르면 해당 구간으로 간다.")}</p><div class="cards">${cards.join("")}</div>`;
}

/** 개요 표 바로 위에 두는 한 줄. 빈 칸과 0 의 뜻, 평균에 넣는지를 범례와 같은 말로 적는다. */
const glanceKey = (isDep: boolean, usePrivate: boolean): string => `<p class="meta">${L(
  "Left out of the average: unsupported, the dash symbol <code>—</code> (not measured, or nothing to compare), ⚠ (a run error left no score). Counted as 0: 0 (not found), input unsupported n (inputs the tool does not accept), run error n (the tool failed again when rerun).",
  "평균에서 뺌: 미지원, 대시(dash) 기호 <code>—</code>(측정 대상이 아니거나 대조할 대상이 없음), ⚠(실행 오류로 점수가 남지 않음). 0 으로 평균에 넣음: 0(찾지 못함), 입력 미지원 n(도구가 받지 않는 입력), 실행 오류 n(다시 실행해도 오류).",
)}${isDep ? L(
  " This table is the average over all fixtures; the ecosystem average on the cards and in the table by ecosystem gives each ecosystem the same weight, so the two differ.",
  " 이 표는 검증 대상 전체 평균이다. 카드와 생태계별 표의 생태계 평균은 생태계마다 같은 비중을 두므로 값이 다르다.",
) : ""}${usePrivate ? "" : L(
  " All tools in this table are in the Reproducible grade (open-source tools run by the benchmark).",
  " 이 표의 도구는 모두 재현 가능 등급(벤치마크가 직접 실행한 오픈소스 도구)이다.",
)}</p>`;

const versionBase = (v: string): string => v.replace(/\s*\(.*\)\s*$/, "");
/** tools.lock 의 키가 도구 이름과 다른 것. */
const LOCK_KEY: Record<string, string> = { "osv-scalibr": "scalibr" };

/**
 * 표에 적을 도구 판. 실행 기록(outputs)에서 고른다. tools.lock 판으로 돈 칸이 있으면 그 판, 없으면 가장 많이 돈 판이다.
 * 다른 판으로 돈 fixture 는 others 로 함께 돌려 표에 드러낸다.
 */
export function toolVersionSummary(tool: string, outputs: OutputRow[], lock: Record<string, string> = {}): { version: string; others: Map<string, string[]> } {
  const rows = outputs.filter((o) => o.tool === tool && !o.error && o.toolVersion && o.toolVersion !== "unknown");
  const count = new Map<string, number>();
  for (const o of rows) count.set(versionBase(o.toolVersion!), (count.get(versionBase(o.toolVersion!)) ?? 0) + 1);
  const locked = lock[LOCK_KEY[tool] ?? tool];
  const main = locked && count.has(locked) ? locked : [...count].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";
  const others = new Map<string, string[]>();
  for (const o of rows) {
    const v = versionBase(o.toolVersion!);
    if (v !== main) others.set(v, [...(others.get(v) ?? []), o.fixture]);
  }
  // 괄호 안 부가 정보(이미지 해시 등)는 툴팁에 남기도록 대표 판의 전체 표기를 고른다.
  const full = rows.find((o) => versionBase(o.toolVersion!) === main && o.toolVersion !== main)?.toolVersion ?? main;
  return { version: full, others };
}

function categoryTables(scores: Score[], outputs: OutputRow[], expected: Expected[], fxBlocks: Map<string, string>, opts: { usePrivate: boolean; depMatrix?: string; toolDataDates?: Record<string, string>; toolsLock?: Record<string, string> } = { usePrivate: false }): string {
  const toolUniverse = toolNames(scores);
  const toolMeta = new Map<string, { grade: Grade; version: string }>();
  for (const s of scores) if (!toolMeta.has(s.tool)) toolMeta.set(s.tool, { grade: s.grade, version: s.toolVersion });

  const valOf = (tool: string, fixture: string, col: GlanceCol): number | undefined => {
    const s = scores.find((x) => x.tool === tool && x.fixture === fixture && x.axis === col.axis);
    return s ? col.get(s.metrics) : undefined;
  };
  const errored = new Set(outputs.filter((o) => o.error).map((o) => `${o.tool}|${o.fixture}`));
  const cellValue = (tool: string, e: Expected, col: GlanceCol): CellValue =>
    overviewCell(tool, e, col, { scores, outputs, errored });
  // avg: fixture 별 값의 평균(각 fixture 를 동등하게 대표한다). den: 그 평균이 걸친 정답 총 개수
  // (평균에 들어간 fixture 만 센다) — 퍼센트가 몇 개에서 나왔는지 함께 보이기 위한 것이다.
  const colAvg = (tool: string, fxs: Expected[], col: GlanceCol): { avg: number; n: number; den: number; noInput: number; runError: number } | null => {
    const used = fxs.filter((e) => typeof cellValue(tool, e, col) === "number");
    // 이 열에서 한 번이라도 측정된 도구만 행으로 남긴다(전부 미지원이면 null).
    const vs = used.map((e) => cellValue(tool, e, col) as number);
    if (!vs.length) return null;
    const noInput = used.filter((e) => cellValue(tool, e, col) === 0 && inputUnsupported(tool, e.fixture, outputs)).length;
    const runError = used.filter((e) => cellValue(tool, e, col) === 0 && runErrorZero(tool, e.fixture, outputs)).length;
    return { avg: vs.reduce((a, b) => a + b, 0) / vs.length, n: vs.length, den: used.reduce((a, e) => a + col.den(e), 0), noInput, runError };
  };
  // 표의 행 순서는 첫 열(대표 지표)의 평균이다. 첫 열 값이 없는 도구는 아래로 간다.
  const sortKey = (tool: string, cat: Category, fxs: Expected[]): number | null => colAvg(tool, fxs, cat.cols[0]!)?.avg ?? null;
  const found = (tool: string, fxs: Set<string>, fixture?: string): { c: number; v: number; d: number; tr: number } => {
    const os = outputs.filter((o) => o.tool === tool && !o.error && fxs.has(o.fixture) && (!fixture || o.fixture === fixture));
    return {
      c: os.reduce((a, o) => a + (o.components ?? 0), 0),
      v: os.reduce((a, o) => a + (o.vulnerabilities ?? 0), 0),
      d: os.reduce((a, o) => a + (o.direct ?? 0), 0),
      tr: os.reduce((a, o) => a + (o.transitive ?? 0), 0),
    };
  };
  // 발견 컴포넌트 셀 — 총계 아래 직접·전이 내역(도구가 scope 를 보고할 때만). 매니페스트만 읽어
  // 전이를 못 가리는 도구나 OS 패키지(scope 미상)는 내역을 생략하고 총계만 보인다.
  const foundCompCell = (f: { c: number; d: number; tr: number }): string => {
    const sub = f.d + f.tr > 0 ? `<span class="den2">${L(`direct ${f.d}, transitive ${f.tr}`, `직접 ${f.d}, 간접 ${f.tr}`)}</span>` : "";
    return `<td>${f.c}${sub}</td>`;
  };

  const sections: string[] = [];
  for (const cat of CATEGORIES) {
    const fxs = expected.filter((e) => categoryOf(e) === cat.key);
    if (fxs.length === 0) continue;
    const fxNames = new Set(fxs.map((e) => e.fixture));
    // 평가 항목, 발견 열은 클릭 정렬 대상(sortable). 도구/버전/구분/시간은 제외.
    // 공개 화면은 모든 도구가 오픈소스라 구분 열이 정보를 주지 않는다. 비공개 화면에서만 둔다.
    const sortTh = (label: string): string => `<th class="sortable" tabindex="0" role="button" title="${L("Click to sort by this column", "클릭하면 이 열 기준으로 정렬")}">${esc(label)}</th>`;
    const head = [L("Tool", "도구"), L("Version", "버전"), ...(opts.usePrivate ? [L("Type", "구분")] : [])].map((h) => `<th>${esc(h)}</th>`).join("")
      + cat.cols.map((c) => sortTh(c.h)).join("")
      + (cat.showFound ? sortTh(L("Components found", "발견 컴포넌트")) + sortTh(L("Vulns found", "발견 취약점")) : "")
      + `<th>${L("Avg time", "평균 시간")}</th>`;

    // 이 카테고리에서 어느 열에서도 측정되지 않은 도구(실행 대상이 아니거나 그 평가 항목을 내지 않음)는 행에서 뺀다.
    const ranked = toolUniverse
      .filter((t) => cat.cols.some((c) => colAvg(t, fxs, c) !== null))
      .map((t) => ({ t, key: sortKey(t, cat, fxs) }))
      .sort((a, b) => tieKey(b.key ?? -1) - tieKey(a.key ?? -1));

    const groups = ranked.map(({ t }) => {
      const meta = toolMeta.get(t);
      const outs = outputs.filter((o) => o.tool === t && !o.error && fxNames.has(o.fixture));
      const avgMs = outs.length ? outs.reduce((a, o) => a + o.durationMs, 0) / outs.length : 0;
      const f = found(t, fxNames);
      const axisCells = cat.cols.map((c) => {
        const a = colAvg(t, fxs, c);
        // 취약점 열: 스냅샷과 다른 날짜의 데이터를 쓴 도구는 그 날짜를 함께 적는다(점수 차이가 데이터 시점에서 올 수 있다).
        const dataDate = c.axis === "vulnerability" ? opts.toolDataDates?.[t] : undefined;
        return a ? pctCell(a.avg, { den: a.den, noInput: a.noInput, runError: a.runError, dataDate }) : `<td class="na unsup" title="${L("The tool does not produce this metric or does not accept this category's input", "이 도구가 이 지표를 내지 않거나 이 카테고리 입력을 받지 않는다")}">${L("unsupported", "미지원")}</td>`;
      }).join("");
      const foundCells = cat.showFound ? `${foundCompCell(f)}<td>${f.v}</td>` : "";
      // 버전은 짧게(이미지 digest 등 괄호 안 부가 정보는 툴팁으로).
      const versions = toolVersionSummary(t, outputs, opts.toolsLock);
      const ver = versions.version || (meta?.version ?? "");
      const otherVers = [...versions.others].map(([v, f]) => `<span class="den2">${esc(v)}: ${esc(f.join(", "))}</span>`).join("");
      // 표에는 한 줄로 줄여 적고 전체는 툴팁으로 둔다: 괄호 안 부가 정보(이미지 sha256 해시 등)를 빼고,
      // 하위 패키지 버전을 나열한 경우(이름=버전 목록)는 첫 값만, 버전 대신 도구 이름이 기록된 경우는 "—".
      const base = ver.replace(/\s*\(.*\)\s*$/, "");
      const verShort = base === t || !base ? "—" : base.includes("=") ? (base.split(/\s+/)[0]!.split("=")[1] ?? base) : base;
      const sum = `<tr class="sum"><td class="tool">${toolNameCell(t)}</td><td class="ver"${verShort !== ver ? ` title="${esc(ver)}"` : ""}>${esc(verShort)}${otherVers}</td>${opts.usePrivate ? `<td>${gradeBadge(meta?.grade ?? 1)}</td>` : ""}${axisCells}${foundCells}<td class="ver">${outs.length ? fmtTime(avgMs) : "—"}</td></tr>`;
      return `<tbody class="grp">${sum}</tbody>`;
    }).join("");

    // 매크로 평균 옆에 마이크로 평균과 부트스트랩 95% 구간을 별도 표로 둔다. 개요 표(table.glance)의
    // 칸, 속성, 순서는 외부 사이트가 대조하므로 건드리지 않는다. 행 순서는 개요 표와 같다.
    const statsCtx = { scores, outputs, errored };
    const r4 = (v: number): string => String(Math.round(v * 10000) / 10000);
    // 표시 백분율은 data 속성에 적은 네 자리 값에서 계산한다(0.48496 이 속성 0.485, 표시 48% 로 어긋나지 않게).
    const pct = (v: number): string => `${Math.round(Number(r4(v)) * 100)}%`;
    const statsHead = `<tr><th rowspan="2">${L("Tool", "도구")}</th>${cat.cols.map((c) => `<th colspan="3" class="grp">${esc(c.h)}</th>`).join("")}</tr>`
      + `<tr>${cat.cols.map(() => `<th>${L("Average", "평균")}</th><th>${L("Micro", "마이크로")}</th><th>${L("95% interval", "95% 구간")}</th>`).join("")}</tr>`;
    const statsRows = ranked.map(({ t }) => {
      const cells = cat.cols.map((c) => {
        const st = columnStats(t, fxs, c, statsCtx);
        // 측정되지 않은 칸은 개요 표와 같은 빈 칸 표시(pctCell 의 na)를 쓴다.
        if (!st) return pctCell(undefined).repeat(3);
        const m = st.micro;
        const microSub = !m ? "" : c.micro === "match"
          ? L(`${m.tp} of ${m.tp + m.fn} matched`, `${m.tp + m.fn}개 중 ${m.tp}개 일치`)
          : L(`found ${m.tp} of ${m.tp + m.fn}`, `정답 ${m.tp + m.fn}개 중 ${m.tp}개 검출`) + (m.precision !== undefined ? L(`, ${m.fp} false positives`, `, 과탐 ${m.fp}개`) : "");
        const microCell = m
          ? `<td class="micro" data-micro="${r4(m.value)}">${pct(m.value)}<span class="den2">${esc(microSub)}</span></td>`
          : pctCell(undefined); // 합산할 개수가 없는 지표(대응, 도달성, AI 모델 파일)
        return `<td class="macro" data-macro="${r4(st.macro)}">${pct(st.macro)}</td>${microCell}`
          + `<td class="ci" data-lo="${r4(st.interval.lo)}" data-hi="${r4(st.interval.hi)}" data-n="${st.n}">${Math.round(st.interval.lo * 100)}-${pct(st.interval.hi)}<span class="den2">${L(`${st.n} fixtures`, `검증 대상 ${st.n}개`)}</span></td>`;
      }).join("");
      return `<tr data-tool="${esc(t)}"><td class="tool">${esc(t)}</td>${cells}</tr>`;
    }).join("");
    const statsBlock = `<h3 class="subh">${L("Micro average and 95% interval", "마이크로 평균과 95% 구간")}</h3>`
      + `<p class="meta">${L(
        "Average is the value in the table above (mean of per-fixture scores). Micro pools the matches, false negatives and false positives of the same fixtures and computes the metric once. The 95% interval comes from resampling fixtures (bootstrap, 2,000 resamples, fixed seed). When two tools' intervals overlap, this set of fixtures does not settle their order.",
        "평균은 위 표의 값(검증 대상별 점수의 평균)이다. 마이크로는 같은 검증 대상들의 검출, 미탐, 과탐 개수를 합쳐 한 번에 계산한 값이다. 95% 구간은 검증 대상을 복원 추출로 다시 뽑아 구한다(부트스트랩, 2,000회, 고정 시드). 두 도구의 구간이 겹치면 이 검증 대상 묶음으로는 두 도구의 순위가 정해지지 않는다.",
      )}</p><div class="tscroll"><table class="stats"><thead>${statsHead}</thead><tbody>${statsRows}</tbody></table></div>`;

    // 인접 순위 쌍의 대응 비교. 열마다 매크로 평균 순으로 줄 세우고(같으면 개요 표 순서), 이웃한 두 도구의
    // 차이 구간을 보인다. 차이가 정해지지 않는 이웃은 같은 묶음 번호를 받는다.
    const fmtPt = (v: number): string => { const r = Math.round(v * 100); return `${r > 0 ? "+" : ""}${r}`; };
    const pairTables = cat.cols.map((c) => {
      const order = ranked.map(({ t }, i) => ({ t, i, st: columnStats(t, fxs, c, statsCtx) }))
        .filter((x): x is { t: string; i: number; st: ColumnStats } => x.st !== null)
        .sort((x, y) => tieKey(y.st.macro) - tieKey(x.st.macro) || x.i - y.i);
      if (order.length < 2) return "";
      const macro = new Map(order.map((x) => [x.t, x.st.macro]));
      const rows = adjacentGroups(order.map((x) => x.t), fxs, c, statsCtx).map(({ tool, group, next }, i, all) => {
        const last = i === all.length - 1;
        const diffCell = last ? pctCell(undefined)
          : !next ? `<td class="pd" data-n="0">${L("no common fixture", "공통 검증 대상 없음")}</td>`
          : `<td class="pd" data-diff="${r4(next.diff)}" data-lo="${r4(next.lo)}" data-hi="${r4(next.hi)}" data-n="${next.n}">${fmtPt(next.diff)}${L(" pt", "%p")} (${fmtPt(next.lo)}${L(" to ", "~")}${fmtPt(next.hi)})<span class="den2">${L(`${next.n} common fixtures`, `공통 검증 대상 ${next.n}개`)}</span></td>`;
        const verdict = last ? pctCell(undefined)
          : `<td>${pairSettled(next) ? L("distinguished", "구분됨") : L("not distinguished", "구분되지 않음")}</td>`;
        return `<tr data-tool="${esc(tool)}" data-group="${group}" class="${group % 2 ? "godd" : "geven"}"><td class="g">${group}</td><td class="tool">${esc(tool)}</td><td>${pct(macro.get(tool)!)}</td>${diffCell}${verdict}</tr>`;
      }).join("");
      const head = `<tr><th>${L("Group", "묶음")}</th><th>${L("Tool", "도구")}</th><th>${L("Average", "평균")}</th><th>${L("Difference from next tool (95% interval)", "다음 도구와의 차이(95% 구간)")}</th><th>${L("Verdict", "판정")}</th></tr>`;
      return `<div class="tscroll"><table class="pairs"><caption>${esc(c.h)}</caption><thead>${head}</thead><tbody>${rows}</tbody></table></div>`;
    }).join("");
    const pairBlock = pairTables ? `<h3 class="subh">${L("Adjacent tools compared on common fixtures", "인접 순위 도구의 공통 검증 대상 비교")}</h3>`
      + `<p class="meta">${L(
        "For each metric, tools are ordered by average and each tool is compared with the next one on the fixtures where both have a score. Fixtures are resampled together (paired bootstrap, 2,000 resamples, fixed seed) and the difference of the two averages is recomputed. If its 95% interval contains 0, or only one fixture is common, this sample does not tell the two tools apart, and they share a group number. The difference is computed on common fixtures only, so it can differ from the gap between the two averages shown. Groups link adjacent pairs only, so the first and last tools of a long group may still differ.",
        "지표마다 도구를 평균 순으로 놓고, 각 도구를 바로 다음 도구와 둘 다 점수가 있는 검증 대상에서 비교한다. 검증 대상을 함께 다시 뽑아(대응 부트스트랩, 2,000회, 고정 시드) 두 평균의 차이를 반복 계산한다. 그 95% 구간이 0 을 포함하거나 공통 검증 대상이 하나뿐이면 이 표본으로는 두 도구가 구분되지 않으며, 같은 묶음 번호를 받는다. 차이는 공통 검증 대상만으로 구하므로 표에 보인 두 평균의 차이와 다를 수 있다. 묶음은 인접한 쌍만 보고 잇기 때문에 긴 묶음의 처음과 끝 도구는 서로 구분될 수도 있다.",
      )}</p>${pairTables}` : "";

    // 이 카테고리에 속한 검증 대상(fixture) 소단락. 개요 표가 답하지 못하는 "이 대상에서는 어떤가"를 잇는다.
    // 의존성은 생태계별 행렬과 생태계 구간으로 나눠 보이고, 다른 카테고리는 fixture 블록을 그대로 잇는다.
    const isDep = cat.key === "dependency";
    const blocks = isDep ? ecoSections(fxs, fxBlocks) : fxs.map((e) => fxBlocks.get(e.fixture) ?? "").filter(Boolean).join("");
    sections.push(`<section id="cat-${cat.key}"><h2>${esc(cat.label)}</h2>${specList(catNote(cat.key), "spec cat-note")}`
      + (isDep && opts.depMatrix ? opts.depMatrix : "")
      + `<h3 class="subh">${isDep ? L("All metrics (average over all fixtures)", "전체 지표 (검증 대상 전체 평균)") : L("Overview", "개요")}</h3>`
      + `<p class="meta sortnote">${esc(sortNote(cat))}</p>`
      + `${glanceKey(isDep, opts.usePrivate)}<div class="tscroll"><table class="glance"><thead><tr>${head}</tr></thead>${groups}</table></div>`
      + statsBlock
      + pairBlock
      + (blocks ? `<h3 class="subh">${isDep ? L("Fixtures by ecosystem", "생태계별 검증 대상") : L("Metrics and evidence by fixture", "검증 대상별 지표와 근거")}</h3>`
        + (isDep ? `<dl class="condkey">${(["lock", "nolock", "repo"] as LockCond[]).map((c) => `<dt><span class="fxcond ${c}">${esc(COND_LABEL()[c])}</span></dt><dd>${esc(COND_NOTE()[c].replace(/^[^:]+:\s*/, ""))}</dd>`).join("")}</dl>` : "")
        + `<p class="fxhint">${L("Click a row to expand per-tool metrics with the matches, false negatives and false positives behind them.", "행을 누르면 도구별 지표와 검출, 미탐, 과탐 근거가 펼쳐진다.")}</p>${blocks}` : "")
      + `</section>`);
  }
  return sections.join("\n");
}

// purl 을 드릴다운에서 읽기 좋게 줄인다 — pkg:type/ 접두와 네임스페이스를 떼어 name@version 만 보이고,
// 전체 purl 은 title(툴팁)로 남긴다. 뒤에 붙는 " [license]" 같은 접미는 유지한다.
function pkgLabel(x: string): { short: string; full: string } {
  const m = x.match(/^(\S+)(\s+\[.+\])?$/);
  const purl = m ? m[1]! : x;
  const suffix = m && m[2] ? m[2] : "";
  const seg = purl.replace(/^pkg:[^/]+\//, "").split("?")[0]!.split("/");
  return { short: (seg[seg.length - 1] || purl) + suffix, full: purl };
}

// fixture 심층 블록 — fixture 마다 지표 표와 검출/미탐/과탐 근거를 한 접이식 블록에 담아
// fixture 이름 → 블록 HTML 로 돌려준다. 카테고리 섹션이 자기 fixture 만 골라 이어 붙인다.
// 앵커는 유지한다: 블록은 fx-<fixture>(입력 유형별 참조가 링크), 도구별 근거는 dd-<fixture>-<tool>.
function fixtureBlocks(scores: Score[], outputs: OutputRow[], byName: Map<string, Expected>, privateView: boolean): Map<string, string> {
  const byFixture = new Map<string, Score[]>();
  for (const s of scores) {
    const arr = byFixture.get(s.fixture) ?? [];
    arr.push(s);
    byFixture.set(s.fixture, arr);
  }
  // 모든 도구가 실행 오류로 끝나 점수 행이 하나도 없는 fixture 도 블록을 만든다. 빠지면 ⚠ 오류 행까지 사라져
  // 이번 실행의 실패가 리더보드에서 보이지 않는다.
  for (const o of outputs) if (o.error && byName.has(o.fixture) && !byFixture.has(o.fixture)) byFixture.set(o.fixture, []);
  // 열 제목마다 짧은 설명(sub)을 항상 보이게 두 줄로 달고, 더 긴 풀이는 툴팁(title)에 둔다.
  // 특정 fixture 를 펼쳐 볼 때 섹션 맨 위 범례가 화면 밖이라, 표 자체가 지표 뜻을 설명하게 한다.
  // 표본이 작은 fixture 가 많아(정답 1~3개) 퍼센트는 실제보다 단단한 측정으로 읽힌다.
  // 그래서 개수를 주 표시로 두고, 개수로 표현할 수 없는 파생 지표(F1)에만 퍼센트를 쓴다.
  const COLDEF: [string, string, string][] = LANG === "en" ? [
    ["Tool", "", ""],
    ["Component precision", "correct/all reported", "Reported components that match the ground truth. The denominator is everything the tool reported"],
    ["Recall", "correct/all ground truth", "Ground-truth components the tool found. Same numerator as precision; only the denominator (all ground truth) differs"],
    ["F1", "precision and recall combined, basis for comparison", "Harmonic mean of precision and recall. High only when both are high. The table is sorted by this value"],
    ["Licenses", "matched/compared", "Compared components whose license matches the ground-truth license"],
    ["Vulnerabilities", "correct/all ground truth", "Ground-truth vulnerabilities the tool found"],
    ["Remediation", "offered/fixable", "Ground-truth vulnerabilities with a fixed version for which the tool offered a fixed version"],
    ["Type", "tool and result source", "Reproducible, closed-source tool, or Self-reported"],
    ["Time", "this fixture run", "Time taken to scan this fixture"],
  ] : [
    ["도구", "", ""],
    ["컴포넌트 정밀", "맞은 검출/전체 검출", "도구가 낸 컴포넌트 중 정답과 맞는 개수. 분모는 도구가 낸 전체"],
    ["재현율", "맞은 검출/전체 정답", "정답 컴포넌트 중 도구가 찾은 개수. 분자는 정밀도와 같은 맞은 검출 수, 분모만 정답 전체로 다르다"],
    ["F1", "정밀과 재현의 종합, 비교 기준", "정밀도와 재현율의 조화평균. 둘 다 높아야 높다. 표는 이 값으로 정렬"],
    ["라이선스", "일치/대조한 것", "라이선스를 대조한 컴포넌트 중 정답 라이선스와 맞는 개수"],
    ["취약점", "맞은 검출/전체 정답", "정답 취약점 중 도구가 찾은 개수"],
    ["대응", "제시/고칠 수 있는 것", "고칠 버전이 있는 정답 취약점 중 도구가 고칠 버전을 제시한 개수"],
    ["구분", "도구와 결과 출처", "재현 가능, 소스 비공개 도구, 벤더 자체 보고 중 어디에 해당하는지"],
    ["시간", "이 대상 실행", "이 검증 대상을 스캔하는 데 걸린 시간"],
  ];
  const head = COLDEF.map(([h, sub, t]) =>
    // 보조 설명은 검증 대상마다 같아 반복하지 않고 툴팁으로 둔다.
    t ? `<th class="hint" title="${esc(sub ? `${sub}. ${t}` : t)}">${esc(h)}</th>` : `<th>${esc(h)}</th>`).join("");
  const blocks = new Map<string, string>();
  for (const [fixture, arr] of byFixture) {
    const e = byName.get(fixture);
    // 과탐/미탐 항목의 근거(expected.fpReasons/fnReasons, 정답 작성 시 기록)를 찾아 항목 옆에 보여준다.
    // 라이선스 평가 항목의 미탐 문자열은 "purl 기대[..] 실제[..]" 형태라 첫 토큰(purl)으로 매칭한다.
    const reasonFor = (list: { id: string; reason: string; axis?: Axis }[] | undefined, x: string, axis: Axis): string | undefined => {
      const token = x.split(" ")[0] ?? x;
      for (const r of list ?? []) {
        if (r.axis && r.axis !== axis) continue;
        if (/^(CVE|GHSA|BDSA|NSWG)/i.test(r.id)) {
          if (normalizeVulnId(token) === normalizeVulnId(r.id)) return r.reason;
          continue;
        }
        const kx = componentKey(token, { ignoreVersion: true });
        const kr = componentKey(r.id, { ignoreVersion: true });
        if (kx && kr && kx === kr) return r.reason;
      }
      return undefined;
    };

    // (1) 지표 표 — 도구별 컴포넌트/라이선스/취약점 지표. 도구 이름은 아래 근거 블록으로 링크.
    const tools = toolNames(arr);
    const rowData = tools.map((t) => {
      const comp = arr.find((s) => s.tool === t && s.axis === "component");
      const lic = arr.find((s) => s.tool === t && s.axis === "license");
      const vuln = arr.find((s) => s.tool === t && s.axis === "vulnerability");
      const grade = comp?.grade ?? lic?.grade ?? vuln?.grade ?? 1;
      const sortKey = comp?.metrics.f1 ?? comp?.metrics.recall ?? lic?.metrics.licenseMatchRate ?? vuln?.metrics.recall ?? 0;
      return { t, comp, lic, vuln, grade, sortKey };
    }).sort((a, b) => tieKey(b.sortKey) - tieKey(a.sortKey));
    // 도구별 상세(검출/미탐/과탐 + 관련 분석)를 미리 만든다. 각 지표 행 아래의 접이식 상세 행에 넣는다.
    const byTool = new Map<string, Score[]>();
    for (const s of arr) byTool.set(s.tool, [...(byTool.get(s.tool) ?? []), s]);
    const pill = (x0: string): string => {
      const p = pkgLabel(detailText(x0));
      return `<span class="pkg" title="${esc(p.full)}">${esc(p.short)}</span>`;
    };
    const dlLine = (label: string, xs: string[], cls: string): string =>
      xs.length ? `<div class="dl ${cls}"><b>${label}(${xs.length})</b> <span class="pkgs">${xs.slice(0, 12).map(pill).join("")}${xs.length > 12 ? '<span class="more">…</span>' : ""}</span></div>` : "";
    const reasonedLine = (label: string, cls: string, xs: string[], axis: Axis, list: { id: string; reason: string; axis?: Axis }[] | undefined): string => {
      if (!xs.length) return "";
      const rs = xs.slice(0, 12).map((x) => ({ x, r: reasonFor(list, x, axis) }));
      if (!rs.some((v) => v.r)) return dlLine(label, xs, cls);
      // 근거가 있으면 항목마다 한 줄: [알약] 나머지설명, 근거는 아래 줄로 접어 가독성을 높인다.
      const bodyR = rs.map((v) => {
        const tok = v.x.split(" ")[0]!;
        const rest = v.x.slice(tok.length).trim();
        return `<div class="fpi">${pill(tok)}${rest ? ` <span class="xtra">${esc(detailText(rest))}</span>` : ""}${v.r ? `<span class="rsn">— ${esc(reasonText(v.r))}</span>` : ""}</div>`;
      }).join("");
      return `<div class="dl ${cls}"><b>${label}(${xs.length})</b>${bodyR}${xs.length > 12 ? "<div class='fpi'>…</div>" : ""}</div>`;
    };
    // 입력 미지원 오류로 0점이 된 도구는 이름 옆에 적어 탐지 실패와 구분한다.
    const noInputErr = (tool: string): string => {
      const err = outputs.find((o) => o.tool === tool && o.fixture === fixture && o.error !== undefined && isUnsupportedInputError(o.error))?.error;
      return err ? ` <span class="tag noin" title="${esc(err)}">${L("input unsupported", "입력 미지원")}</span>` : "";
    };
    // 도구가 실패를 보고한 칸(diagnostics.json)은 결과가 일부일 수 있음을 이름 옆에 적는다. 점수는 바꾸지 않는다.
    const partialTag = (tool: string): string => partialResult(tool, fixture, outputs)
      ? ` <span class="tag partial" title="${L("The tool reported a failure during this scan, so its result may be incomplete. The score is computed from what it reported and is not changed by this mark", "도구가 이번 스캔 중 실패를 보고해 결과가 일부일 수 있다. 점수는 도구가 낸 결과로 계산했고 이 표시로 바뀌지 않는다")}">${L("partial failure", "부분 실패")}</span>` : "";
    const detailByTool = new Map<string, string>();
    for (const [tool, ss] of byTool) {
      const inner = ss.map((s) => {
        const d = s.detail;
        return `<div class="dd-item"><div class="dd-h">${esc(s.tool)} (${esc(s.axis)})</div>${dlLine(L("Matched", "검출"), d.truePositives, "tp")}${reasonedLine(L("False negatives", "미탐"), "fn", d.falseNegatives, s.axis, e?.fnReasons)}${reasonedLine(L("False positives", "과탐"), "fp", d.falsePositives, s.axis, e?.fpReasons)}</div>`;
      }).join("");
      const related = ALL_REASONS.filter((r) => {
        if (!r.applies || (r.private && !privateView)) return false;
        const fxOk = !r.applies.fixtures || r.applies.fixtures.includes(fixture);
        const toolOk = !r.applies.tools || r.applies.tools.includes(tool);
        return fxOk && toolOk;
      });
      const relatedHtml = related.length
        ? `<div class="dd-rel">${L("Related analysis", "관련 분석")}: ${related.map((r) => `<a href="analysis.html#${r.id}">${esc(localized(r).title)}</a>`).join(", ")}</div>`
        : "";
      // 투명성: 이 점수를 만든 원시 출력(raw)으로 바로 간다. 공개(raw 가 저장소에 있는) 도구만 링크.
      const rawName = `${fixture}__${tool}.rawbom.json`;
      const rawHtml = existsSync(path.join(PUBLIC_RESULTS, "raw", rawName))
        ? `<div class="dd-rel">${L("Raw output", "원시 출력")}: <a ${repoLinkAttrs(rawHref(rawName))}>${esc(rawName)}</a></div>`
        : "";
      // 발견 총계와 직접/간접 내역 — 도구가 scope 를 보고할 때만 내역이 나온다. 매니페스트만 읽어
      // 간접을 못 가리는 도구나 OS 패키지(scope 미상)는 총계만 보인다.
      const o = outputs.find((x) => x.tool === tool && x.fixture === fixture && !x.error);
      const scope = o && (o.direct ?? 0) + (o.transitive ?? 0) > 0 ? L(` (direct ${o.direct ?? 0}, transitive ${o.transitive ?? 0})`, ` (직접 ${o.direct ?? 0}, 간접 ${o.transitive ?? 0})`) : "";
      const foundHtml = o
        ? `<div class="dd-rel">${L(`Found: ${o.components ?? 0} components${scope}, ${o.vulnerabilities ?? 0} vulnerabilities`, `발견: 컴포넌트 ${o.components ?? 0}${scope}, 취약점 ${o.vulnerabilities ?? 0}`)}</div>`
        : "";
      detailByTool.set(tool, `<div class="dd-tool" id="${ddId(fixture, tool)}">${inner}${foundHtml}${relatedHtml}${rawHtml}</div>`);
    }
    // 각 지표 행(trow) 바로 아래에 숨은 상세 행(dd-row)을 둔다. 행을 클릭하면 그 도구의 상세만 펼쳐진다.
    const body = rowData.map((r) => {
      const ctp = r.comp?.detail.truePositives.length ?? 0;
      const cfp = r.comp?.detail.falsePositives.length ?? 0;
      const cfn = r.comp?.detail.falseNegatives.length ?? 0;
      const compPrec = countCell(r.comp?.metrics.precision, ctp, r.comp ? ctp + cfp : undefined);
      const compRec = countCell(r.comp?.metrics.recall, ctp, r.comp ? ctp + cfn : undefined);
      // 라이선스는 찾은 컴포넌트만 대조하므로, 정답 중 몇 개를 대조했는지를 함께 보인다.
      const licDen = r.lic?.metrics.evaluated;
      const licNum = r.lic && licDen !== undefined ? Math.round((r.lic.metrics.licenseMatchRate ?? 0) * licDen) : undefined;
      const licExp = r.lic?.metrics.expected;
      const lic = r.lic?.metrics.licenseMatchRate !== undefined && licNum !== undefined && licDen !== undefined && licDen > 0 && licExp !== undefined && licExp > licDen
        ? `<td class="cnt">${licNum}<span class="den">/${licDen}</span><span class="den2" title="${L(`Only the ${licDen} components the tool found were compared, out of ${licExp} ground-truth licenses`, `정답 라이선스 ${licExp}개 중 도구가 찾은 컴포넌트 ${licDen}개만 대조했다`)}">${L("truth", "정답")} ${licExp}</span></td>`
        : countCell(r.lic?.metrics.licenseMatchRate, licNum, licDen);
      // 오답 중 라이선스를 아예 내지 않은 수(누락)를 오답과 나눠 보인다. 점수에는 둘 다 오답으로 들어간다.
      const licMiss = r.lic?.metrics.licenseMissing ?? 0;
      const licCell = licMiss > 0
        ? lic.replace(/<\/td>$/, `<span class="den2" title="${L(`Of ${(licDen ?? 0) - (licNum ?? 0)} mismatches, ${licMiss} are missing licenses the tool did not report (scored as mismatches)`, `틀린 ${(licDen ?? 0) - (licNum ?? 0)}개 중 ${licMiss}개는 도구가 라이선스를 내지 않은 누락이다(점수에는 오답으로 들어간다)`)}">${L("missing", "누락")} ${licMiss}</span></td>`)
        : lic;
      const vtp = r.vuln?.detail.truePositives.length ?? 0;
      const vfn = r.vuln?.detail.falseNegatives.length ?? 0;
      const vulnRec = countCell(r.vuln?.metrics.recall, vtp, r.vuln ? vtp + vfn : undefined);
      // 대응은 metrics 에 비율만 있어, 분모(정답 중 고칠 버전이 있는 CVE 수)를 정답에서 세고
      // 분자는 비율로 역산한다. 라이선스(evaluated)와 같은 방식이다.
      const remDen = r.vuln ? new Set(e?.vulnerabilities.filter((v) => v.fixedVersion).map((v) => normalizeVulnId(v.cve))).size : undefined;
      const remRate = r.vuln?.metrics.remediationRate;
      const remNum = remDen !== undefined && remRate !== undefined ? Math.round(remRate * remDen) : undefined;
      const rem = countCell(remRate, remNum, remDen);
      const dur = outputs.find((x) => x.tool === r.t && x.fixture === fixture && !x.error)?.durationMs;
      const metricsRow = `<tr class="trow" tabindex="0" role="button" title="${L("Click to expand matches, false negatives and false positives for this tool", "클릭하면 이 도구의 검출/미탐/과탐을 펼칩니다")}"><td class="tool"><span class="caret">▸</span>${esc(r.t)}${noInputErr(r.t)}${partialTag(r.t)}</td>${compPrec}${compRec}${pct(r.comp?.metrics.f1, "f1")}${licCell}${vulnRec}${rem}<td>${gradeBadge(r.grade)}</td><td class="ver">${dur !== undefined ? fmtTime(dur) : "—"}</td></tr>`;
      const detailRow = `<tr class="dd-row" hidden><td colspan="${COLDEF.length}">${detailByTool.get(r.t) ?? ""}</td></tr>`;
      return metricsRow + detailRow;
    }).join("");
    // 점수 행이 없는데 실행 오류가 기록된 도구 — "도구가 못 하는 것"(진짜 0)과 "이번 실행이
    // 실패한 것"을 구분해, 0 이 아니라 ⚠ 로 따로 보인다(평균에도 들어가지 않는다).
    const scoredTools = new Set(tools);
    const errRows = outputs
      .filter((o) => o.fixture === fixture && o.error && !scoredTools.has(o.tool))
      .map((o) => `<tr class="errrow"><td class="tool">${esc(o.tool)}</td><td class="na err" colspan="${COLDEF.length - 1}" title="${esc(o.error ?? "")}">⚠ ${L("Not scored because of a run error. This is a failure of this run, not a verdict on the tool's capability", "실행 오류로 점수 미산정 — 이번 실행의 실패이지 도구 능력의 판정이 아니다")}</td></tr>`)
      .join("");
    const table = `<table class="fxtbl"><thead><tr>${head}</tr></thead><tbody>${body}${errRows}</tbody></table>`;

    // 접힌 상태에서도 결과가 보이게 대표 지표의 최고 도구와 범위를 한 줄로 단다.
    const mainOf = (s: Score): number | undefined => s.axis === "component" ? s.metrics.f1 ?? s.metrics.recall
      : s.axis === "license" ? s.metrics.licenseMatchRate
      : s.axis === "vulnerability" ? s.metrics.f1 ?? s.metrics.recall
      : s.axis === "reachability" ? s.metrics.notAffectedFiltered ?? s.metrics.affectedKept
      : s.axis === "aibom" ? s.metrics.modelRecall : undefined;
    const AXIS_LABEL: Partial<Record<Axis, string>> = LANG === "en"
      ? { component: "Components", license: "Licenses", vulnerability: "Vulnerabilities", reachability: "Reachability", aibom: "Models found" }
      : { component: "컴포넌트", license: "라이선스", vulnerability: "취약점", reachability: "도달성", aibom: "모델 검출" };
    const mainAxis = (["component", "license", "vulnerability", "reachability", "aibom"] as Axis[]).find((a) => arr.some((s) => s.axis === a && mainOf(s) !== undefined));
    const mv = arr.filter((s) => s.axis === mainAxis).map((s) => ({ t: s.tool, v: mainOf(s) })).filter((x): x is { t: string; v: number } => x.v !== undefined);
    let oneLine = "";
    if (mv.length) {
      const best = Math.max(...mv.map((x) => x.v));
      const worst = Math.min(...mv.map((x) => x.v));
      const leaders = mv.filter((x) => x.v === best).map((x) => x.t);
      const lead = leaders.length > 3 ? L(`${leaders.length} tools`, `${leaders.length}개 도구`) : leaders.join(", ");
      const range = mv.length > 1 && worst !== best ? `${fmt2(worst)}–${fmt2(best)}` : "";
      oneLine = `<span class="fxbest"><span class="fxax">${esc(L(`Best ${AXIS_LABEL[mainAxis!] ?? ""}`, `${AXIS_LABEL[mainAxis!] ?? ""} 최고`))}</span><b class="fxchip ${heatOf(best)}">${fmt2(best)}</b><span class="fxlead" title="${esc(leaders.join(", "))}">${esc(lead)}</span></span>`
        + `<span class="fxrange">${range ? `${L("range", "범위")} ${range}` : ""}</span>`;
    } else {
      oneLine = `<span class="fxbest"></span><span class="fxrange"></span>`;
    }
    // 행 전체가 펼침 단추다. 입력 원본 링크는 펼친 안쪽에 둔다(제목을 누르면 펼쳐지도록).
    const link = e ? fixtureLink(e) : undefined;
    const src = link ? `<a class="fxsrc" ${repoLinkAttrs(link.href)}>${esc(link.label)}</a>` : "";
    blocks.set(fixture, `<details class="fxblock" id="fx-${esc(fixture)}"><summary class="fxrow"><span class="chev" aria-hidden="true"></span><span class="fxname">${esc(fixture)}</span><span class="fxcond"></span>${oneLine}<span class="fxn" title="${L("Number of tools with results for this fixture", "이 검증 대상에서 결과를 취합한 도구 수")}">${L(`${tools.length} tools`, `도구 ${tools.length}`)}</span></summary>`
      + `<div class="fxbody">${src}`
      + (fxDesc(fixture) ? specList(fxDesc(fixture)!, "spec fx-desc") : "")
      + `<div class="fx-metrics">${table}</div>`
      + `</div></details>`);
  }
  return blocks;
}

// ── 비공개 검증 대조(비공개 전용) ───────────────────────────────────
// 같은 카테고리, 같은 평가 항목의 공개 fixture 평균과 비공개 검증 평균을 도구별로 나란히 놓는다.
// 공개에서만 높으면 공개 fixture 에 맞춘(과적합) 신호다. 차이 0.2 이상을 경고로 표시한다.
// 카테고리를 맞추는 이유: 공개 평균에 이미지, 바이너리까지 섞으면 holdout(예: 의존성 2종)과
// 모집단이 달라 구성 차이가 과적합 신호로 오검출된다.
function holdoutSection(main: Score[], holdout: Score[], mainByName: Map<string, Expected>, holdoutByName: Map<string, Expected>): string {
  if (!holdout.length) return "";
  const metricOf = (s: Score): number | undefined =>
    s.axis === "component" ? (s.metrics.f1 ?? s.metrics.recall)
      : s.axis === "license" ? s.metrics.licenseMatchRate
        : s.axis === "vulnerability" ? s.metrics.recall
          : undefined;
  // 대응쌍 비교: 비공개 검증 fixture(holdout) 의 counterpart(같은 유형의 공개 fixture)와만 비교한다.
  // 전체 평균이나 카테고리 평균은 표본 구성 차이(예: 미지원 입력 비율)가 과적합 신호로
  // 오검출되지만, 같은 유형의 쌍끼리는 그 차이가 상쇄된다.
  const pairs = [...holdoutByName.values()].filter((e) => e.counterpart && mainByName.has(e.counterpart));
  const val = (list: Score[], tool: string, fixture: string, axis: Axis): number | null => {
    const s = list.find((x) => x.tool === tool && x.fixture === fixture && x.axis === axis);
    const v = s ? metricOf(s) : undefined;
    return v === undefined ? null : v;
  };
  const keys = [...new Set(holdout.map((s) => `${s.tool}|${s.axis}`))].sort();
  const rows = keys.map((k) => {
    const [tool, axis] = k.split("|") as [string, Axis];
    // 대응쌍마다 (공개, holdout) 값을 모아 평균한다. 한쪽이라도 없는 쌍은 제외.
    const both = pairs.map((e) => ({ m: val(main, tool, e.counterpart!, axis), h: val(holdout, tool, e.fixture, axis) }))
      .filter((x): x is { m: number; h: number } => x.m !== null && x.h !== null);
    if (!both.length) return "";
    const mAvg = both.reduce((a, x) => a + x.m, 0) / both.length;
    const hAvg = both.reduce((a, x) => a + x.h, 0) / both.length;
    const gap = mAvg - hAvg;
    const warn = gap >= 0.2;
    const gapCell = `<td${warn ? ' class="hold-warn"' : ""}>${gap >= 0 ? "+" : ""}${Math.round(gap * 100)}%p${warn ? L(" overfitting signal", " 과적합 신호") : ""}</td>`;
    return `<tr><td class="tool">${esc(tool)}</td><td>${esc(axis)}</td><td>${both.length}</td>${pct(mAvg)}${pct(hAvg)}${gapCell}</tr>`;
  }).join("");
  const spec: Spec = LANG === "en" ? [
    ["Comparison", "Private validation fixtures against public fixtures of the same type (pairs)"],
    ["Why pairs", "Overall averages misreport sample composition differences as overfitting"],
    ["Verdict", "A public score 20 percentage points or more higher signals fitting to the public fixtures"],
    ["Private", "Inputs, ground truth and individual scores of private validation fixtures are not published"],
  ] : [
    ["비교", "비공개 검증 대상과 같은 유형의 공개 검증 대상(대응쌍)"],
    ["쌍 비교 이유", "전체 평균은 표본 구성 차이가 과적합 신호로 오검출된다"],
    ["판정", "공개 쪽이 20%p 이상 높으면 공개 검증 대상에 맞춘 신호"],
    ["비공개", "비공개 검증 대상의 입력과 정답, 개별 점수는 공개하지 않는다"],
  ];
  const ths = LANG === "en" ? ["Tool", "Axis", "Pairs", "Public (paired)", "Private validation", "Gap"] : ["도구", "평가 항목", "대응쌍", "공개(대응)", "비공개 검증", "차이"];
  return `<section><h2>${L("Private validation comparison (overfitting check)", "비공개 검증 대조 (과적합 확인)")}</h2>${specList(spec)}<div class="tscroll"><table><thead><tr>${ths.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div></section>`;
}

// ── analysis: 도구 동작 + 100% 미만 공통 원인 ──────────────────
// applies: 이 분석이 해당하는 (fixture, 도구) 범위 — 드릴다운이 "관련 분석" 링크를 다는 기준.
// fixtures 와 tools 를 둘 다 주면 둘 다 맞아야 하고, 하나만 주면 그것만 본다. 없으면 링크하지 않는다.
interface Reason { id: string; title: string; summary: string; points: Spec; private?: boolean; applies?: { fixtures?: string[]; tools?: string[] } }

// 지표와 채점 규칙 — 분석 탭 첫 절. 메인에서 걷어낸 "읽는 법"이 여기로 모인다.
// REASONS(원인)와 달리 드릴다운 링크 대상이 아니라 항상 전부 보인다.
const RULES: { id: string; title: string; summary: string; points: Spec }[] = [
  {
    id: "metrics", title: "지표", summary: "도구가 낸 결과를 실제 빌드 결과에서 도출한 정답과 대조해 잰다. 정확도 지표 다섯 가지와, 이번 회차에 생긴 도달성과 AI 모델 파일 지표가 있다.",
    points: [
      ["정밀도", "도구가 낸 것 중 맞은 비율. 과탐이 많으면 하락"],
      ["재현율", "정답 중 찾은 비율. 미탐이 많으면 하락"],
      ["F1", "정밀도와 재현율의 조화평균. 도구 비교의 기준"],
      ["라이선스 일치율", "도구가 찾은 컴포넌트 중 정답 라이선스를 계열 수준에서 맞춘 비율. 찾지 못한 컴포넌트는 컴포넌트 평가 항목에서 감점하므로 여기서는 세지 않는다"],
      ["대응", "정답 취약점 중 고칠 버전까지 제시한 비율"],
      ["호출 취약점 유지", "도달성. 실제로 호출되는 취약점(affected) 중 도구가 영향 있음으로 남긴 비율. 1 미만이면 실제 위험을 숨긴 것이다"],
      ["미호출 취약점 거름", "도달성. 호출되지 않거나 링크되지 않은 취약점(not_affected) 중 도구가 거른 비율. 그 패키지를 찾았을 때만 인정한다"],
      ["모델 검출, 형식 식별", "AI 모델 파일. 모델을 구성요소로 찾은 비율과 형식까지 맞힌 비율"],
      ["위험 직렬화 탐지", "AI 모델 파일. 로드할 때 코드가 실행되는 파일 중 위험으로 표시한 비율"],
      ["해석 예", "정답 31개 중 3개만 찾고 그 3개가 다 맞으면 정밀은 3/3 이지만 재현은 3/31 이고 F1 은 18%. 정밀만으로는 도구를 비교할 수 없다"],
      ["표본 크기", "표에는 비율 대신 개수를 적는다. 정답이 몇 개인지 보이지 않으면 3개 중 3개와 42개 중 42개가 똑같이 100% 로 읽힌다"],
    ],
  },
  {
    id: "sbom-quality", title: "SBOM 품질", summary: "CISA 2026 SBOM 최소 요소(문서 버전 2.1, 2026-07-29)의 데이터 필드를 도구 출력이 얼마나 채우는지 잰다. 정답과 대조하지 않는 결정적 검사라 정확도 지표와 섞지 않는다.",
    points: [
      ["대상", "CycloneDX 를 내는 도구의 원시 출력. 다른 형식(grype, osv-scanner, dependency-check 의 자체 JSON)은 재지 않는다"],
      ["메타 항목", "작성자, 작성자 서명, 데이터 형식, 생성 맥락(lifecycles), 시각, 도구 이름, 도구 버전, SBOM 버전. 문서마다 있음과 없음"],
      ["구성요소 항목", "생산자(supplier 또는 manufacturer), 해시(알고리즘과 값), 식별자, 식별자 문법(purl-spec), 라이선스, 이름, 버전, 의존 관계. 구성요소 중 채운 비율"],
      ["종합", "16개 항목의 평균. CISA 17개 필드에서 데이터 형식 이름과 버전, 해시 값과 알고리즘을 각각 한 항목으로 묶고 식별자 문법을 더했다"],
      ["한계", "채웠는지만 보고 값이 맞는지는 보지 않는다. 값의 정확도는 컴포넌트, 라이선스 지표가 잰다. 파일 항목(type file)은 구성요소에서 뺀다. 구성요소가 하나도 없는 출력은 잴 대상이 없어 품질 집계에서 뺀다(구성요소를 못 낸 것은 정확도 지표가 잡는다)"],
    ],
  },
  {
    id: "ground-truth", title: "정답 기준", summary: "정답은 배포물의 실제 빌드 결과다.",
    points: [
      ["근거", "SBOM 의 목적이 배포한 소프트웨어에 실제로 무엇이 들어있는지 알아 취약점에 대응하는 것"],
      ["작성과 검증", "AI 에이전트가 빌드 타깃의 실제 링크와 설치 결과에서 도출해 작성하고, 정답 작성과 분리된 에이전트가 재도출 스크립트로 검증했다. 사람이 검토한 기록은 아직 없다. 플랫폼 조건부로 링크되지 않는 것은 제외"],
      ["낮은 정밀도", "선언만 되고 실제 빌드에 안 들어가는 것까지 내면 정밀도가 낮아진다. 도구 결함이 아니라 소스에 적힌 대로 낸 것이며, 목적 기준으로는 정당한 평가다"],
      ["취약점 정밀도", "정답이 그 검증 대상의 적용 CVE 를 전부 담을 때만 채점한다(vulnComplete). 아니면 재현율만 본다"],
    ],
  },
  {
    id: "grade-tiers", title: "도구 구분과 재현성", summary: "도구가 무엇이고 결과가 어디서 왔는지로 셋으로 나눈다. 재현 가능성은 여기서 따라온다.",
    points: [
      ["재현 가능", "오픈소스 도구를 우리가 직접 실행한다. 누구나 같은 버전으로 재현할 수 있고, 공개 리더보드의 순위 표에는 이것만 싣는다"],
      ["소스 비공개 도구", "소스가 공개되지 않은 도구(상용 제품, 무료로 제공되지만 소스가 닫힌 서비스). 계정이나 라이선스 보유자가 자기 환경에서 실행한다. 외부 재현이 어렵고 결과는 공개하지 않는다"],
      ["벤더 자체 보고", "벤더가 제출한 원시 출력을 벤치마크 코드로 재채점한다. 도구 자체는 오픈소스여도 실행을 우리가 하지 않아 독립 재현은 안 된다"],
    ],
  },
  {
    id: "notation", title: "표기", summary: "개수를 주 표시로 쓰고, 개수로 적을 수 없는 자리에만 퍼센트를 쓴다.",
    points: [
      ["개수를 쓰는 이유", "정답이 1~3개인 검증 대상이 많다. 퍼센트로 적으면 표본 크기가 지워져 '1개 중 1개'가 100% 로 읽히고, 도구가 일반적으로 완벽하다는 인상을 준다"],
      ["검증 대상별 표", "맞은 개수/전체 개수로 적는다. F1 만 퍼센트다 — 정밀도와 재현율을 합친 파생 지표라 개수로 표현할 수 없다"],
      ["카테고리 표", "여러 검증 대상을 합치는 자리라 퍼센트를 쓰되, 그 퍼센트가 걸친 정답 개수를 함께 적는다"],
      ["0%", "측정 대상인데 결과가 없음"],
      ["—", "측정 대상이 아니거나 잴 대상이 없음(검출 0건의 정밀도 등)"],
      ["⚠", "실행 오류로 점수가 남지 않음. 평균에서 제외. 다시 실행해도 오류면 0 으로 평균에 넣고 실행 오류 n 으로 표시"],
      ["종합 없음", "카테고리 표에는 평가 항목을 평균한 종합 열이 없다. 의존성은 도구마다 값이 있는 평가 항목 수가 달라 평균이 도구 사이에 비교되지 않고, 도달성과 AI 모델 파일은 성질이 다른 열을 섞게 되며, 열이 하나인 카테고리는 종합이 그 열과 같다. 표는 첫 열로 정렬하고 순위는 열마다 읽는다. SBOM 품질 표의 종합은 정답 대조가 아닌 항목 충족률의 평균이다"],
    ],
  },
];

// 비공개 도구에 관한 특성, 링크, 원인 항목은 공개 코드에 두지 않는다. 비공개 오버레이
// (adapters/private/site-extra, gitignore)가 있으면 비공개 보기에서만 합친다(어댑터 오버레이와 같은 방식).
let EXTRA: { TRAITS: Record<string, string>; URLS: Record<string, string>; REASONS: Reason[] } = { TRAITS: {}, URLS: {}, REASONS: [] };
let ALL_REASONS: Reason[] = [];
/** 현재 언어의 제목, 요약, 항목. 영어 문구가 없는 항목(비공개 오버레이)은 원문을 쓴다. */
function localized<T extends { id: string; title: string; summary: string; points: Spec }>(r: T): T {
  const en = LANG === "en" ? TEXT_EN[r.id] : undefined;
  return en ? { ...r, ...en } : r;
}
async function loadSiteExtra(usePrivate: boolean): Promise<void> {
  EXTRA = { TRAITS: {}, URLS: {}, REASONS: [] };
  if (usePrivate) {
    try {
      // 지정자를 런타임에 조립해 공개 환경(오버레이 없음)에서 tsc 가 모듈 부재로 실패하지 않게 한다.
      const mod = (await import(["..", "adapters", "private", "site-extra.js"].join("/"))) as Partial<typeof EXTRA>;
      EXTRA = { TRAITS: mod.TRAITS ?? {}, URLS: mod.URLS ?? {}, REASONS: mod.REASONS ?? [] };
    } catch {
      /* 오버레이 없음 */
    }
  }
  ALL_REASONS = [...REASONS, ...EXTRA.REASONS];
}

const REASONS: Reason[] = [
  {
    id: "manifest-parser", applies: { tools: ["syft", "trivy", "grype", "osv-scanner", "dependency-check"], fixtures: ["py-pinned", "py-range", "gradle-nolock", "npm-nolock", "go-mod", "rust-cargo"] },
    title: "매니페스트 파서: 못 푸는 것과 과포함", summary: "선언 파일과 lockfile 을 읽는 도구는 두 방향으로 실제 빌드 결과와 어긋난다.",
    points: [
      ["대상", "syft, trivy, grype 등 파일을 읽는 도구"],
      ["못 푸는 쪽", "추상 범위(py-range 의 flask>=2.0)나 빌드로만 간접 의존성이 풀리는 Gradle(gradle-nolock)에서 버전이 확정되지 않아 컴포넌트를 못 낸다. 재현율 0"],
      ["과포함 쪽", "선언만 되고 실제 빌드에 링크되지 않는 것(go-mod 의 windows 전용 mousetrap)까지 내 정밀도가 낮아진다"],
      ["대비", "설치와 빌드를 해석하는 bomlens, cdxgen 은 양쪽에서 유리하다. osv-scanner 는 정적 범위 해석"],
    ],
  },
  {
    id: "go-mod-build-result", applies: { fixtures: ["go-mod"] },
    title: "go-mod: 정답은 실제 빌드 결과", summary: "빌드 타깃 linux/amd64 에 실제 링크되는 것만 정답으로 잡았다.",
    points: [
      ["정답", "cobra, pflag. mousetrap 은 cobra 가 windows 에서만 import 하는 전용 간접 의존성이라 제외"],
      ["검증", "GOOS=linux go list -deps 로 확인하고, windows 빌드에는 포함됨을 대조"],
      ["결과", "go.sum 선언에는 mousetrap 이 있어 매니페스트 파서가 과포함(syft, trivy, osv-scanner 등). 빌드를 해석하는 cdxgen, bomlens 는 과포함하지 않는다"],
      ["함의", "SBOM 의 목적이 배포물 구성이므로 후자가 옳다. 목적 기준 채점의 변별이 드러나는 자리"],
    ],
  },
  {
    id: "lockfile-convergence", applies: { fixtures: ["node-lock", "gradle-lock"] },
    title: "lockfile 이 있으면 도구가 수렴한다", summary: "간접 의존성까지 버전이 고정돼 있으면 대부분 도구가 같은 결과를 낸다.",
    points: [
      ["관찰", "node-lock, gradle-lock 에서는 매니페스트 파서도 간접 의존성까지 잡는다"],
      ["함의", "도구 차이는 lockfile 이 없는 입력에서만 드러난다"],
    ],
  },
  {
    id: "gradle-bom", applies: { fixtures: ["gradle-lock", "gradle-nolock"] },
    title: "gradle BOM constraint 과탐 (jackson-bom)", summary: "의존성 관리용 메타데이터를 실제 컴포넌트로 올리는 과탐이다.",
    points: [
      ["관찰", "jackson-bom 을 컴포넌트로 내는 도구(ORT, lockfile 을 읽는 도구 등)는 그만큼 정밀도가 낮아진다. bomlens, cdxgen 은 내지 않는다"],
      ["원인", "Gradle 의존성 그래프에 BOM(Bill of Materials) constraint 가 들어 있다"],
      ["정답", "BOM 은 의존성 관리 메타데이터로 보고 제외"],
      ["범위", "gradle-lock, gradle-nolock"],
    ],
  },
  {
    id: "grype-components", applies: { tools: ["grype"] },
    title: "grype 의 컴포넌트는 취약점 매칭의 부산물", summary: "grype 는 SBOM 생성기가 아니라 취약점 매처다.",
    points: [
      ["원인", "출력에 전체 artifacts 가 없고 matches(취약점)만 있어, 어댑터가 취약점 매칭된 패키지만 컴포넌트로 잡는다"],
      ["결과", "container-image 에서 syft, trivy 는 패키지 전체를 내지만 grype 는 취약한 것만 낸다"],
      ["채점", "전체 구성 목록이 아니므로 컴포넌트 평가 항목에서는 채점하지 않고 취약점 평가 항목만 채점한다"],
    ],
  },
  {
    id: "distro-vs-upstream", applies: { fixtures: ["container-image", "image-debian-backport"], tools: ["trivy", "grype"] },
    title: "컨테이너 취약점: 배포판 보안 데이터베이스와 상위 버전 매칭", summary: "배포판 패키지는 버전을 올리지 않고 취약점만 고치는 백포트 패치가 흔하다.",
    points: [
      ["갈림", "배포판 보안 데이터베이스를 따르는 도구는 백포트를 반영해 정확하고, 상위 버전 범위로 매칭하는 도구는 이미 고쳐진 CVE 까지 보고해 과탐한다"],
      ["Alpine", "container-image 에서 trivy 0건 대 grype 14건. 이 차이를 처음 관찰한 자리"],
      ["Debian", "image-debian-backport 에서는 둘 다 tracker 계열 데이터를 써 정답 CVE 를 모두 찾고, 대응도 백포트 리비전으로 제시한다. 정밀도는 리더보드 표를 본다"],
    ],
  },
  {
    id: "osv-debian-offline", applies: { fixtures: ["image-debian-backport"], tools: ["osv-scanner"] },
    title: "osv-scanner 의 Debian 측정: 캐시 한계로 못 재던 것을 재게 되기까지", summary: "1회차에는 측정 자체가 불가능했고, 2회차 동결에서 측정할 수 있게 됐다.",
    points: [
      ["1회차", "2026-06-30 스냅샷에서는 오프라인 캐시에 Debian 생태계가 없어 측정 불가. 도구 결함이 아니라 동결 캐시의 한계"],
      ["2회차", "2026-07-03 동결에서 refresh 가 image fixture 생태계까지 적재하도록 개선"],
      ["정규화", "배포판 레코드 식별자(DEBIAN-CVE-*, DSA 의 상위 프로젝트 연결)를 CVE 로 환원"],
      ["2026-07 회차 관찰", "취약점 정밀도와 재현율 1.0, 대응 1.0 으로 배포판 보안 데이터베이스 계열과 나란했다. 컴포넌트는 소스 패키지 이름 보고 특성으로 0.667 이었다"],
      ["2026-10 회차 관찰", "65건 정답에서도 정밀도와 재현율 1.0. OSV 가 서로 다른 GHSA 를 별칭으로 묶는 경우가 생겨, 어댑터가 레코드 별칭의 CVE 를 모두 반영하도록 고쳤다"],
    ],
  },
  {
    id: "bomlens-os-vuln-zero", applies: { fixtures: ["image-debian-backport"], tools: ["bomlens"] },
    title: "bomlens 의 OS 패키지 취약점: 0 에서 전수 검출로", summary: "벤치마크의 이슈 보고로 결함 두 건이 차례로 규명, 수정됐다.",
    points: [
      ["최초 관찰", "image-debian-backport 에서 bomlens 취약점 0. 독립 실행한 trivy 는 42건"],
      ["1차 원인", "Trivy 가 배포판 보안 권고 조회용 소스 패키지 이름을 자기 SBOM 전용 속성(aquasecurity:trivy:SrcName)에서만 읽어 syft 계열 SBOM 재스캔이 조용히 0건. 정규화 단계에서 purl 로부터 속성을 주입해 수정(sbom-tools PR #311). alpine 경로도 같은 원인"],
      ["2차 원인", "파이프라인이 만드는 BOM 이 CycloneDX 1.7 인데 내부 Trivy 가 1.6 까지만 디코드해 실패가 경고로 삼켜짐. 1.7 디코드(PR #325)와 실패 가시성 개선(PR #326)으로 수정"],
      ["2026-07 회차 관찰", "재스캔에서 42/42(정밀도, 재현율 1.0), 대응 1.0"],
      ["2026-10 회차 관찰", "정답이 65건으로 늘었고(Debian 추적기로 확인한 2026 CVE 23건 추가) 65/65 재현, 정밀도 0.985. 과탐 1건은 CVE 가 아닌 Debian LTS 권고 번호(DLA-4792-1)로, 같은 엔진의 trivy 도 같다"],
      ["함의", "내부 엔진이 같아도 실제 도구로 측정하는 원칙이 도구 개선으로 이어진 사례. 상세는 docs/bomlens-os-vuln-issue.md"],
    ],
  },
  {
    id: "reach-verdicts", applies: { fixtures: ["go-reach-called", "go-reach-uncalled", "go-reach-called-bin", "go-reach-uncalled-bin"] },
    title: "도달성: 판정은 세 도구가 내고, 방식이 다르다", summary: "호출되지 않는 취약점을 거르는 도구는 osv-scanner, bomlens, grype 다.",
    points: [
      ["osv-scanner", "소스에서 Go 호출 분석(--call-analysis=go)으로 함수 단위 판정. 소스 두 fixture 모두 맞힘. 바이너리 입력은 받지 않는다"],
      ["grype", "바이너리에서 심볼과 링크된 패키지로 거른다. 바이너리 두 fixture 는 맞히고, 소스에서는 거르지 않는다"],
      ["bomlens", "--reachability 로 govulncheck 를 돌려, 소스는 호출 그래프로, 바이너리는 심볼로 판정한다. 네 fixture 모두 맞힘(1.13.4, 그 전 판은 판정 기능이 없었다)"],
      ["판정 없음", "trivy 는 보고한 것을 모두 영향 있음으로 낸다"],
      ["채점 규칙", "보고하지 않은 것을 거른 것으로 인정하려면 그 패키지를 찾았어야 한다(못 본 것은 미검출)"],
    ],
  },
  {
    id: "aibom-pickle", applies: { fixtures: ["aibom-model-files"] },
    title: "AI 모델 파일: 위험 직렬화 구분에서 갈린다", summary: "두 도구 모두 6종을 찾고 형식을 맞히며, 일반 pickle 을 위험으로 표시하는지에서 차이가 난다.",
    points: [
      ["cdxgen", "AI 유형(-t ai)에서 6종을 모두 찾고 형식을 맞힌다. 위험 직렬화 2개는 표시하지만 일반 pickle 도 위험으로 표시해 위험 직렬화 정밀도가 낮다"],
      ["bomlens", "파일마다 --model-file 로 6종을 모두 식별하고, picklescan 결과로 위험 직렬화 2개를 unsafe, 일반 pickle 을 clean 으로 구분한다"],
      ["정답 기준", "형식이 pickle 이라는 사실만으로는 위험으로 보지 않는다. 로드할 때 코드가 실행되는 내용이 있어야 위험이다"],
    ],
  },
  {
    id: "syft-no-vuln", applies: { tools: ["syft"] },
    title: "syft 는 취약점을 내지 않는다", summary: "SBOM 생성 전용이라 취약점 평가 항목은 미지원이며 평균에서 빠진다.",
    points: [
      ["선언", "produces = component, license"],
      ["취약점", "trivy, grype, osv-scanner, dependency-check 등 매처의 몫"],
    ],
  },
  {
    id: "non-cve-id", applies: { fixtures: ["npm-vuln-pinned"] },
    title: "CVE 가 아닌 식별자는 별칭으로 인정한다", summary: "같은 취약점을 다른 식별자 체계로 보고한 것을 미탐과 과탐으로 이중 벌점하지 않는다.",
    points: [
      ["사정", "일부 도구는 GHSA, NSWG-ECO-516 같은 식별자로 보고한다"],
      ["규칙", "정답의 각 CVE 에 별칭(aliases)을 기록해 두고 별칭 일치를 정탐으로 인정"],
      ["사례", "npm-vuln-pinned 에서 dependency-check(NPM Audit 경로, GHSA 만 보고)가 재현율 1, 정밀도 1. 고칠 버전은 주지 않아 대응 0"],
      ["한계", "별칭이 확인되지 않는 식별자는 과탐으로 남는다. NSWG-ECO-516 은 근거를 확인해 CVE-2020-8203 의 별칭으로 인정했다(trivy, bomlens 정밀도 1)"],
    ],
  },
  {
    id: "jvm-scope", applies: { tools: ["bomlens"], fixtures: ["gradle-nolock", "java-maven"] },
    title: "BomLens 가 JVM 직접 의존성을 간접으로 오분류 (수정됨)", summary: "sbom-tools 에 전달돼 수정된 건이다. 아래는 이전 버전 관찰의 기록이다.",
    points: [
      ["관찰", "Maven, Gradle 에서 직접 의존성을 모두 transitive 로 표시. npm 은 정상이고 cdxgen 직접 실행도 정상"],
      ["원인", "build-prep 의 JVM 빌드 경로에서 scope 신호가 손실"],
      ["영향", "점수(버전 매칭)에는 무관하나 SBOM 의 scope 정확성에 영향"],
      ["경과", "재측정에서 gradle-nolock, java-maven 의 직접 의존성이 0에서 1로(jackson-databind, log4j-core). 상세는 docs/bomlens-jvm-scope-issue.md"],
    ],
  },
  {
    id: "tool-provenance", title: "같은 엔진의 일치는 독립 검증이 아니다", summary: "도구가 내부적으로 다른 도구의 엔진을 쓰는 경우가 있다.",
    points: [
      ["bomlens", "취약점은 Trivy native 출력에서 온다"],
      ["grype", "컴포넌트는 내장 syft 에서 온다"],
      ["함의", "같은 엔진을 공유하는 도구가 같은 결과를 내는 것은 교차 검증이 아니다. docs/methodology.md 참조"],
    ],
  },
  {
    id: "file-license-scancode", applies: { fixtures: ["src-licenses", "license-mix"] },
    title: "파일 단위 라이선스는 파일을 직접 스캔하는 도구만 검출한다", summary: "매니페스트가 없는 순수 소스는 파일 헤더의 라이선스를 읽어야 한다.",
    points: [
      ["대상", "소스코드 카테고리(src-licenses, license-mix)"],
      ["검출", "scancode(순수 파일 스캔), bomlens(--deep-license, 내부 ScanCode). 모두 1.0"],
      ["미검출", "syft, trivy, grype, osv-scanner, cdxgen, dependency-check 는 패키지 기반이라 컴포넌트가 0 이면 라이선스도 0"],
      ["경과", "bomlens 는 opt-in 이미지(SBOM_DEEP_LICENSE=true)가 빌드(libicu-dev 누락)와 실행(libarchive, libmagic 심볼)에서 깨져 실패했다. 이슈 보고 후 수정돼 재측정에서 정상 검출(docs/bomlens-deep-license-issue.md)"],
      ["함의", "내부 엔진이 ScanCode 라도 실제 도구로 측정했기에 통합 버그가 드러났다"],
    ],
  },
  {
    id: "bomlens-range-dup", applies: { tools: ["bomlens"], fixtures: ["py-range"] },
    title: "bomlens 의 범위 의존성 이중 계상 (수정됨)", summary: "매니페스트 하한과 설치 버전을 병합 없이 둘 다 내던 문제다.",
    points: [
      ["이전 관찰", "flask>=2.0 에서 하한(flask@2.0)과 설치 버전(flask@3.1.3)을 둘 다 컴포넌트로 내고, 하한 구버전에 취약점을 매겨 과탐. BOM 근거상 두 버전 다 requirements.txt 출처"],
      ["수정", "설치 버전이 확정되면 versionSpecifiers 를 가진 매니페스트 하한을 제거하고 의존성 그래프를 정리한다. pkg:pypi 한정이고 npm, maven 의 다이아몬드 의존성은 보존"],
      ["결과", "py-range 컴포넌트 16에서 12로(하한 4개 제거), 취약점 21에서 0으로"],
      ["상세", "docs/bomlens-range-duplicate-issue.md"],
    ],
  },
  {
    id: "image-scan", applies: { fixtures: ["container-image"] },
    title: "컨테이너 이미지 스캔: 커버리지와 purl 표기가 갈린다", summary: "같은 이미지를 두고 도구마다 검출 범위와 식별자 표기가 다르다.",
    points: [
      ["완전", "syft, trivy 가 apk 15/15. bomlens 는 내부 syft 로 동일하게 15/15(통합 이상 없음을 실측으로 확인)"],
      ["과탐", "cdxgen 은 재현율 1 이다. 이미지의 파일 항목(type: file)도 내지만 이번 회차부터 컴포넌트로 세지 않는다. 남은 과탐 4개는 설치된 패키지의 원본 소스 패키지(openssl 등)를 별도 구성요소로 낸 것이라 정밀도 0.79"],
      ["분해 차이", "osv-scanner 는 apk 를 syft 와 다르게 분해하고(libc-dev 대 libc-utils) purl 도 비표준(pkg:alpine:v3.18/)이라 2026-07 회차에는 6/15 였다. 어댑터에서 표준 pkg:apk/alpine/ 로 정규화한 뒤에는 15/15"],
      ["완전(추가)", "osv-scalibr 도 15/15"],
      ["부산물", "grype 는 취약점 매처라 취약점 있는 패키지만 낸다(컴포넌트는 채점하지 않음)"],
      ["미지원", "dependency-check, scancode 는 이미지 입력을 지원하지 않아 이 카테고리에서 빠진다"],
    ],
  },
];

// 운영자의 이해관계 공개(README 와 같은 내용). 결과를 읽기 전에 보이도록 머리말 바로 아래에 둔다.
const COI = (): string => LANG === "en"
  ? `<p class="coi"><b>Operator's conflict of interest</b> The operator is a maintainer of OWASP BomLens, one of the measured tools. To keep results from leaning toward it, scoring axes are taken from public standards, every round measures the public releases of all tools under the same conditions, ground truth comes from actual build results rather than tool output, and all raw outputs behind the scores are published. The operator also uses the public fixtures to fix BomLens; the results summary of each round shows every tool's average on existing fixtures next to its average on new ones.</p><p class="coi"><b>How to read and cite</b> Results describe the listed tool versions on these fixtures under this round's conditions, not a general ranking for choosing a product. When citing a number, give the round and the tool version, and do not compare numbers across rounds directly, because fixtures, ground truth and tools change between rounds. To cite the benchmark itself, use <a href="${REPO_URL}/blob/main/CITATION.cff" target="_blank" rel="noopener">CITATION.cff</a>. Ground truth and scores are licensed under <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener">CC BY 4.0</a>; credit them as "SCA Bench (sca-bench), round, tool and version, https://sca-bench.github.io/leaderboard/, CC BY 4.0". Raw tool outputs are not covered and keep the terms of each tool and its data sources (<a href="${docHref("results/public/README.md")}" target="_blank" rel="noopener">details</a>).</p>`
  : `<p class="coi"><b>운영자의 이해관계</b> 운영자는 측정 대상 도구 중 하나인 OWASP BomLens의 메인테이너다. 결과가 기울지 않도록 평가 항목은 공개 표준에서 고르고, 회차마다 모든 도구의 공개 릴리스를 같은 조건으로 재며, 정답은 도구 출력이 아니라 실제 빌드 결과로 정하고, 점수를 만든 원시 출력을 모두 공개한다. 운영자는 공개 fixture 를 BomLens 를 고치는 데도 쓰므로, 회차마다 결과 요약에 도구별로 기존 fixture 평균과 새 fixture 평균을 함께 공개한다.</p><p class="coi"><b>읽는 법과 인용</b> 결과는 이 회차의 조건에서 이 fixture 들에 대해 표시된 도구 버전이 낸 값이며, 제품을 고르기 위한 일반 순위가 아니다. 수치를 인용할 때는 회차와 도구 버전을 함께 밝히고, 회차가 바뀌면 fixture, 정답, 도구가 달라지므로 회차 간 수치를 직접 비교하지 않는다. 벤치마크 자체를 인용할 때는 <a href="${REPO_URL}/blob/main/CITATION.cff" target="_blank" rel="noopener">CITATION.cff</a> 를 쓴다. 정답과 점수는 <a href="https://creativecommons.org/licenses/by/4.0/deed.ko" target="_blank" rel="noopener">CC BY 4.0</a> 을 따르며, "SCA Bench (sca-bench), 회차, 도구와 버전, https://sca-bench.github.io/leaderboard/, CC BY 4.0" 형식으로 출처를 표시한다. 도구의 원시 출력은 이 라이선스 대상이 아니고 각 도구와 데이터 출처의 조건을 따른다(<a href="${REPO_URL}/blob/main/results/public/README.md#공개-결과" target="_blank" rel="noopener">자세히</a>).</p>`;

/** 첫 화면에 밝히는 측정 범위와 한계. 종합 점수 설명은 여기 두지 않는다. */
const LIMITS = (): string => LANG === "en"
  ? `<p class="coi"><b>Scope and limits</b> AI agents wrote the ground truth from actual build results and separate agents verified it; no ground truth file is recorded as reviewed by a person yet. ORT results come from its analyzer and CycloneDX reporter only, without an .ort.yml file (no scanner, advisor or evaluator), so some cells are low, such as Go licenses. A tool that does not accept an input is averaged as 0, except where the fixture lists the tools to run (some binary fixtures, firmware, AI model files, reachability and file-level licenses) and leaves it out; that cell is excluded. The operator sets each list per fixture, with any recorded reason in the notes of the ground truth file: binary fixtures list tools whose documentation covers the input, file-level license fixtures list tools that read files directly. No reason is recorded for the reachability lists, so there is no settled criterion for them.</p>`
  : `<p class="coi"><b>측정 범위와 한계</b> 정답은 AI 에이전트가 실제 빌드 결과에서 작성하고 분리된 에이전트가 검증했으며, 사람이 검토했다고 기록한 정답은 아직 없다. ORT 결과는 .ort.yml 없이 analyzer 와 CycloneDX 리포터만 실행한 것이다(scanner, advisor, evaluator 미실행). 그래서 Go 라이선스처럼 낮은 칸이 있다. 도구가 받지 않는 입력은 0 으로 평균에 넣는다. 다만 검증 대상이 실행 도구 목록을 정한 경우(일부 바이너리, 펌웨어, AI 모델 파일, 도달성, 파일 단위 라이선스)에 목록에 없는 도구는 그 칸을 평균에서 뺀다. 목록은 운영자가 fixture 마다 정하며, 기록한 근거는 각 정답 파일의 notes 에 있다. 바이너리 fixture 는 문서상 그 입력을 다루는 도구를, 파일 단위 라이선스 fixture 는 파일을 직접 읽는 도구를 넣었다. 도달성 목록은 근거를 기록하지 않아 기준이 정해지지 않았다.</p>`;

const reasonSection = (r0: { id: string; title: string; summary: string; points: Spec }): string => {
  const r = localized(r0);
  return `<section class="aitem" id="${r.id}"><h3>${esc(r.title)}</h3><p class="rsum">${esc(r.summary)}</p>${specList(r.points)}</section>`;
};

function analysisBody(usePrivate: boolean): string {
  const reasons = ALL_REASONS.filter((r) => usePrivate || !r.private);
  const toc = (items: { id: string; title: string; summary: string; points: Spec }[]): string =>
    `<ul class="toc">${items.map((i) => `<li><a href="#${i.id}">${esc(localized(i).title)}</a></li>`).join("")}</ul>`;
  const rulesH = L("Metrics and scoring rules", "지표와 채점 규칙");
  const causesH = L("Causes behind the scores", "점수의 원인");
  return `<p class="sub">${L("Rules for reading the leaderboard and the reasoning behind the numbers.", "리더보드를 읽는 데 필요한 규칙과, 숫자를 해석하는 근거를 모았다.")}</p>`
    + `<nav class="tocwrap"><h2>${rulesH}</h2>${toc(RULES)}<h2>${causesH}</h2>${toc(reasons)}</nav>`
    + `<section class="agroup"><h2>${rulesH}</h2></section>${RULES.map(reasonSection).join("")}`
    + `<section class="agroup"><h2>${causesH}</h2><p class="meta">${L("Causes that recur across fixtures and tools, collected in one place. Drill-downs on the leaderboard link to these entries.", "여러 검증 대상과 도구에서 반복되는 원인을 한 곳에 모았다. 리더보드의 드릴다운이 해당 항목으로 링크한다.")}</p></section>${reasons.map(reasonSection).join("")}`
    + (`<section><h2>${L("More", "더 보기")}</h2><p><a href="${docHref("docs/methodology.md")}" target="_blank" rel="noopener">${L("Methodology", "방법론")}</a>, <a href="${REPO_URL}/blob/main/docs/bomlens-jvm-scope-issue.md" target="_blank" rel="noopener">${L("BomLens JVM scope issue (Korean)", "BomLens JVM scope 이슈")}</a>, <a href="${docHref("CONTRIBUTING.md")}" target="_blank" rel="noopener">${L("Adding a tool", "도구 추가하기")}</a></p></section>`);
}

// ── 도구별 모아 보기 ────────────────────────────────────────────
/** 도구 실행 코드의 파일 이름(도구 이름과 다른 것만). */
const ADAPTER_FILE: Record<string, string> = { "osv-scanner": "osv" };

/**
 * 도구 하나의 실행 방법, 결과, 상세, 원시 출력, 정답을 한곳에서 찾게 한다(tools.html#tool-<도구>).
 * 모든 도구가 같은 형식이고 이름순이며, 순위나 도구 사이 비교는 넣지 않는다.
 */
function toolPages(scores: Score[], outputs: OutputRow[], expected: Expected[]): string {
  const pub = new Set(OSS_ADAPTERS.map((ad) => ad.tool));
  const names = [...new Set([...scores.map((s) => s.tool), ...outputs.map((o) => o.tool)])].sort((a, b) => a.localeCompare(b));
  const noInput = noInputCells(scores, outputs, expected);
  const axisName: Partial<Record<Axis, string>> = {
    component: L("Components", "컴포넌트"), license: L("Licenses", "라이선스"), vulnerability: L("Vulnerabilities", "취약점"),
    reachability: L("Reachability", "도달성"), aibom: L("AI models", "AI 모델"),
  };
  const link = (href: string, label: string): string => `<a ${repoLinkAttrs(href)}>${label}</a>`;
  const truthHref = (f: string): string => DEPLOY ? `${up()}expected/${encodeURIComponent(f)}.json` : `${REPO_URL}/blob/main/expected/${encodeURIComponent(f)}.json`;
  const sections = names.map((tool) => {
    const files = (f: string): string => {
      const raw = `${f}__${tool}.rawbom.json`;
      const rawCell = existsSync(path.join(PUBLIC_RESULTS, "raw", raw)) ? link(rawHref(raw), L("raw", "원시 출력")) : "—";
      return `<td>${rawCell}</td><td>${link(truthHref(f), L("truth", "정답"))}</td>`;
    };
    const rows = expected.map((e) => e.fixture).sort((a, b) => a.localeCompare(b)).flatMap((f) => {
      const ss = scores.filter((s) => s.tool === tool && s.fixture === f);
      if (ss.length) return ss.map((s) => {
        const d = s.detail;
        // 과탐을 채점하지 않는 칸(라이선스, 정답이 완전하지 않은 취약점)은 0 으로 적지 않는다.
        const noFp = !d.falsePositives.length && s.metrics.precision === undefined && (s.axis === "license" || s.axis === "vulnerability");
        return `<tr><td class="l"><a href="index.html#${ddId(esc(f), esc(tool))}">${esc(f)}</a></td><td class="l">${axisName[s.axis] ?? esc(s.axis)}</td><td>${d.truePositives.length}</td><td>${d.falseNegatives.length}</td><td>${noFp ? "—" : d.falsePositives.length}</td>${files(f)}</tr>`;
      });
      const err = outputs.find((o) => o.tool === tool && o.fixture === f && o.error !== undefined);
      const unsupported = noInput.some((c) => c.tool === tool && c.fixture === f);
      if (!err && !unsupported) return [];
      const why = unsupported ? L("Input unsupported", "입력 미지원") : L("Run error", "실행 오류");
      return [`<tr><td class="l"><a href="index.html#fx-${esc(f)}">${esc(f)}</a></td><td class="l">${why}</td><td>—</td><td>—</td><td>—</td>${files(f)}</tr>`];
    });
    const method = pub.has(tool)
      ? `<p class="meta">${L("How it is run", "실행 방법")}: ${link(docHref("docs/tool-settings.md"), L("settings and reasons", "설정과 이유"))}, ${link(`${REPO_URL}/blob/main/adapters/${ADAPTER_FILE[tool] ?? tool}.ts`, L("the exact command in code", "실행 명령 코드"))}</p>`
      : "";
    return `<section id="tool-${esc(tool)}"><h2>${toolNameCell(tool)}</h2>${method}<div class="tscroll"><table><thead><tr><th class="l">${L("Fixture", "검증 대상")}</th><th class="l">${L("Measured", "평가 항목")}</th><th>${L("Matched", "일치")}</th><th>${L("Missed or different", "놓침 또는 불일치")}</th><th>${L("Extra", "과탐")}</th><th>${L("Raw output", "원시 출력")}</th><th>${L("Ground truth", "정답 데이터")}</th></tr></thead><tbody>${rows.join("")}</tbody></table></div></section>`;
  }).join("\n");
  const scoresLink = link(`${REPO_URL}/blob/main/results/public/scores.json`, "scores.json");
  return `<div class="phead"><h1>${L("Results by tool", "도구별 결과")}</h1></div>
<p class="sub">${names.map((t) => `<a href="#tool-${esc(t)}">${esc(t)}</a>`).join(", ")}</p>
<p class="meta">${L(`Tools are in alphabetical order. Numbers are counts of items. Select a fixture to see the matched, missed and extra items with reasons (up to 12 each); ${scoresLink} has the full lists. A dash under Extra means extra items are not scored there.`, `도구는 이름순이고 숫자는 항목 수다. 검증 대상을 누르면 일치, 놓침, 과탐 항목과 근거를 12개까지 볼 수 있고, 전체 목록은 ${scoresLink} 에 있다. 과탐 칸의 줄표는 그 항목에서 과탐을 채점하지 않는다는 뜻이다.`)}</p>
${LIMITS()}
${sections}`;
}

// ── 공통 layout ────────────────────────────────────────────────
const CSS = `:root{--primary:#0969da;--bg:#ffffff;--surface:#ffffff;--side:#f6f8fa;--sv:#eff2f5;--ink:#1f2328;--ink2:#1f2328;--muted:#59636e;--line:#d1d9e0;--outline:#d1d9e0;
--c4:#b6e3ff;--c3:#d4edff;--c2:#ebf6ff;--c1:#fff8c5;--c0:#ffebe9;--c0t:#d1242f;--na1:#eff2f5;--na2:#f6f8fa;--bar:#0969da;--bar2:#80ccff;
--tp:#1a7f37;--fp:#9a6700;--fn:#d1242f;--pkg:#eff2f5;--warn:#9a6700;--hl:#bf8700;--uline:#fd8c73;--btn:#f6f8fa;--btnh:#eff2f5;--flash:#fff8c5;--flashb:#d4a72c66;--hdr:#f6f8fa}
:root[data-theme="dark"]{--primary:#4493f8;--bg:#0d1117;--surface:#0d1117;--side:#151b23;--sv:#212830;--ink:#f0f6fc;--ink2:#f0f6fc;--muted:#9198a1;--line:#3d444d;--outline:#3d444d;
--c4:#143d79;--c3:#10305f;--c2:#0e2140;--c1:#33280d;--c0:#3a1d20;--c0t:#ff7b72;--na1:#212830;--na2:#151b23;--bar:#1f6feb;--bar2:#2f5d9a;
--tp:#3fb950;--fp:#d29922;--fn:#f85149;--pkg:#212830;--warn:#d29922;--hl:#9e6a03;--uline:#f78166;--btn:#212830;--btnh:#262c36;--flash:#272115;--flashb:#bb800966;--hdr:#010409}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--primary:#4493f8;--bg:#0d1117;--surface:#0d1117;--side:#151b23;--sv:#212830;--ink:#f0f6fc;--ink2:#f0f6fc;--muted:#9198a1;--line:#3d444d;--outline:#3d444d;
--c4:#143d79;--c3:#10305f;--c2:#0e2140;--c1:#33280d;--c0:#3a1d20;--c0t:#ff7b72;--na1:#212830;--na2:#151b23;--bar:#1f6feb;--bar2:#2f5d9a;
--tp:#3fb950;--fp:#d29922;--fn:#f85149;--pkg:#212830;--warn:#d29922;--hl:#9e6a03;--uline:#f78166;--btn:#212830;--btnh:#262c36;--flash:#272115;--flashb:#bb800966;--hdr:#010409}}
*{box-sizing:border-box}
html,body{margin:0}
body{background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans","Apple SD Gothic Neo","Malgun Gothic",Helvetica,Arial,sans-serif;word-break:keep-all}
a{color:var(--primary);text-decoration:none} a:hover{text-decoration:underline}
code,.mono{font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace}
.topbar{position:sticky;top:0;z-index:30;height:56px;display:flex;align-items:center;gap:12px;padding:0 16px;background:var(--hdr);border-bottom:1px solid var(--line)}
.logo{display:inline-flex;align-items:center;gap:8px;color:var(--ink);font-weight:600;font-size:14px;text-decoration:none} .logo:hover{text-decoration:none}
.logo svg{flex:none}
.crumb{color:var(--muted);font-size:14px;white-space:nowrap} .crumb b{color:var(--ink);font-weight:600}
.lang{flex:none;display:inline-flex;align-items:center;height:28px;padding:0 10px;font-size:12px;font-weight:500;color:var(--ink);background:var(--btn);border:1px solid var(--line);border-radius:6px;text-decoration:none} .lang:hover{background:var(--btnh);text-decoration:none}
.tb-org{margin-left:auto;color:var(--muted);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.app{display:grid;grid-template-columns:256px minmax(0,1fr);min-height:calc(100vh - 56px)}
aside.side{position:sticky;top:56px;height:calc(100vh - 56px);overflow:auto;background:var(--bg);border-right:1px solid var(--line);padding:16px 8px;display:flex;flex-direction:column}
.brand{display:none}
.ngrp{font-size:12px;font-weight:600;color:var(--muted);padding:16px 8px 6px}
aside.side a{display:flex;justify-content:space-between;align-items:center;gap:8px;min-height:32px;padding:6px 8px;border-radius:6px;color:var(--ink);font-size:14px;text-decoration:none}
aside.side a:hover{background:var(--sv)} aside.side a.on{background:var(--sv);font-weight:600}
aside.side a span{display:inline-block;min-width:20px;padding:0 6px;font-size:12px;font-weight:500;line-height:18px;text-align:center;color:var(--ink);background:var(--sv);border-radius:2em}
aside.side a:hover span,aside.side a.on span{background:var(--na2)}
.nw{white-space:nowrap;font-weight:600}
.sfoot{margin-top:auto;padding:12px 8px 0;border-top:1px solid var(--line);font-size:12px;color:var(--muted);display:flex;flex-direction:column;gap:2px}
.theme{margin-top:8px;display:inline-flex;padding:2px;background:var(--sv);border-radius:6px}
.sidetoggle{flex:none;width:32px;height:32px;display:inline-flex;align-items:center;justify-content:center;border:1px solid var(--line);border-radius:6px;background:var(--btn);color:var(--muted);cursor:pointer;padding:0}
.sidetoggle:hover{background:var(--btnh);color:var(--ink)}
html.side-off .app{grid-template-columns:minmax(0,1fr)} html.side-off aside.side{display:none}
.theme button{border:0;background:transparent;color:var(--ink);font:inherit;font-size:12px;padding:3px 12px;border-radius:5px;cursor:pointer}
.theme button.on{background:var(--bg);font-weight:600;box-shadow:0 0 0 1px var(--line)}
main{padding:24px 32px 48px;max-width:1280px;min-width:0}
table.glance th,table.glance td{padding:8px 8px}
table.stats th,table.stats td{padding:6px 8px} table.stats th.grp{text-align:center} table.stats td.ci{white-space:nowrap}
table.pairs{margin-bottom:12px} table.pairs caption{text-align:left;font-weight:600;padding:4px 0} table.pairs th,table.pairs td{padding:4px 8px} table.pairs td.pd{white-space:nowrap} table.pairs td.g{text-align:center;color:var(--muted)} table.pairs tr.geven td{background:var(--side)}
.phead{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;padding-bottom:16px;border-bottom:1px solid var(--line)}
h1{font-size:24px;font-weight:600;margin:0;line-height:1.25}
.chip{display:inline-block;font-size:12px;font-weight:500;line-height:18px;border:1px solid var(--line);border-radius:2em;padding:0 7px;margin-left:8px;vertical-align:3px;color:var(--muted)}
.pact{display:flex;gap:8px;flex-wrap:wrap}
.pact a{display:inline-flex;align-items:center;height:28px;padding:0 12px;font-size:12px;font-weight:500;color:var(--ink);background:var(--btn);border:1px solid var(--line);border-radius:6px;text-decoration:none}
.pact a:hover{background:var(--btnh);text-decoration:none}
.sub{color:var(--muted);font-size:14px;margin:8px 0 0}
.banner{background:var(--flash);border:1px solid var(--flashb);padding:12px 16px;border-radius:6px;font-size:14px;margin:0 0 16px;font-weight:400;color:var(--ink)}
.coi{font-size:12px;color:var(--ink);background:var(--side);border:1px solid var(--line);border-radius:6px;padding:12px 16px;margin:16px 0 0;line-height:1.6} .coi b{margin-right:6px}
.callout{border:1px solid var(--line);border-radius:6px;padding:16px;background:var(--surface);margin:16px 0 24px}
.callout b{font-size:14px} .callout ul{margin:8px 0 0;padding-left:20px;color:var(--ink)} .callout li{margin:4px 0}
h2{font-size:16px;font-weight:600;margin:0 0 4px;color:var(--ink)}
section{margin:0 0 40px;scroll-margin-top:72px}
.meta{font-size:12px;color:var(--muted);margin:2px 0 12px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:16px;margin:0 0 32px}
@media(min-width:1180px){.cards{grid-template-columns:repeat(4,minmax(0,1fr))}}
a.ccard{display:block;border:1px solid var(--line);border-radius:6px;padding:16px;background:var(--surface);color:var(--ink);text-decoration:none}
a.ccard:hover{border-color:var(--primary);text-decoration:none}
.ct{font-size:14px;font-weight:600;color:var(--ink)} .ct small{display:block;color:var(--muted);font-size:12px;font-weight:400;margin-top:2px}
.cs{font-size:12px;color:var(--muted);margin:2px 0 12px}
.bar{display:grid;grid-template-columns:minmax(92px,1.3fr) minmax(36px,1fr) 34px;gap:8px;align-items:center;font-size:12px;margin:6px 0}
.bb{height:8px;border-radius:6px;background:var(--na1);overflow:hidden} .bb i{display:block;height:100%;background:var(--bar);border-radius:6px} .bb i.lo{background:var(--bar2)}
.rk{color:var(--muted);font-variant-numeric:tabular-nums}
.bv{text-align:right;font-variant-numeric:tabular-nums;color:var(--ink)} .bt{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cm{display:inline-block;font-size:12px;margin-top:8px;color:var(--primary)}
.tabs{display:flex;gap:8px;border-bottom:1px solid var(--line);margin:12px 0 0;overflow-x:auto}
.tabs button{border:0;background:none;font:inherit;font-size:14px;color:var(--ink);padding:8px 8px;margin-bottom:-1px;border-bottom:2px solid transparent;border-radius:0;cursor:pointer;white-space:nowrap}
.tabs button:hover{border-bottom-color:var(--line)}
.tabs button.on{border-bottom-color:var(--uline);font-weight:600}
.tscroll{overflow-x:auto;-webkit-overflow-scrolling:touch;border:1px solid var(--line);border-radius:6px}
.tscroll>table{border:0}
table{border-collapse:separate;border-spacing:0;width:100%;font-size:14px;font-variant-numeric:tabular-nums;background:var(--surface)}
th,td{border-bottom:1px solid var(--line);padding:8px 12px;text-align:left}
tbody tr:last-child>td,tbody:last-child tr:last-child>td{border-bottom:0}
th{font-weight:600;color:var(--muted);font-size:12px;background:var(--side)}
th small{display:block;font-size:11px;color:var(--muted);font-weight:400}
table.matrix th,table.matrix td,table.quality th,table.quality td{text-align:center}
th.l,td.l{text-align:left !important}
td.tool{font-weight:600} td.ver{color:var(--muted);font-size:12px} td.na{color:var(--muted)}
td.sum{font-weight:600;border-left:1px solid var(--line)} td.sum small{display:block;font-weight:400;color:var(--muted);font-size:11px}
.c4{background:var(--c4)}.c3{background:var(--c3)}.c2{background:var(--c2)}.c1{background:var(--c1)}.c0{background:var(--c0);color:var(--ink)}
td.unsup{background:repeating-linear-gradient(135deg,var(--na1) 0 5px,var(--na2) 5px 10px);color:var(--muted);font-size:12px;text-align:center}
td.err{color:var(--warn);font-size:12px}
ul.legend2{list-style:none;display:flex;flex-wrap:wrap;gap:4px 16px;padding:0;margin:8px 0 0;font-size:12px;color:var(--muted)}
ul.legend2 i{display:inline-block;width:14px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px;border:1px solid var(--line)}
ul.legend2 i.hatch{background:repeating-linear-gradient(135deg,var(--na1) 0 3px,var(--na2) 3px 6px)}
td.heat{font-weight:600;text-align:center} .heat.hi{background:var(--c4)} .heat.mid{background:var(--c2)} .heat.lo{background:var(--c1)} .heat.zero{background:var(--c0);color:var(--ink)}
td.cnt{font-weight:600} td.cnt .den{font-size:12px;font-weight:400;color:var(--muted)}
.den2{display:block;font-size:11px;font-weight:400;color:var(--muted);white-space:nowrap}
span.tag.noin{font-size:11px;font-weight:500;color:var(--muted);border:1px solid var(--line);border-radius:2em;padding:0 6px;white-space:nowrap}
span.tag.partial{font-size:11px;font-weight:500;color:var(--warn);border:1px solid var(--line);border-radius:2em;padding:0 6px;white-space:nowrap}
a.why{color:inherit;text-decoration:none;display:inline-block} a.why:hover{text-decoration:underline dotted}
.eco{border:1px solid var(--line);border-radius:6px;margin:16px 0;background:var(--surface);overflow:hidden;scroll-margin-top:72px}
.eco-h{display:flex;justify-content:space-between;align-items:center;padding:12px 16px;background:var(--side);border-bottom:1px solid var(--line)} .eco-h b{font-size:14px} .eco-h span{color:var(--muted);font-size:12px}
.eco details{border:0;border-top:1px solid var(--line);border-radius:0;margin:0;padding:0}
.eco-h+details{border-top:0}
details.fxblock{padding:0}
summary.fxrow{display:grid;grid-template-columns:14px minmax(140px,200px) 96px minmax(0,1fr) 110px 58px;align-items:center;gap:12px;padding:10px 16px;list-style:none;font-weight:400}
summary.fxrow::-webkit-details-marker,details.howto summary::-webkit-details-marker{display:none}
summary.fxrow:hover{background:var(--side)}
.chev{width:7px;height:7px;border-right:1.5px solid var(--muted);border-bottom:1.5px solid var(--muted);transform:rotate(-45deg);transition:transform .12s;justify-self:center}
details[open]>summary .chev{transform:rotate(45deg)}
.fxname{font-weight:600;color:var(--primary);font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fxcond{font-size:12px;font-weight:500;line-height:18px;color:var(--muted);border:1px solid var(--line);border-radius:2em;padding:0 7px;justify-self:start;white-space:nowrap}
.fxcond:empty{display:none}
.fxbest{display:flex;align-items:center;gap:8px;min-width:0;font-size:12px;color:var(--muted)}
.fxax{white-space:nowrap}
.fxchip{display:inline-block;min-width:42px;text-align:center;font-size:12px;font-weight:600;color:var(--ink);border-radius:2em;padding:0 7px;line-height:20px}
.fxlead{color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fxrange{font-size:12px;color:var(--muted);white-space:nowrap;font-variant-numeric:tabular-nums}
.fxn{font-size:12px;color:var(--muted);text-align:right;white-space:nowrap}
.fxbody{padding:4px 16px 16px;border-top:1px solid var(--line);background:var(--surface)}
.fxbody .fx-metrics{overflow-x:auto} .fxbody .spec{margin-left:0}
table.fxtbl td.tool{white-space:nowrap} table.fxtbl th{white-space:nowrap} th.hint{text-decoration:underline dotted var(--muted);text-underline-offset:3px;cursor:help}
details.fxblock:not(.eco details){border-radius:6px}
.fxsrc{display:inline-block;font-size:12px;margin:12px 0 4px}
dl.condkey{display:grid;grid-template-columns:max-content 1fr;gap:6px 12px;font-size:12px;color:var(--ink);margin:6px 0 4px}
dl.condkey dt,dl.condkey dd{margin:0}
.fxhint{font-size:12px;color:var(--muted);margin:6px 0 4px}
@media(max-width:760px){summary.fxrow{grid-template-columns:14px minmax(0,1fr) auto;row-gap:4px}.fxcond,.fxrange,.fxn{display:none}.fxbest{grid-column:2/4}.fxbody{padding-left:16px}}
details{background:var(--surface);border:1px solid var(--line);border-radius:6px;margin:8px 0;padding:4px 16px}
summary{cursor:pointer;font-weight:600;padding:6px 0;list-style-position:outside}
summary a{color:var(--primary)}
.fxsum{font-weight:400;color:var(--muted);font-size:12px;margin-left:10px}
.fxcount{display:inline-block;font-weight:500;font-size:12px;line-height:18px;color:var(--ink);background:var(--sv);border-radius:2em;padding:0 6px;margin-left:6px;vertical-align:1px}
dl.spec{margin:4px 0 12px;display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;font-size:14px;line-height:1.5}
dl.spec dt{font-weight:600;color:var(--ink);white-space:nowrap} dl.spec dd{margin:0;color:var(--ink)}
dl.spec dd{min-width:0;overflow-wrap:anywhere}
@media(max-width:600px){dl.spec{grid-template-columns:minmax(0,1fr);gap:2px 0} dl.spec dt{white-space:normal;margin-top:6px}}
@media(max-width:900px){.app{grid-template-columns:1fr}aside.side{display:none;position:static;height:auto;border-right:0;border-bottom:1px solid var(--line)}html.side-open aside.side{display:flex}main{padding:16px}.tb-org{display:none}.lang{margin-left:auto}}
details.howto{background:var(--surface);border:1px solid var(--line);border-radius:6px;padding:0;margin:0 0 32px}
details.howto summary{display:flex;align-items:center;gap:10px;list-style:none;font-weight:600;color:var(--ink);font-size:14px;padding:12px 16px;background:var(--side);border-radius:6px}
details.howto[open] summary{border-bottom:1px solid var(--line);border-radius:6px 6px 0 0}
.howto-grid{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(0,1fr) minmax(0,1fr);gap:8px 32px;padding:4px 16px 16px}
.howto-grid h4{font-size:12px;font-weight:600;color:var(--muted);margin:12px 0 8px}
.howto-grid dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:8px 12px;margin:0;font-size:12px;line-height:1.5}
.howto-grid dt{display:flex;gap:3px;align-items:center;font-weight:600;color:var(--ink);white-space:nowrap}
.howto-grid dd{margin:0;color:var(--ink)}
.howto-grid .meta{margin-top:12px}
@media(max-width:1100px){.howto-grid{grid-template-columns:1fr}}
i.sw{display:inline-block;width:16px;height:12px;border-radius:3px;border:1px solid var(--line)}
i.sw.hatch{background:repeating-linear-gradient(135deg,var(--na1) 0 3px,var(--na2) 3px 6px)}
.sym{color:var(--muted);font-weight:600} .sym.warn{color:var(--warn)} .sym.small{font-size:11px;font-weight:500;border:1px solid var(--line);border-radius:2em;padding:0 6px}
.two{display:grid;grid-template-columns:1fr;gap:16px;margin-top:16px} @media(min-width:1500px){.two{grid-template-columns:1fr 1fr}}
table.quality td,table.matrix td{white-space:nowrap} table.quality th,table.matrix th{white-space:nowrap}
tr.qsum td{font-weight:600}
.agroup{margin:32px 0 8px;border-bottom:1px solid var(--line);padding-bottom:8px} .agroup h2{font-size:20px;margin:0 0 4px}
.tocwrap{background:var(--surface);border:1px solid var(--line);border-radius:6px;padding:16px;margin:16px 0}
.tocwrap h2{font-size:12px;margin:12px 0 4px;color:var(--muted)} .tocwrap h2:first-child{margin-top:0}
ul.toc{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:2px 16px;font-size:14px}
.rsum{font-size:14px;color:var(--ink);margin:2px 0 8px}
.aitem{margin:16px 0;background:var(--surface);border:1px solid var(--line);border-radius:6px;padding:16px;scroll-margin-top:72px}
.aitem h3{font-size:16px;margin:0 0 4px}
.dd-tool.hl{outline:2px solid var(--hl);border-radius:6px;transition:outline-color 1s}
.fpi{margin:2px 0 2px 8px;line-height:1.5} .rsn{display:block;color:var(--muted);margin:1px 0 2px 4px;font-size:12px} .xtra{color:var(--muted);font-size:12px}
.pkgs{display:inline}
.pkg{display:inline-block;background:var(--pkg);border-radius:6px;padding:0 6px;margin:2px 4px 2px 0;font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;font-size:12px;line-height:20px;color:var(--ink);cursor:help;white-space:nowrap}
.more{color:var(--muted)} .scope{display:block;font-size:11px;color:var(--muted);font-weight:400;white-space:nowrap}
.dd-rel{margin:4px 0 2px;font-size:12px;color:var(--muted)}
table.guide tr.ggrp td{background:var(--side);font-weight:600;font-size:12px;color:var(--muted);padding:6px 12px}
table.guide td.rsn{display:table-cell;color:var(--muted);font-size:12px;margin:0}
th.sortable{cursor:pointer} th.sortable:hover{color:var(--ink)}
a.toollink{color:inherit;text-decoration:none} a.toollink:hover{text-decoration:underline;color:var(--primary)}
a.why:focus-visible,th.sortable:focus-visible,summary:focus-visible,.tabs button:focus-visible,aside.side a:focus-visible,.sidetoggle:focus-visible,.theme button:focus-visible,.pact a:focus-visible{outline:2px solid var(--primary);outline-offset:-2px;border-radius:6px}
.fx-metrics{overflow-x:auto;margin:8px 0}
dl.cat-note{font-size:14px;margin:4px 0 12px}
td.hold-warn{color:var(--warn);font-weight:600}
h3.subh{font-size:14px;margin:24px 0 8px;color:var(--ink);font-weight:600}
section[id^="cat-"]{border-top:1px solid var(--line);padding-top:24px;margin-top:8px}
section[id^="cat-"]>h2{font-size:20px;margin-bottom:8px}
.badge{display:inline-block;font-size:12px;font-weight:500;line-height:18px;padding:0 7px;border-radius:2em;border:1px solid var(--line);white-space:nowrap}
.badge.g1{background:var(--c4)} .badge.g2{background:var(--c2)} .badge.g3{background:var(--c1)}
.dd-item{border-top:1px solid var(--line);padding:8px 0} .dd-h{font-weight:600;color:var(--ink);font-size:14px;margin-bottom:4px}
.dl{font-size:12px;margin:2px 0} .dl b{font-weight:600} .tp b{color:var(--tp)} .fn b{color:var(--fn)} .fp b{color:var(--fp)}
dl.fx-desc{font-size:14px;margin:6px 0 10px;background:var(--side);border:1px solid var(--line);border-radius:6px;padding:8px 12px}
th .sub{display:block;font-weight:400;font-size:11px;color:var(--muted);margin-top:2px;white-space:nowrap}
td.f1:not(.na){font-weight:600}
.fxtbl tr.trow{cursor:pointer} .fxtbl tr.trow:hover>td{background:var(--side)}
.fxtbl tr.trow .caret{display:inline-block;width:1em;color:var(--muted);transition:transform .12s} .fxtbl tr.trow.open .caret{transform:rotate(90deg)}
.fxtbl tr.dd-row>td{padding:4px 12px 12px 28px;background:var(--side);border-top:none}
.err{font-size:12px;color:var(--warn)}
ul.err{list-style:none;padding:0;margin:8px 0 0;color:var(--ink);font-size:12px}
ul.err li{padding:6px 0;border-bottom:1px solid var(--line);overflow-wrap:anywhere;font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;font-size:12px}
footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);font-size:12px;color:var(--muted)}`;

/** 사이드바 하단용 실행 정보. 머리말의 긴 문장을 항목별 줄로 나누고, 예외 설명(괄호)은 머리말에만 둔다. */
function sideMeta(runMeta: string): string {
  if (!runMeta) return "";
  // 날짜가 중간에서 끊기지 않도록 마지막 값(날짜)은 줄바꿈하지 않는다.
  return runMeta.replace(/\([^)]*\)/g, "").split(/,\s*/).map((x) => {
    const m = x.trim().match(/^(.*\S)\s+(\S+)$/);
    return m ? `<span>${esc(m[1]!)} <b class="nw">${esc(m[2]!)}</b></span>` : `<span>${esc(x.trim())}</span>`;
  }).join("");
}

type PageKey = "index" | "analysis" | "tools";
function page(bodyHtml: string, activeNav: PageKey, usePrivate: boolean, generatedAt: string, runMeta = "", navItems: { href: string; label: string; count?: number; group: string }[] = []): string {
  // 왼쪽 사이드바: 카테고리를 정확도, 판정, 품질로 묶고 참고 링크를 단다. 분석 페이지에서는 리더보드 구간으로 연결한다.
  const base = activeNav === "index" ? "" : "index.html";
  let lastGroup = "";
  const navHtml = navItems.map((n) => {
    const g = n.group !== lastGroup ? `<div class="ngrp">${esc(n.group)}</div>` : "";
    lastGroup = n.group;
    return `${g}<a href="${base}${n.href}">${esc(n.label)}${n.count !== undefined ? `<span>${n.count}</span>` : ""}</a>`;
  }).join("");
  const org = "sca-bench";
  const home = DEPLOY ? (LANG === "ko" ? { href: DEPLOY.homeKo ?? DEPLOY.home, label: DEPLOY.homeLabelKo ?? DEPLOY.homeLabel } : { href: DEPLOY.home, label: DEPLOY.homeLabel }) : undefined;
  const refLinks = DEPLOY && home
    ? `<a href="${up()}raw/index.html">${L("Raw outputs", "원시 출력")}</a><a href="${up()}expected/index.html">${L("Ground truth", "정답 데이터")}</a><a href="${docHref("docs/methodology.md")}" target="_blank" rel="noopener">${L("Methodology", "방법론")} ↗</a><a href="${REPO_URL}" target="_blank" rel="noopener">${L("Repository", "저장소")} ↗</a><a href="${esc(home.href)}">${esc(home.label)}</a>`
    : `<a href="${docHref("docs/methodology.md")}" target="_blank" rel="noopener">${L("Methodology", "방법론")} ↗</a><a href="${docHref("CONTRIBUTING.md")}" target="_blank" rel="noopener">${L("Adding a tool", "도구 추가하기")} ↗</a>`;
  // 언어 전환: 영어판은 같은 이름의 ko/ 페이지로, 한국어판은 한 단계 위 영어 페이지로 간다.
  const file = `${activeNav}.html`;
  const crumb = { index: L("Leaderboard", "리더보드"), analysis: L("Analysis", "분석"), tools: L("Results by tool", "도구별 결과") }[activeNav];
  const langSwitch = LANG === "en"
    ? `<a class="lang" href="ko/${file}" hreflang="ko" lang="ko">한국어</a>`
    : `<a class="lang" href="../${file}" hreflang="en" lang="en">English</a>`;
  const side = `<aside class="side" id="side"><nav><a href="index.html"${activeNav === "index" ? ' class="on"' : ""}>${L("Leaderboard", "리더보드")}</a>${navHtml}
<div class="ngrp">${L("Reference", "참고")}</div><a href="analysis.html"${activeNav === "analysis" ? ' class="on"' : ""}>${L("Analysis", "분석")}</a><a href="tools.html"${activeNav === "tools" ? ' class="on"' : ""}>${L("Results by tool", "도구별 결과")}</a>${refLinks}</nav>
<div class="sfoot">${sideMeta(runMeta)}<span>${L("Generated", "생성")} ${esc(generatedAt)}</span><div><div class="theme" role="group" aria-label="${L("Color mode", "화면 모드")}"><button type="button" data-mode="light">${L("Light", "라이트")}</button><button type="button" data-mode="dark">${L("Dark", "다크")}</button></div></div></div></aside>`;
  return `<!doctype html>
<html lang="${LANG}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${L("SCA Bench leaderboard", "SCA Bench 리더보드")}</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%231b1f27'/%3E%3Crect x='7' y='17' width='4.5' height='8' rx='2.25' fill='%230f9d8a'/%3E%3Crect x='13.75' y='12' width='4.5' height='13' rx='2.25' fill='%230f9d8a'/%3E%3Crect x='20.5' y='7' width='4.5' height='18' rx='2.25' fill='%2366c9b8'/%3E%3C/svg%3E">
<script>(function(){try{var m=localStorage.getItem('scab-theme');if(m)document.documentElement.setAttribute('data-theme',m);if(localStorage.getItem('scab-side')==='off')document.documentElement.classList.add('side-off');}catch(e){}})();</script>
<style>${CSS}</style></head><body>
<header class="topbar"><button type="button" class="sidetoggle" aria-controls="side" aria-label="${L("Hide menu", "메뉴 숨기기")}" title="${L("Hide menu", "메뉴 숨기기")}"><svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M1 2.75A.75.75 0 0 1 1.75 2h12.5a.75.75 0 0 1 0 1.5H1.75A.75.75 0 0 1 1 2.75Zm0 5A.75.75 0 0 1 1.75 7h12.5a.75.75 0 0 1 0 1.5H1.75A.75.75 0 0 1 1 7.75ZM1.75 12h12.5a.75.75 0 0 1 0 1.5H1.75a.75.75 0 0 1 0-1.5Z"/></svg></button>
<a class="logo" href="index.html"><svg width="24" height="24" viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="7" fill="#1b1f27"/><rect x="7" y="17" width="4.5" height="8" rx="2.25" fill="#0f9d8a"/><rect x="13.75" y="12" width="4.5" height="13" rx="2.25" fill="#0f9d8a"/><rect x="20.5" y="7" width="4.5" height="18" rx="2.25" fill="#66c9b8"/></svg>SCA Bench</a><span class="crumb">/ <b>${crumb}</b></span><span class="tb-org">${esc(org)}</span>${langSwitch}</header>
<div class="app">${side}<main>
${usePrivate ? `<p class="banner">${L("For internal review. Includes closed-source tool results; the public site shows reproducible (open source) results only.", "내부 검토용. 소스 비공개 도구 결과 포함, 공개 사이트에는 재현 가능(오픈소스)만 게시한다.")}</p>` : ""}
${bodyHtml}
<footer>${L("SCA Bench by sca-bench. Neutral, no paid rankings, raw outputs published.", "SCA Bench, sca-bench 운영. 중립, 유료 순위 없음, 원시 출력 공개")} ${L("Ground truth and scores: CC BY 4.0 (raw tool outputs excluded). Code: Apache-2.0.", "정답과 점수: CC BY 4.0(도구 원시 출력 제외). 코드: Apache-2.0.")}</footer>
</main></div>
<script>
// 화면 모드 전환. 선택은 이 브라우저에만 저장한다(저장이 막혀도 동작한다).
(function(){var root=document.documentElement;var btns=document.querySelectorAll('.theme button');
function cur(){var t=root.getAttribute('data-theme');if(t)return t;return window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light';}
function mark(){var c=cur();btns.forEach(function(b){b.classList.toggle('on',b.dataset.mode===c);});}
btns.forEach(function(b){b.addEventListener('click',function(){root.setAttribute('data-theme',b.dataset.mode);try{localStorage.setItem('scab-theme',b.dataset.mode);}catch(e){}mark();});});mark();})();
// 왼쪽 메뉴 접기. 선택은 이 브라우저에만 저장한다.
(function(){var root=document.documentElement;var b=document.querySelector('.sidetoggle');
// 좁은 화면에서는 메뉴를 접어 두고 버튼으로 연다(저장하지 않는다).
var narrow=window.matchMedia?window.matchMedia('(max-width:900px)'):{matches:false};
function shown(){return narrow.matches?root.classList.contains('side-open'):!root.classList.contains('side-off');}
function mark(){var on=shown();var t=on?'${L("Hide menu", "메뉴 숨기기")}':'${L("Show menu", "메뉴 보기")}';b.setAttribute('aria-label',t);b.title=t;b.setAttribute('aria-expanded',on?'true':'false');}
b.addEventListener('click',function(){if(narrow.matches){root.classList.toggle('side-open');}else{var off=root.classList.toggle('side-off');try{localStorage.setItem('scab-side',off?'off':'on');}catch(e){}}mark();});
if(narrow.addEventListener)narrow.addEventListener('change',mark);mark();})();
// 탭: 같은 구간 안의 data-pane 을 바꿔 보인다.
document.querySelectorAll('.tabs').forEach(function(tabs){var box=tabs.parentElement;tabs.querySelectorAll('button').forEach(function(b){b.addEventListener('click',function(){tabs.querySelectorAll('button').forEach(function(x){x.classList.remove('on');x.removeAttribute('aria-selected');});b.classList.add('on');b.setAttribute('aria-selected','true');box.querySelectorAll('.pane').forEach(function(p){p.hidden=p.dataset.pane!==b.dataset.tab;});});});});
// 열 제목 클릭 정렬 — 그 열의 요약 행 숫자로 도구 그룹을 재배열한다(다시 클릭하면 역순).
document.querySelectorAll('table.glance th.sortable').forEach(function(th){
  var sortBy=function(){
    var tbl=th.closest('table');var i=[].indexOf.call(th.parentElement.children,th);
    var val=function(g){var td=g.querySelector('.sum').children[i];var m=(td.textContent||'').match(/-?\\d+/);return m?parseInt(m[0],10):-1;};
    var name=function(g){return g.querySelector('.sum').children[0].textContent||'';};
    var asc=th.dataset.asc==='1';th.dataset.asc=asc?'0':'1';
    [].slice.call(tbl.querySelectorAll('tbody.grp')).sort(function(a,b){return (asc?1:-1)*(val(b)-val(a))||name(a).localeCompare(name(b),'en');}).forEach(function(g){tbl.appendChild(g);});
  };
  th.addEventListener('click',sortBy);
  th.addEventListener('keydown',function(ev){if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();sortBy();}});
});
// fixture 표의 각 행(trow)을 클릭하면 바로 아래 상세 행(dd-row)을 접었다 편다.
document.querySelectorAll('table.fxtbl tr.trow').forEach(function(tr){
  var toggle=function(){var d=tr.nextElementSibling;if(!d||!d.classList.contains('dd-row'))return;if(d.hasAttribute('hidden')){d.removeAttribute('hidden');tr.classList.add('open');}else{d.setAttribute('hidden','');tr.classList.remove('open');}};
  tr.addEventListener('click',toggle);
  tr.addEventListener('keydown',function(ev){if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();toggle();}});
});
// 점수 셀의 앵커(#dd-...)로 오면 닫혀 있는 드릴다운 details 와 접힌 상세 행을 열고 해당 블록을 강조한다.
function openWhy(){var el=document.getElementById(decodeURIComponent(location.hash.slice(1)));if(!el)return;var p=el;while(p){if(p.tagName==='DETAILS')p.open=true;if(p.tagName==='TR'&&p.classList.contains('dd-row')){p.removeAttribute('hidden');var prev=p.previousElementSibling;if(prev&&prev.classList.contains('trow'))prev.classList.add('open');}p=p.parentElement;}el.scrollIntoView();el.classList.add('hl');setTimeout(function(){el.classList.remove('hl');},2500);}
window.addEventListener('hashchange',openWhy);if(location.hash)openWhy();
</script>
</body></html>`;
}

const QUALITY_LABEL_EN: Record<string, string> = {
  author: "Author", authorSignature: "Signature", dataFormat: "Format", generationContext: "Generation context", timestamp: "Timestamp",
  toolName: "Tool", toolVersion: "Tool version", sbomVersion: "SBOM version",
  producer: "Producer", hash: "Hash", identifier: "Identifier", identifierValid: "Identifier syntax", license: "License",
  name: "Name", version: "Version", dependency: "Dependencies",
};
const QUALITY_LABEL_KO: Record<string, string> = {
  author: "작성자", authorSignature: "서명", dataFormat: "형식", generationContext: "생성 맥락", timestamp: "시각",
  toolName: "도구", toolVersion: "도구 버전", sbomVersion: "SBOM 버전",
  producer: "생산자", hash: "해시", identifier: "식별자", identifierValid: "식별자 문법", license: "라이선스",
  name: "이름", version: "버전", dependency: "의존 관계",
};

/**
 * SBOM 품질 표. 항목이 16개라 한 표에 도구 x 항목으로 두면 화면을 넘는다. 메타 항목과 구성요소 항목 두 표로
 * 나누고, 행은 항목, 열은 도구로 둔다(도구는 종합 순). 메타 항목은 갖춘 문서 비율, 구성요소 항목은 충족률 평균.
 */
function qualitySection(rows: QualityRow[]): string {
  if (rows.length === 0) return "";
  const byTool = new Map<string, QualityRow[]>();
  for (const r of rows) byTool.set(r.tool, [...(byTool.get(r.tool) ?? []), r]);
  const tools = [...byTool.entries()]
    .map(([tool, rs]) => ({ tool, rs, overall: avgOf(rs.map((r) => r.overall)) }))
    .sort((a, b) => tieKey(b.overall) - tieKey(a.overall) || a.tool.localeCompare(b.tool, "en"));
  const cell = (v: number): string => `<td class="${heatOf(v)}">${Math.round(v * 100)}%</td>`;
  const QUALITY_LABEL = LANG === "en" ? QUALITY_LABEL_EN : QUALITY_LABEL_KO;
  const headRow = (label: string): string => `<tr><th class="l">${esc(label)}</th>${tools.map((t) => `<th>${esc(t.tool)}</th>`).join("")}</tr>`;
  const summary = `<tr class="qsum"><td class="l">${L("Overall", "종합")}</td>${tools.map((t) => cell(t.overall)).join("")}</tr><tr><td class="l">${L("Outputs", "대상 수")}</td>${tools.map((t) => `<td>${t.rs.length}</td>`).join("")}</tr>`;
  const metaRows = META_FIELDS.map((f) => `<tr><td class="l">${esc(QUALITY_LABEL[f] ?? f)}</td>${tools.map((t) => cell(avgOf(t.rs.map((r) => (r.meta[f] ? 1 : 0))))).join("")}</tr>`).join("");
  const compRows = COMPONENT_FIELDS.map((f) => `<tr><td class="l">${esc(QUALITY_LABEL[f] ?? f)}</td>${tools.map((t) => cell(avgOf(t.rs.map((r) => r.component[f])))).join("")}</tr>`).join("");
  return `<section id="sbom-quality"><h2>${L("SBOM quality (CISA 2026 minimum elements coverage)", "SBOM 품질 (CISA 2026 최소 요소 충족률)")}</h2>
<p class="meta">${L("Separate from accuracy: how fully each tool's CycloneDX output fills the data fields of the CISA 2026 minimum elements. Values are averages over per-fixture raw outputs; outputs without components are excluded. Only presence is checked, not correctness. The overall row is the average of 16 field items, not a ground-truth score. Field definitions are in", "정확도와 별개로, 도구가 낸 CycloneDX 가 CISA 2026 최소 요소의 데이터 필드를 얼마나 채우는지 본다. 검증 대상별 원시 출력의 평균이고, 구성요소가 없는 출력은 뺀다. 채웠는지만 보고 값의 정확도는 보지 않는다. 종합 행은 16개 항목의 평균이며 정답 대조 점수가 아니다. 항목 정의는")} <a href="analysis.html#sbom-quality">${L("Analysis", "분석")}</a>.</p>
<div class="tscroll"><table class="quality"><thead>${headRow(L("Tool", "도구"))}</thead><tbody>${summary}</tbody></table></div>
<div class="two"><div class="tscroll"><table class="quality"><thead>${headRow(L("Metadata fields", "메타 항목"))}</thead><tbody>${metaRows}</tbody></table></div>
<div class="tscroll"><table class="quality"><thead>${headRow(L("Component fields", "구성요소 항목"))}</thead><tbody>${compRows}</tbody></table></div></div></section>`;
}

// ── 자체 보고 제출(grade 3) ─────────────────────────────────────
interface SiteSubmission { key: string; manifest: SubmissionManifest; relDir: string; isPublic: boolean }

/** 보관된 제출 중 지금 점수에 쓰이는 것의 매니페스트를 읽는다(공개 쪽이 먼저, 같은 도구의 비공개 제출은 뺀다). */
async function loadSubmissionInfos(resultsDirs: string[], subScores: Score[]): Promise<SiteSubmission[]> {
  const keys = new Set(subScores.map((s) => s.tool));
  const out: SiteSubmission[] = [];
  for (const [i, d] of resultsDirs.entries()) {
    for (const a of await activeSubmissions(d)) {
      const key = submissionKey(a.tool);
      if (!keys.has(key) || out.some((x) => x.key === key)) continue;
      try {
        const manifest = JSON.parse(await readFile(path.join(a.dir, MANIFEST_FILE), "utf8")) as SubmissionManifest;
        out.push({ key, manifest, relDir: path.relative(d, a.dir).split(path.sep).join("/"), isPublic: i === 0 });
      } catch {
        /* 매니페스트를 읽지 못한 보관본은 채점에서도 빠진다 */
      }
    }
  }
  return out;
}

/** 제출 파일 링크. 배포 묶음은 사본(submissions/)으로, 그 밖에는 공개 저장소로 잇는다. 비공개 제출은 링크하지 않는다. */
function submissionHref(sub: SiteSubmission, file: string): string | undefined {
  if (!sub.isPublic) return undefined;
  const rel = `${sub.relDir}/${file}`.split("/").map(encodeURIComponent).join("/");
  return DEPLOY ? `${up()}${rel}` : `${REPO_URL}/blob/main/results/public/${rel}`;
}

/**
 * 자체 보고 구간. 재현 가능 등급의 표와 섞지 않고, 제출마다 실행 정보(버전, 회차, 실행일, 환경, 설정, 취약점 DB 날짜와
 * fixture 스냅샷의 차이)와 카테고리별 평균을 보인다. 값은 벤치마크 코드가 제출 raw 를 채점한 것이다.
 */
function selfReportedSection(subs: SiteSubmission[], subScores: Score[], subOutputs: OutputRow[], expected: Expected[]): string {
  if (!subs.length) return "";
  const badge = `<span class="badge g3">${L("Vendor self-reported, not independently reproduced", "벤더 자체 보고, 독립 재현 안 됨")}</span>`;
  const blocks = subs.map((sub) => {
    const m = sub.manifest;
    const sc = subScores.filter((x) => x.tool === sub.key);
    const fxWith = new Set(sc.map((x) => x.fixture));
    const vulnFx = new Set(sc.filter((x) => x.axis === "vulnerability").map((x) => x.fixture));
    const offsets = vulnDbOffsets(m, expected, vulnFx);
    const offsetText = offsets.map((o) => o.days === 0
      ? L(`same day as the fixture snapshot ${o.snapshot} (${o.fixtures} fixtures)`, `검증 대상 스냅샷 ${o.snapshot} 과 같은 날(검증 대상 ${o.fixtures}개)`)
      : L(`${Math.abs(o.days)} days ${o.days > 0 ? "after" : "before"} the fixture snapshot ${o.snapshot} (${o.fixtures} fixtures)`, `검증 대상 스냅샷 ${o.snapshot} 보다 ${Math.abs(o.days)}일 ${o.days > 0 ? "뒤" : "앞"}(검증 대상 ${o.fixtures}개)`)).join("; ");
    const spec: Spec = [
      [L("Version", "버전"), m.version],
      [L("Round", "회차"), m.round],
      [L("Run date", "실행일"), m.runDate],
      [L("Environment", "실행 환경"), m.environment],
      [L("Settings (same for every fixture)", "설정(모든 검증 대상에 같은 설정)"), m.settings],
      ...(m.vulnDbDate ? [[L("Vulnerability database date", "취약점 데이터베이스 날짜"), `${m.vulnDbDate}${offsetText ? `, ${offsetText}` : ""}`] as [string, string]] : []),
      [L("Fixtures scored", "채점한 검증 대상"), String(fxWith.size)],
      [L("Private validation", "비공개 검증"), L("Not applied (the inputs are private)", "적용 안 함(입력이 비공개)")],
      [L("Contact", "연락처"), m.contact],
    ];
    const rows: string[] = [];
    for (const cat of CATEGORIES) {
      const fxs = expected.filter((e) => categoryOf(e) === cat.key && fxWith.has(e.fixture));
      if (!fxs.length) continue;
      for (const col of cat.cols) {
        const used = fxs.map((e) => ({ e, s: sc.find((x) => x.fixture === e.fixture && x.axis === col.axis) }))
          .map(({ e, s }) => ({ e, v: s ? col.get(s.metrics) : undefined }))
          .filter((x): x is { e: Expected; v: number } => x.v !== undefined && col.den(x.e) > 0);
        if (!used.length) continue;
        const avg = used.reduce((a, x) => a + x.v, 0) / used.length;
        const noInput = used.filter((x) => x.v === 0 && inputUnsupported(sub.key, x.e.fixture, subOutputs)).length;
        rows.push(`<tr><td class="l">${esc(cat.label)}</td><td class="l">${esc(col.h)}</td>${pctCell(avg, { den: used.reduce((a, x) => a + col.den(x.e), 0), noInput })}<td>${used.length}</td></tr>`);
      }
    }
    const links = [[L("Manifest", "매니페스트"), MANIFEST_FILE] as const, ...[...(m.raws ?? [])].sort((a, b) => a.fixture.localeCompare(b.fixture)).map((r) => [r.fixture, r.file] as const)]
      .map(([label, file]) => { const h = submissionHref(sub, file); return h ? `<a ${repoLinkAttrs(h)}>${esc(label)}</a>` : ""; }).filter(Boolean).join(", ");
    const url = m.homepage ? `<a class="toollink" href="${esc(m.homepage)}" target="_blank" rel="noopener">${esc(m.tool)}</a>` : esc(m.tool);
    return `<h3 class="subh" id="self-${esc(m.tool)}">${url} ${badge}</h3>${specList(spec)}`
      + `<div class="tscroll"><table class="glance"><thead><tr><th class="l">${L("Category", "카테고리")}</th><th class="l">${L("Metric", "지표")}</th><th>${L("Average", "평균")}</th><th>${L("Fixtures", "검증 대상")}</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`
      + (links ? `<p class="meta">${L("Submitted files", "제출 파일")}: ${links}</p>` : "");
  }).join("");
  return `<section id="self-reported"><h2>${L("Vendor self-reported results", "벤더 자체 보고 결과")}</h2>`
    + `<p class="meta">${L(
      "The vendor ran the tool on the round's public fixtures and submitted the raw outputs. The benchmark code scored them with the same rules as the tables above. These results are not independently reproduced, so they are shown here and not ranked with the reproducible tools. Missing fixtures of an input kind the vendor declared count as 0.",
      "벤더가 회차의 공개 검증 대상에 도구를 직접 돌려 원시 출력을 제출했고, 벤치마크 코드가 위 표와 같은 규칙으로 채점했다. 독립 재현을 거치지 않았으므로 재현 가능한 도구와 함께 순위를 매기지 않고 여기에 따로 둔다. 벤더가 지원한다고 밝힌 입력 종류에서 빠진 검증 대상은 0 으로 센다.",
    )} <a ${repoLinkAttrs(docHref("docs/vendor-submission.md"))}>${L("Submission rules", "제출 규칙")}</a></p>${blocks}</section>`;
}

/**
 * 정의된 음성이 있는 fixture 의 Youden 지수(재현율 - 음성 보고 비율) 표. 분석 페이지에만 싣고 컴포넌트 순위에는 넣지 않는다.
 * 음성은 정답 파일의 negatives(배포물에 없어 내면 안 되는 컴포넌트)이고, 지표는 core/score.ts 의 negativeMetrics 가 낸다.
 */
export function youdenSection(scores: Score[]): string {
  const rows = scores.filter((s) => s.axis === "component" && s.metrics.youden !== undefined);
  if (rows.length === 0) return "";
  const fixtures = [...new Set(rows.map((s) => s.fixture))].sort();
  const tools = [...new Set(rows.map((s) => s.tool))].sort();
  const at = new Map(rows.map((s) => [`${s.tool}|${s.fixture}`, s]));
  const fmt = (v: number): string => (Math.round(v * 100) / 100).toFixed(2);
  const cell = (s: Score | undefined): string => {
    if (!s) return "<td>—</td>";
    const m = s.metrics;
    const tip = L(`Recall ${fmt(m.recall ?? 0)}, negatives reported ${m.negativesReported}/${m.negatives}`, `재현율 ${fmt(m.recall ?? 0)}, 음성 보고 ${m.negativesReported}/${m.negatives}`);
    return `<td class="${heatOf(m.youden ?? 0)}" title="${esc(tip)}">${fmt(m.youden ?? 0)} <small>(${m.negativesReported}/${m.negatives})</small></td>`;
  };
  const head = `<tr><th class="l">${L("Fixture (negatives)", "검증 대상(음성 수)")}</th>${tools.map((t) => `<th>${esc(t)}</th>`).join("")}</tr>`;
  const body = fixtures.map((f) => {
    const n = rows.find((s) => s.fixture === f)?.metrics.negatives ?? 0;
    return `<tr><td class="l">${esc(f)} (${n})</td>${tools.map((t) => cell(at.get(`${t}|${f}`))).join("")}</tr>`;
  }).join("");
  return `<section id="youden"><h2>${L("Youden index on fixtures with defined negatives", "정의된 음성이 있는 검증 대상의 Youden 지수")}</h2>
<p class="meta">${L(
    "Some fixtures list components that are declared in or resolved from the input but are not in the shipped artifact (test, provided and development scope, platform-only modules, modules whose code is removed by the build). These are the defined negatives. For each fixture: true positive rate (TPR) = component recall, false positive rate (FPR) = negatives the tool reported / all negatives, Youden index J = TPR - FPR. J is 1 when the tool finds everything shipped and reports no negative, 0 when it is no better than reporting everything or nothing, and negative when it reports more negatives than it finds positives. OWASP Benchmark scores test categories in the same way. The value in brackets is negatives reported / negatives. Negatives are matched by name, as transitive components are. Image fixtures are not included, because their excluded entries describe naming differences rather than unshipped components. This table is supplementary and does not change the component ranking, which uses F1.",
    "일부 검증 대상은 입력에 선언되거나 해석되지만 배포물에는 없는 컴포넌트(test, provided, 개발 의존성, 다른 플랫폼 전용 모듈, 빌드에서 코드가 모두 지워지는 모듈)를 따로 적어 둔다. 이것을 정의된 음성이라 한다. 검증 대상마다 참 양성 비율(TPR)은 컴포넌트 재현율, 거짓 양성 비율(FPR)은 도구가 낸 음성 수를 전체 음성 수로 나눈 값이고, Youden 지수 J 는 TPR 에서 FPR 을 뺀 값이다. 배포물을 다 찾고 음성을 하나도 내지 않으면 1, 전부 내거나 아무것도 내지 않는 것과 차이가 없으면 0, 찾은 양성보다 낸 음성의 비율이 크면 음수다. OWASP Benchmark 가 시험 범주를 같은 방식으로 채점한다. 괄호 안은 낸 음성 수와 전체 음성 수다. 음성은 전이 컴포넌트처럼 이름으로 매칭한다. 이미지 검증 대상은 제외 항목이 배포되지 않는 컴포넌트가 아니라 이름 표기 차이를 설명하므로 넣지 않았다. 이 표는 보조 지표이고, F1 을 쓰는 컴포넌트 순위를 바꾸지 않는다.",
  )}</p>
<div class="tscroll"><table class="quality"><thead>${head}</thead><tbody>${body}</tbody></table></div></section>`;
}

export async function buildSite(usePrivate = false, outDirOverride?: string, deploy?: DeployOptions, resultsOverride?: { publicDir: string; privateDir: string }): Promise<void> {
  DEPLOY = deploy ?? null;
  await loadSiteExtra(usePrivate);
  // resultsOverride: 결과 디렉토리를 바꿔 읽는다(제출 가져오기를 임시 결과에서 시험할 때, 테스트).
  const publicResults = resultsOverride?.publicDir ?? PUBLIC_RESULTS;
  const privateResults = resultsOverride?.privateDir ?? PRIVATE_RESULTS;
  const dir = usePrivate ? privateResults : publicResults;
  const allScores = sortScores(JSON.parse(await readFile(path.join(dir, "scores.json"), "utf8")) as Score[]);
  let allOutputs: OutputRow[] = [];
  try {
    allOutputs = JSON.parse(await readFile(path.join(dir, "outputs.json"), "utf8")) as OutputRow[];
  } catch {
    /* outputs 없으면 개요 생략 */
  }
  allOutputs = attachDiagnostics(sortOutputs(allOutputs), await readDiagnostics(path.join(dir, "diagnostics.json")));
  // 자체 보고 제출(grade 3) 행은 재현 가능 등급과 섞어 순위를 매기지 않는다. 본 표에서 빼고 별도 구간에 둔다.
  const scores = allScores.filter((s) => !isSubmissionKey(s.tool));
  const outputs = allOutputs.filter((o) => !isSubmissionKey(o.tool));
  const subScores = allScores.filter((s) => isSubmissionKey(s.tool));
  const subOutputs = allOutputs.filter((o) => isSubmissionKey(o.tool));
  const submissions = await loadSubmissionInfos(usePrivate ? [publicResults, privateResults] : [publicResults], subScores);
  // 정답만 있고 이 결과에 측정 기록이 없는 fixture(다음 회차에 처음 측정할 fixture)는 리더보드에서 뺀다.
  // 넣으면 모든 도구가 0점인 것처럼 평균과 집계에 들어간다(2026-12 회차 뒤 app-caddy 추가 때 실측).
  // 제출 행은 이 집합을 넓히지 않는다(제출은 회차에 측정한 fixture 만 대상으로 한다).
  const measured = new Set([...scores.map((s) => s.fixture), ...outputs.map((o) => o.fixture)]);
  const expected = (await loadExpected()).filter((e) => measured.has(e.fixture));
  const byName = new Map(expected.map((e) => [e.fixture, e]));
  let quality: QualityRow[] = [];
  try {
    quality = JSON.parse(await readFile(path.join(dir, "quality.json"), "utf8")) as QualityRow[];
  } catch {
    /* quality.json 없음(구 결과) — 표 생략 */
  }

  // 비공개 검증 대조(비공개 전용): holdout-scores.json 이 있으면 공개 fixture 평균과 나란히 보여
  // 과적합(공개에서만 높은 점수)을 드러낸다. 비공개 검증의 원시 정답과 fixture 는 공개하지 않는다.
  let holdoutScores: Score[] = [];
  let holdoutByName = new Map<string, Expected>();
  if (usePrivate) {
    try {
      holdoutScores = JSON.parse(await readFile(path.join(privateResults, "holdout-scores.json"), "utf8")) as Score[];
      holdoutByName = new Map((await loadExpected(path.join(EXPECTED_DIR, "holdout"))).map((e) => [e.fixture, e]));
    } catch {
      /* 비공개 검증 fixture 미보유 */
    }
  }

  const tools = [...new Set(scores.map((s) => s.tool))];
  const fixtures = [...new Set(scores.map((s) => s.fixture))];
  const errors = outputs.filter((o) => o.error);
  const generatedAt = new Date().toISOString().replace("T", " ").slice(0, 16) + " UTC";
  let runInfo: { generatedAt?: string; dbSnapshot?: string | null; toolDataDates?: Record<string, string>; toolsLock?: Record<string, string> | null; partialRuns?: PartialRun[] } = {};
  try {
    runInfo = JSON.parse(await readFile(path.join(publicResults, "run-info.json"), "utf8")) as typeof runInfo;
  } catch {
    /* run-info 없음(구 결과) — 표기 생략 */
  }
  const toolDataDates = runInfo.toolDataDates ?? {};
  // 회차 요약(운영자가 회차마다 쓰는 reports/highlights.json). items 는 한국어, itemsEn 은 영어. 없으면 생략한다.
  let hl: { round?: string; items?: string[]; itemsEn?: string[] } = {};
  try {
    hl = JSON.parse(await readFile(path.join(ROOT, "reports", "highlights.json"), "utf8")) as typeof hl;
  } catch {
    /* highlights 없음 — 생략 */
  }
  const round = hl.round ?? "";

  const outDir = outDirOverride ?? (usePrivate ? privateResults : PUBLIC_SITE_DIR);
  for (const lang of ["en", "ko"] as Lang[]) {
    LANG = lang;
    const langDir = lang === "en" ? outDir : path.join(outDir, "ko");
    // 실행 기록(투명성): 마지막 도구 실행 일자와 취약점 DB 스냅샷을 머리말에 표기한다.
    let runMeta = "";
    const exceptions = Object.entries(toolDataDates).map(([t, d]) => L(`${t} uses ${d} data`, `${t} 는 ${d} 데이터`)).join(", ");
    if (runInfo.generatedAt) {
      runMeta = `${L("Tools run", "도구 실행")} ${String(runInfo.generatedAt).slice(0, 10)}${runInfo.dbSnapshot ? `, ${L("vulnerability database snapshot", "취약점 데이터베이스 스냅샷")} ${runInfo.dbSnapshot}${exceptions ? `(${exceptions})` : ""}` : ""}`;
    }

    // 부분 실행으로 다시 잰 결과가 있으면 머리말의 날짜가 그 행에는 해당하지 않음을 알린다.
    const partial = runInfo.partialRuns ?? [];
    if (runMeta && partial.length) {
      const n = partial.reduce((a, p) => a + p.rows.length, 0);
      const last = partial.map((p) => p.generatedAt).sort().at(-1)!.slice(0, 10);
      runMeta += L(`; ${n} tool runs measured again later (last ${last})`, `, 이후 다시 잰 실행 ${n}건(마지막 ${last})`);
    }

    // 입력 미지원(0점)과 실행 오류는 처리 방식이 달라 목록을 나눈다.
    const noInputRows = noInputCells(scores, outputs, expected);
    const runErrorRows = errors.filter((e) => !isUnsupportedInputError(e.error ?? ""));
    const errItem = (e: OutputRow, note: string): string => `<li>${esc(e.fixture)} / ${esc(e.tool)}: ${esc(e.error ?? "")}${note}</li>`;
    const errBlock = (noInputRows.length
      ? `<section id="noinput"><h2>${L("Input unsupported", "입력 미지원")}</h2><p class="meta">${L("The tool does not accept the input. Counted as 0 in the average. These are not run errors.", "도구가 그 입력을 받지 않는다. 0 으로 평균에 넣으며 실행 오류가 아니다.")}</p><ul class="err">${noInputRows.map((c) => `<li>${esc(c.fixture)} / ${esc(c.tool)}: ${esc(c.error ?? L("not run, the tool does not accept this input", "실행하지 않음, 도구가 이 입력을 받지 않음"))}</li>`).join("")}</ul></section>`
      : "") + (runErrorRows.length
      ? `<section id="errors"><h2>${L("Run errors", "실행 오류")}</h2><ul class="err">${runErrorRows.map((e) => errItem(e, e.errorPersistent ? L(" (failed again when rerun, counted as 0)", " (다시 실행해도 오류, 0 으로 채점)") : L(" (no score)", " (점수 없음)"))).join("")}</ul></section>`
      : "");
    const fxBlocks = fixtureBlocks(scores, outputs, byName, usePrivate);

    // 입력 유형별 참조 — 분석 페이지로 옮긴다(첫 화면은 결론부터). 링크는 리더보드의 해당 블록으로 간다.
    // 점수가 아직 없는 fixture(정답만 추가하고 측정 전)는 블록이 없어 링크가 끊기므로 블록이 있는 것만 잇는다.
    const shown = (f: string): boolean => byName.has(f) && fxBlocks.has(f);
    const guideAll = GUIDE.map((g, i) => (LANG === "en" && GUIDE_EN[i] ? { ...g, ...GUIDE_EN[i] } : g));
    const guideRows = guideAll.filter((g) => g.fixtures.some(shown));
    let lastGroup = "";
    const guide = `<section id="guide"><h2>${L("Reference by input type", "입력 유형별 참조")}</h2><p class="meta">${L("Results on fixtures like your own input are a better basis for a decision than the category rankings.", "자기 입력과 같은 검증 대상의 결과가 카테고리 순위보다 정확한 판단 근거다.")}</p><div class="tscroll"><table class="guide"><thead><tr><th>${L("Input", "입력")}</th><th>${L("Fixtures", "검증 대상")}</th><th>${L("What differentiates tools", "변별점")}</th></tr></thead><tbody>${
      guideRows.map((g) => {
        const links = g.fixtures.filter(shown).map((f) => `<a href="index.html#fx-${esc(f)}">${esc(f)}</a>`).join(", ");
        const groupRow = g.group !== lastGroup ? `<tr class="ggrp"><td colspan="3">${esc(g.group)}</td></tr>` : "";
        lastGroup = g.group;
        return `${groupRow}<tr><td>${esc(g.situation)}</td><td>${links}</td><td class="rsn">${esc(g.note)}</td></tr>`;
      }).join("")
    }</tbody></table></div></section>`;

    // 의존성 생태계 행렬(카드의 생태계 평균도 여기서 나온다)
    const deps = expected.filter((e) => categoryOf(e) === "dependency");
    const dep = deps.length ? ecoMatrix(scores, outputs, deps) : undefined;

    // 사이드바 항목: 카테고리 묶음과 fixture 수
    const accuracy = L("Accuracy", "정확도");
    const verdicts = L("Verdicts", "판정");
    const GROUP_OF: Record<CatKey, string> = { dependency: accuracy, image: accuracy, firmware: accuracy, source: accuracy, reachability: verdicts, aibom: verdicts };
    const ORDER: CatKey[] = ["dependency", "image", "firmware", "source", "reachability", "aibom"];
    const navItems: { href: string; label: string; count?: number; group: string }[] = ORDER.flatMap((k) => {
      const cat = CATEGORIES.find((c) => c.key === k);
      const n = expected.filter((e) => categoryOf(e) === k && fixtures.includes(e.fixture)).length;
      return cat && n ? [{ href: `#cat-${k}`, label: cat.label.replace(/\s*\(.*\)$/, ""), count: n, group: GROUP_OF[k] }] : [];
    });
    if (submissions.length) navItems.push({ href: "#self-reported", label: L("Self-reported", "자체 보고"), count: submissions.length, group: L("Vendor submissions", "벤더 제출") });
    if (quality.length) navItems.push({ href: "#sbom-quality", label: L("SBOM quality", "SBOM 품질"), group: L("Quality", "품질") });

    const hlItems = LANG === "en" ? hl.itemsEn : hl.items;
    const highlights = hlItems?.length ? `<div class="callout"><b>${L("This round at a glance", "이번 회차 요약")}</b><ul>${hlItems.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : "";

    const sw = (cls: string): string => `<i class="sw ${cls}"></i>`;
    const howto = LANG === "en"
      ? `<details class="howto" open><summary><span class="chev" aria-hidden="true"></span>How to read the tables</summary><div class="howto-grid">`
        + `<div><h4>Colors and symbols</h4><dl>`
        + `<dt>${sw("c4")}${sw("c3")}${sw("c2")}${sw("c1")}</dt><dd>0.9 or higher, 0.8 or higher, 0.6 or higher, below 0.6</dd>`
        + `<dt>${sw("c0")}</dt><dd>0. A measured target that the tool did not find. Inputs the tool cannot handle are also averaged in as 0 (to avoid overstating)</dd>`
        + `<dt>${sw("hatch")}</dt><dd>Unsupported. Not a run target for that fixture, or the tool does not produce the metric. Excluded from the average</dd>`
        + `<dt><span class="sym">—</span></dt><dd>Not measured, or nothing to compare. Excluded from the average</dd>`
        + `<dt><span class="sym warn">⚠</span></dt><dd>Run error that left no score. Excluded from the average</dd>`
        + `<dt><span class="sym small">run error n</span></dt><dd>Fixtures counted as 0 because the tool failed again when rerun</dd>`
        + `<dt><span class="sym small">input unsupported n</span></dt><dd>Fixtures counted as 0 because the tool does not accept that input</dd>`
        + `<dt><span class="sym small">partial failure</span></dt><dd>The tool reported a failure during the scan, so its result may be incomplete. The score is unchanged</dd>`
        + `<dt><span class="sym small">data date</span></dt><dd>Measured with data from a date other than the vulnerability database snapshot</dd>`
        + `</dl></div>`
        + `<div><h4>Reading the numbers</h4><dl>`
        + `<dt>Percent</dt><dd>Overview tables combine several fixtures, so they show ratios</dd>`
        + `<dt>truth N</dt><dd>Number of ground-truth items behind that percentage. Smaller means more variance</dd>`
        + `<dt>3/4</dt><dd>Correct count over total count in the fixture tables</dd>`
        + `<dt>F1</dt><dd>Precision and recall combined. The basis for comparing tools</dd>`
        + `<dt>Micro</dt><dd>Matches, false negatives and false positives pooled over the same fixtures, then computed once. Large fixtures weigh more than in the average</dd>`
        + `<dt>95% interval</dt><dd>Range of the average when fixtures are resampled (bootstrap). Overlapping intervals mean this sample does not settle the order of those tools</dd>`
        + `<dt>Group</dt><dd>Adjacent tools whose paired difference interval contains 0 share a group. This sample does not tell them apart</dd>`
        + `</dl></div>`
        + `<div><h4>Interaction</h4><dl>`
        + `<dt>Fixture row</dt><dd>Click to expand per-tool metrics</dd>`
        + `<dt>Metrics row</dt><dd>Click to expand that tool's matches, false negatives and false positives</dd>`
        + `<dt>Column header</dt><dd>Click to sort by that column</dd>`
        + `<dt>Tool name</dt><dd>Opens the repository or product page. Hover to see the tool's traits</dd>`
        + `</dl><p class="meta">Metric definitions, scoring rules and why scores are below 100% are in <a href="analysis.html">Analysis</a>.</p></div>`
        + `</div></details>`
      : `<details class="howto" open><summary><span class="chev" aria-hidden="true"></span>표 읽는 법</summary><div class="howto-grid">`
        + `<div><h4>색과 기호</h4><dl>`
        + `<dt>${sw("c4")}${sw("c3")}${sw("c2")}${sw("c1")}</dt><dd>0.9 이상, 0.8 이상, 0.6 이상, 0.6 미만</dd>`
        + `<dt>${sw("c0")}</dt><dd>0. 측정 대상인데 찾지 못함. 도구가 다루지 못하는 입력도 0 으로 평균에 넣는다(과대평가 방지)</dd>`
        + `<dt>${sw("hatch")}</dt><dd>미지원. 그 검증 대상의 실행 대상이 아니거나 도구가 그 지표를 내지 않음. 평균에서 뺀다</dd>`
        + `<dt><span class="sym">—</span></dt><dd>측정 대상이 아니거나 대조할 대상이 없음. 평균에서 뺀다</dd>`
        + `<dt><span class="sym warn">⚠</span></dt><dd>실행 오류로 점수가 남지 않음. 평균에서 뺀다</dd>`
        + `<dt><span class="sym small">실행 오류 n</span></dt><dd>다시 실행해도 오류라 0 으로 넣은 검증 대상 수</dd>`
        + `<dt><span class="sym small">입력 미지원 n</span></dt><dd>도구가 받지 않는 입력이라 0 으로 넣은 검증 대상 수</dd>`
        + `<dt><span class="sym small">부분 실패</span></dt><dd>도구가 스캔 중 실패를 보고해 결과가 일부일 수 있음. 점수는 그대로다</dd>`
        + `<dt><span class="sym small">데이터 날짜</span></dt><dd>취약점 데이터베이스 스냅샷과 다른 날짜의 데이터로 측정함</dd>`
        + `</dl></div>`
        + `<div><h4>숫자 읽기</h4><dl>`
        + `<dt>퍼센트</dt><dd>개요 표는 여러 검증 대상을 합치므로 비율로 적는다</dd>`
        + `<dt>정답 N</dt><dd>그 퍼센트가 걸친 정답 개수. 작을수록 변동이 크다</dd>`
        + `<dt>3/4</dt><dd>검증 대상 표의 맞은 개수/전체 개수</dd>`
        + `<dt>F1</dt><dd>정밀도와 재현율을 합친 값. 도구 비교의 기준</dd>`
        + `<dt>마이크로</dt><dd>같은 검증 대상들의 검출, 미탐, 과탐 개수를 합쳐 한 번에 계산한 값. 평균보다 정답이 많은 검증 대상의 비중이 크다</dd>`
        + `<dt>95% 구간</dt><dd>검증 대상을 다시 뽑았을 때 평균이 놓이는 범위(부트스트랩). 구간이 겹치는 도구끼리는 이 표본으로 순위가 정해지지 않는다</dd>`
        + `<dt>묶음</dt><dd>대응 비교한 차이 구간이 0 을 포함하는 인접 도구는 같은 묶음이다. 이 표본으로는 구분되지 않는다</dd>`
        + `</dl></div>`
        + `<div><h4>조작</h4><dl>`
        + `<dt>검증 대상 행</dt><dd>누르면 도구별 지표가 펼쳐진다</dd>`
        + `<dt>지표 표의 행</dt><dd>누르면 그 도구의 검출, 미탐, 과탐이 펼쳐진다</dd>`
        + `<dt>열 제목</dt><dd>누르면 그 열 기준으로 정렬한다</dd>`
        + `<dt>도구 이름</dt><dd>저장소나 제품 페이지로 간다. 마우스를 올리면 도구 특성이 보인다</dd>`
        + `</dl><p class="meta">지표 정의와 채점 규칙, 100% 가 아닌 이유는 <a href="analysis.html">분석</a>.</p></div>`
        + `</div></details>`;

    const rawL = L("Raw outputs", "원시 출력");
    const truthL = L("Ground truth", "정답 데이터");
    const reproL = L("How to reproduce", "재현 방법");
    const disputeL = L("Dispute ground truth", "정답 이의 제기");
    const actions = DEPLOY
      ? `<a href="${up()}raw/index.html">${rawL}</a><a href="${up()}expected/index.html">${truthL}</a><a href="${runHref()}" target="_blank" rel="noopener">${reproL}</a><a href="${REPO_URL}/issues/new/choose" target="_blank" rel="noopener">${disputeL}</a>`
      : `<a href="${REPO_URL}/tree/main/results/public/raw" target="_blank" rel="noopener">${rawL}</a><a href="${runHref()}" target="_blank" rel="noopener">${reproL}</a><a href="${REPO_URL}/issues/new/choose" target="_blank" rel="noopener">${disputeL}</a>`;
    const roundChip = round ? `<span class="chip">${esc(L(`Round ${round}`, `${round} 회차`))}</span>` : "";
    const counts = L(`${tools.length} tools, ${fixtures.length} fixtures`, `도구 ${tools.length}종, 검증 대상 ${fixtures.length}종`);
    const errLink = (noInputRows.length ? `, <a href="#noinput">${L(`${noInputRows.length} input unsupported cells`, `입력 미지원 ${noInputRows.length}칸`)}</a>` : "")
      + (runErrorRows.length ? `, <a href="#errors">${L(`${runErrorRows.length} run errors`, `실행 오류 ${runErrorRows.length}건`)}</a>` : "");
    const indexBody = `<div class="phead"><h1>${L("Leaderboard", "리더보드")}${roundChip}</h1><div class="pact">${actions}</div></div>
<p class="sub">${esc(runMeta)}${runMeta ? ", " : ""}${counts}${errLink}</p>
${COI()}
${LIMITS()}
${highlights}
${categoryCards(scores, outputs, expected, quality, dep?.ecoAvg)}
${howto}
${categoryTables(scores, outputs, expected, fxBlocks, { usePrivate, depMatrix: dep?.html, toolDataDates, toolsLock: runInfo.toolsLock ?? {} })}${selfReportedSection(submissions, subScores, subOutputs, expected)}
${qualitySection(quality)}
${holdoutSection(scores, holdoutScores, byName, holdoutByName)}
${errBlock}`;

    const analysis = `<div class="phead"><h1>${L("Analysis", "분석")}</h1></div>${analysisBody(usePrivate)}${youdenSection(scores)}${guide}`;

    await mkdir(langDir, { recursive: true });
    await writeFile(path.join(langDir, "index.html"), page(indexBody, "index", usePrivate, generatedAt, runMeta, navItems));
    await writeFile(path.join(langDir, "analysis.html"), page(analysis, "analysis", usePrivate, generatedAt, runMeta, navItems));
    await writeFile(path.join(langDir, "tools.html"), page(toolPages(scores, outputs, expected), "tools", usePrivate, generatedAt, runMeta, navItems));
  }
  LANG = "en";
  const where = outDirOverride ? `${outDirOverride} (배포)` : `${path.relative(ROOT, outDir)} (${usePrivate ? "비공개" : "공개"}, 프로필 ${PROFILE})`;
  logger.info(`리더보드 생성: ${where}, {index,analysis,tools}.html(영어)와 ko/{index,analysis,tools}.html(한국어) (도구 ${tools.length}, fixture ${fixtures.length}, 채점 ${scores.length})`);
}

/**
 * 공개 리더보드를 외부 정적 사이트에 올릴 묶음으로 만든다(site --deploy <dir>). 저장소가 private 인 동안
 * 링크가 끊기지 않도록 공개 원시 출력(raw/)과 정답(expected/, 비공개 검증 제외)을 함께 넣고 목록 페이지를 단다.
 */
const HOME_PREFIX = `${process.env.HOME ?? "/nonexistent"}/`;
const HOME_USER = path.basename(process.env.HOME ?? "/nonexistent");
// CI 러너와 컨테이너의 공용 계정 이름은 개인 정보가 아니고 출력에 일반 단어로 나오므로(예: "runner") 점검하지 않는다.
export const isSharedAccount = (user: string): boolean => ["runner", "root"].includes(user);
/** 홈 경로를 ~ 로 바꾼다. JSON 이 슬래시를 이스케이프한 형태(\/Users\/...)도 함께 바꾼다. */
const redactHome = (text: string): string => text.split(HOME_PREFIX).join("~/").split(HOME_PREFIX.replace(/\//g, "\\/")).join("~\\/");

/** 공개용 정답 사본. tools 목록에서 공개 레지스트리에 없는 도구를 뺀다(정답 파일은 공개 도구만 적지만 한 번 더 거른다). */
function publicExpected(raw: string): string {
  const pub = new Set(OSS_ADAPTERS.map((ad) => ad.tool));
  const e = JSON.parse(raw) as Expected & { notes?: string };
  if (e.tools) e.tools = e.tools.filter((t) => pub.has(t));
  return JSON.stringify(e, null, 2) + "\n";
}

export async function deploySite(outDir: string, deploy: DeployOptions): Promise<void> {
  // 공개 게시는 default 프로필 결과만 한다. 다른 프로필을 게시하려면 리더보드에 프로필 구분부터 넣어야 한다.
  if (PROFILE !== "default") throw new Error(`site --deploy 는 default 프로필에서만 쓴다(SCAB_PROFILE=${PROFILE})`);
  // 게시 전 점검: 조용히 빈 결과나 재실행하지 않은 오류가 판정 없이 게시되지 않게 막는다(runner/gate.ts).
  const outputsText = await readFile(path.join(PUBLIC_RESULTS, "outputs.json"), "utf8");
  const gateReport = existsSync(path.join(PUBLIC_RESULTS, "gate-report.json"))
    ? JSON.parse(await readFile(path.join(PUBLIC_RESULTS, "gate-report.json"), "utf8")) as GateReport
    : null;
  const blocked = gateBlockReason(gateReport, outputsText);
  if (blocked) throw new Error(`site --deploy 중단: ${blocked}`);
  await rm(outDir, { recursive: true, force: true });
  await mkdir(outDir, { recursive: true });
  await buildSite(false, outDir, deploy);
  const generatedAt = new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC";
  // 목록 페이지(raw/, expected/)는 파일 목록이라 영어판 하나만 둔다.
  LANG = "en";
  const listing = async (src: string, sub: string, title: string, note: string, filter: (f: string) => boolean): Promise<number> => {
    const files = (await readdir(src)).filter(filter).sort();
    await mkdir(path.join(outDir, sub), { recursive: true });
    const rows: string[] = [];
    for (const f of files) {
      if (sub === "expected") await writeFile(path.join(outDir, sub, f), publicExpected(await readFile(path.join(src, f), "utf8")));
      // 원시 출력의 로컬 경로에 측정 기기의 계정 이름이 들어 있어 홈 경로를 ~ 로 바꾼다(내용은 그대로).
      else await writeFile(path.join(outDir, sub, f), redactHome(await readFile(path.join(src, f), "utf8")));
      const kb = Math.max(1, Math.round((await stat(path.join(src, f))).size / 1024));
      rows.push(`<tr><td class="l"><a href="${encodeURIComponent(f)}">${esc(f)}</a></td><td class="ver">${kb} KB</td></tr>`);
    }
    const body = `<div class="phead"><h1>${esc(title)}</h1></div><p class="sub">${esc(note)} ${files.length} files.</p>`
      + `<div class="tscroll"><table><thead><tr><th class="l">File</th><th>Size</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
    // 목록 페이지는 한 단계 아래 경로라 상대 링크를 맞춘다.
    const html = page(body, "analysis", false, generatedAt, "", [])
      .replace(/href="(index|analysis|tools)\.html/g, 'href="../$1.html')
      .replace(/href="(raw|expected)\/index\.html"/g, 'href="../$1/index.html"')
      .replace(/href="ko\//g, 'href="../ko/')
      .replace(/<a href="\.\.\/analysis\.html" class="on">/, '<a href="../analysis.html">');
    await writeFile(path.join(outDir, sub, "index.html"), html);
    return files.length;
  };
  const nRaw = await listing(path.join(PUBLIC_RESULTS, "raw"), "raw", "Raw outputs", "Original output of each tool behind the public leaderboard scores. Names follow <fixture>__<tool>.", (f) => !f.startsWith("."));
  // 공개 쪽 자체 보고 제출(매니페스트와 raw)은 그대로 옮긴다(벤더 파일이라 내용을 바꾸지 않는다).
  if (existsSync(path.join(PUBLIC_RESULTS, "submissions"))) await cp(path.join(PUBLIC_RESULTS, "submissions"), path.join(outDir, "submissions"), { recursive: true });
  const nExp = await listing(EXPECTED_DIR, "expected", "Ground truth", "Ground truth per fixture, derived from the actual build. The notes in each file record how it was derived.", (f) => f.endsWith(".json"));
  // 안전 점검: 공개 묶음의 페이지와 정답에 비공개 도구 이름이 남아 있으면 배포하지 않는다.
  // 비공개 도구 이름은 코드에 적지 않고 오버레이에서 읽는다(공개 환경에는 오버레이가 없어 점검할 이름도 없다).
  const pub = new Set(OSS_ADAPTERS.map((ad) => ad.tool));
  // 벤더가 자체 보고로 공개 제출한 도구는 이름이 공개 페이지에 나오는 것이 정상이라 점검에서 뺀다.
  const submitted = new Set((await activeSubmissions(PUBLIC_RESULTS)).map((a) => a.tool));
  const privNames = (await loadAdapters()).map((ad) => ad.tool).filter((t) => !pub.has(t) && !submitted.has(t));
  const esc2 = (x: string): string => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const leak = privNames.length ? new RegExp(`\\b(${privNames.map(esc2).join("|")})\\b`, "i") : /(?!)/;
  for (const f of ["index.html", "analysis.html", "tools.html", "ko/index.html", "ko/analysis.html", "ko/tools.html", "raw/index.html", "expected/index.html", ...(await readdir(path.join(outDir, "expected"))).filter((x) => x !== "index.html").map((x) => `expected/${x}`)]) {
    const text = await readFile(path.join(outDir, f), "utf8");
    if (leak.test(text)) throw new Error(`배포 묶음에 비공개 도구 흔적이 있다: ${f}`);
  }
  if (!isSharedAccount(HOME_USER)) for (const f of await readdir(path.join(outDir, "raw"))) {
    if ((await readFile(path.join(outDir, "raw", f), "utf8")).includes(HOME_USER)) throw new Error(`배포 묶음에 측정 기기 계정 이름이 남아 있다: raw/${f}`);
  }
  logger.info(`배포 묶음 생성: ${outDir} (페이지: 영어 3, 한국어 3, 원시 출력 ${nRaw}, 정답 ${nExp})`);
}
