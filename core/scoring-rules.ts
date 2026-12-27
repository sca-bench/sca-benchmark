// 채점 규칙 옵션. 기본값(빈 객체)은 현행 규칙이다. 채택 전에 영향을 재기 위해 규칙마다 따로 켠다
// (scripts/scoring-rules-impact.ts). 규칙을 켜지 않은 채점 결과는 옵션이 생기기 전과 같다.

/**
 * - extraLicense: 정답에 없는 라이선스를 더 낸 컴포넌트를 감점한다. "wrong" 은 불일치로, "partial" 은 도구가 낸 라이선스 중
 *   정답에 있는 비율만큼 인정한다.
 * - preciseLicense: -only 와 -or-later, BSD 조항 수, Apache 와 MPL 의 판을 구분한다. WITH 예외는 대조하지 않는다. 도구가 특정하지 않은 표기("BSD License")를
 *   "strict" 는 불일치로 세고(licenseUnspecified 에 따로 센다), "accept" 는 맞음으로 둔다.
 * - pinnedTransitive: 전이 버전이 결정적인 fixture(PINNED_TRANSITIVE)에서 정답에 버전이 있는 전이를 버전까지 대조한다.
 * - vulnPackage: CVE 를 붙인 패키지까지 대조한다. "advisory" 는 같은 권고가 지목하는 다른 정답 컴포넌트(ADVISORY_PACKAGES)와
 *   같은 패키지의 다른 식별자를 인정하고, "exact" 는 정답에 적힌 패키지만 인정한다. 세는 단위는 CVE 이고 패키지 버전은 보지 않는다.
 * - uniqueFalsePositives: 같은 컴포넌트를 여러 번 낸 과탐을 한 번만 센다. 버전이 다르면 다른 컴포넌트다.
 */
export interface ScoringRules {
  extraLicense?: "wrong" | "partial";
  preciseLicense?: "strict" | "accept";
  pinnedTransitive?: boolean;
  vulnPackage?: "advisory" | "exact";
  uniqueFalsePositives?: boolean;
}

/** 규칙마다 제안하는 방식. 전부 켰을 때의 값이다. */
export const PROPOSED_RULES: Required<ScoringRules> = {
  extraLicense: "wrong",
  preciseLicense: "strict",
  pinnedTransitive: true,
  vulnPackage: "advisory",
  uniqueFalsePositives: true,
};

/**
 * 전이 의존성을 정답에 담은 fixture 의 버전 대조 방식. compare 가 true 면 정답에 버전이 있는 전이를 버전까지 본다.
 * 정답에 버전이 없는 전이는 어느 쪽이든 이름만 본다. 여기 없는 fixture 는 현행(이름만)이다.
 * lockfile 이 없는 Java, Android fixture 의 "범위 버전이 없다" 는 scripts/check-pom-ranges.ts 로 다시 확인한다.
 */
export const PINNED_TRANSITIVE: Record<string, { compare: boolean; reason: string }> = {
  "app-bat": { compare: true, reason: "Cargo.lock" },
  "app-bookstack": { compare: true, reason: "composer.lock, package-lock.json" },
  "app-caddy": { compare: true, reason: "go.mod, go.sum (최소 버전 선택이라 결정적)" },
  "app-saleor": { compare: true, reason: "uv.lock" },
  "bun-lock": { compare: true, reason: "bun.lock" },
  "go-midsize": { compare: true, reason: "go.mod, go.sum" },
  "go-mod": { compare: true, reason: "go.mod, go.sum" },
  "go-vuln-subpackage": { compare: true, reason: "go.mod, go.sum" },
  "license-metadata-hard": { compare: true, reason: "uv.lock (라이선스만 채점해 점수에는 영향이 없다)" },
  "node-lock": { compare: true, reason: "package-lock.json" },
  "npm-nonshipped": { compare: true, reason: "package-lock.json" },
  "npm-vuln-transitive": { compare: true, reason: "package-lock.json" },
  "pnpm-workspace": { compare: true, reason: "pnpm-lock.yaml" },
  "py-vuln-pinned": { compare: true, reason: "requirements.txt 가 전이까지 == 로 고정" },
  "uv-lock": { compare: true, reason: "uv.lock" },
  "android-app": { compare: true, reason: "lockfile 없음. 정답 컴포넌트의 POM 과 Gradle 모듈 메타데이터에 범위 버전이 없다" },
  "android-flavor": { compare: true, reason: "lockfile 없음. 정답 컴포넌트의 POM 과 Gradle 모듈 메타데이터에 범위 버전이 없다" },
  "java-maven": { compare: true, reason: "lockfile 없음. 정답 컴포넌트의 POM 에 범위 버전이 없어 Maven 해석이 결정적이다" },
  "maven-scope-mix": { compare: true, reason: "lockfile 없음. 정답 컴포넌트의 POM 에 범위 버전이 없다" },
  "maven-shaded-dependency": { compare: true, reason: "lockfile 없음. 정답 컴포넌트의 POM 에 범위 버전이 없고, 내장 컴포넌트는 고정된 JAR 의 내용이다" },
  "maven-vuln-pinned": { compare: true, reason: "lockfile 없음. 정답 컴포넌트의 POM 에 범위 버전이 없다" },
  "npm-nolock": { compare: true, reason: "lockfile 없음. debug 4.3.1 이 ms 를 2.1.2 로 정확히 고정한다" },
  "php-nolock": { compare: false, reason: "monolog 가 psr/log 를 범위로 요구해 새 판이 나오면 달라진다" },
  "ruby-nolock": { compare: false, reason: "mustermann 이 ruby2_keywords 를 범위로 요구해 새 판이 나오면 달라진다" },
  "cpp-conan": { compare: false, reason: "libpng recipe 가 zlib 을 범위로 요구한다. 정답에 버전이 없다" },
  "gradle-distinct-subproject": { compare: false, reason: "정답에 전이 버전이 없다" },
  "gradle-lock": { compare: false, reason: "gradle.lockfile 로 결정적이지만 정답에 전이 버전이 없다" },
  "gradle-nolock": { compare: false, reason: "정답에 전이 버전이 없다" },
  "gradle-samename-subproject": { compare: false, reason: "정답에 전이 버전이 없다" },
  "gradle-toolchain25": { compare: false, reason: "정답에 전이 버전이 없다" },
  "gradle-wrapper-legacy": { compare: false, reason: "정답에 전이 버전이 없다" },
  "maven-duplicate-dependency": { compare: false, reason: "정답에 전이 버전이 없다" },
  "py-pinned": { compare: false, reason: "직접만 고정이라 전이는 설치 시점의 판이다. 정답에 버전이 없다" },
  "firmware-openwrt": { compare: false, reason: "펌웨어는 규칙과 무관하게 이미 이름과 버전으로 대조한다" },
  "maven-patched-fork": { compare: false, reason: "바이너리는 규칙과 무관하게 이미 이름과 버전으로 대조한다" },
  "maven-shade-relocated": { compare: false, reason: "바이너리는 규칙과 무관하게 이미 이름과 버전으로 대조한다" },
  "maven-uber-jar": { compare: false, reason: "바이너리는 규칙과 무관하게 이미 이름과 버전으로 대조한다" },
  "maven-uber-jar-bare": { compare: false, reason: "바이너리는 규칙과 무관하게 이미 이름과 버전으로 대조한다" },
};

/**
 * 정답의 affectedPurl 말고도 같은 권고가 지목하는 정답 컴포넌트. 정답의 모든 CVE(Debian 이미지 제외)를 OSV 에서 조회해,
 * 권고의 영향 패키지 중 정답 컴포넌트이고 버전이 영향 범위에 드는 것을 모두 옮겼다(도구 출력으로 고른 것이 아니다, 2026-12-27).
 * 출처는 OSV API(https://api.osv.dev/v1/vulns/<권고>)이고, 아래 세 권고는 2026-12-27 에 다시 조회해 영향 범위를 확인했다.
 * 규칙을 채택하면 정답 파일로 옮긴다. 키는 fixture 와 정답 CVE.
 */
export const ADVISORY_PACKAGES: Record<string, Record<string, string[]>> = {
  "app-caddy": {
    // GHSA-q7gw-24fr-5p69(2026-11-23 수정판): otel/sdk 1.33.0, otel/sdk/log 0.9.0, otel/trace 1.35.0 부터 1.47.0 미만
    "CVE-2026-128085": ["pkg:golang/go.opentelemetry.io/otel/sdk/log", "pkg:golang/go.opentelemetry.io/otel/trace"],
  },
  "maven-shaded-dependency": {
    // GHSA-prj3-ccx8-p6x4(2026-09-10 수정판): netty-codec-http2 와 함께 grpc-netty-shaded 1.75.0 미만
    "CVE-2025-55163": ["pkg:maven/io.grpc/grpc-netty-shaded"],
    // GHSA-f6hv-jmp6-3vwv(2026-09-10 수정판): netty-codec-http 와 함께 netty-codec-http2 4.1.133.Final 미만
    "CVE-2026-42587": ["pkg:maven/io.netty/netty-codec-http2"],
  },
};

/**
 * 정답 배포판 바이너리 패키지의 소스 패키지. 출처는 image-debian-backport 의 이미지(expected/image-debian-backport.json 의 input.ref,
 * sha256 해시로 고정)에 든 /var/lib/dpkg/status.d 의 Source 필드이고, 2026-12-20 에 truth/vuln-recheck.json 의 debSource 로
 * 기록했다. 두 값이 같은지 테스트가 확인한다.
 */
export const DISTRO_SOURCE: Record<string, string> = { libc6: "glibc", libssl3: "openssl" };
