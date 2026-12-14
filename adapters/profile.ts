// 실행 프로필: 같은 고정 버전 도구를 두 방식으로 돌린다. 근거와 출처는 docs/tool-settings.md.
//   default      지금까지의 측정 방식(도구 기본값에 가깝게, 회차 결과와 공개 리더보드의 기준).
//   recommended  각 도구의 공식 문서가 권장하는 설정을 켠다(문서 근거가 있는 것만, 추정은 넣지 않는다).
// 두 프로필의 결과가 섞이지 않게 결과 디렉토리를 나누고(results/public-recommended 등),
// run-info.json 과 outputs.json 의 각 행에 프로필을 남긴다.
import path from "node:path";
import { readFile, readdir } from "node:fs/promises";

export type Profile = "default" | "recommended";
export const PROFILES: readonly Profile[] = ["default", "recommended"];

/** SCAB_PROFILE 을 읽는다. 비어 있으면 default, 모르는 값이면 실행을 멈춘다(오타로 기본 결과를 덮지 않게). */
export function runProfile(env: NodeJS.ProcessEnv = process.env): Profile {
  const v = env.SCAB_PROFILE?.trim() || "default";
  if (!(PROFILES as readonly string[]).includes(v)) {
    throw new Error(`SCAB_PROFILE=${v}: 알 수 없는 프로필이다(${PROFILES.join(", ")} 중 하나)`);
  }
  return v as Profile;
}

export const isRecommended = (env: NodeJS.ProcessEnv = process.env): boolean => runProfile(env) === "recommended";

/** 결과 디렉토리 이름. default 는 기존 이름(public, private) 그대로, 그 밖의 프로필은 접미사를 붙인다. */
export function resultsDirName(kind: "public" | "private", profile: Profile = runProfile()): string {
  return profile === "default" ? kind : `${kind}-${profile}`;
}

/**
 * cdxgen 공식 JDK 이미지(cdxgen 13.9.0, 다중 아키텍처 index 의 sha256 으로 고정). 태그 v13 은 움직이므로 쓰지 않는다.
 * 출처: cdxgen docs/ADVANCED.md "Legacy dotnet and Java projects", "Scenario B: legacy Java project".
 */
export const CDXGEN_JDK_IMAGES: Record<number, string> = {
  11: "ghcr.io/cdxgen/cdxgen-java11:13.9.0@sha256:7b8593365f865b687f75c1c9792b1493cc9e14591506b3ef9f2168adf46ed861",
  25: "ghcr.io/cdxgen/cdxgen-temurin-java25:13.9.0@sha256:10b995b049a601623b7c965350cdbe3af60a3ff302499d09b2e326b6d2a74854",
};

export interface JdkNeed {
  version: number;
  why: string;
}

/** "9.3.1" 같은 Gradle 버전을 [major, minor] 로. */
function gradleVersion(v: string): [number, number] {
  const [a, b] = v.split(".").map((x) => Number.parseInt(x, 10));
  return [a || 0, b || 0];
}

/**
 * 빌드가 요구하는 JDK 를 fixture 자신의 선언에서 읽는다. 사람이 fixture 마다 고르지 않고 모든 Gradle 입력에 같은 규칙을 쓴다.
 *  1. 빌드 스크립트의 툴체인 선언(JavaLanguageVersion.of(N))이 있으면 JDK N.
 *  2. 없고 wrapper 의 Gradle 이 7.3 보다 낮으면 JDK 11. Gradle 호환표에서 JDK 17 로 Gradle 을 실행하려면 7.3 이상이
 *     필요하고, JDK 11 은 5.0 부터 된다(https://docs.gradle.org/current/userguide/compatibility.html).
 *  3. 그 밖에는 undefined(도구의 기본 JDK 를 그대로 쓴다).
 * Maven 은 빌드가 특정 JDK 를 요구한다는 표준 선언이 없어(enforcer 등은 프로젝트마다 다르다) 대상으로 삼지 않는다.
 */
export async function requiredJdk(srcDir: string): Promise<JdkNeed | undefined> {
  let names: string[];
  try {
    names = await readdir(srcDir);
  } catch {
    return undefined;
  }
  const scripts = names.filter((n) => /^build\.gradle(\.kts)?$/.test(n));
  if (!scripts.length) return undefined;
  for (const s of scripts) {
    const text = await readFile(path.join(srcDir, s), "utf8").catch(() => "");
    const m = text.match(/JavaLanguageVersion\.of\(\s*(\d+)\s*\)/);
    if (m) return { version: Number(m[1]), why: `${s} 의 툴체인 선언(JavaLanguageVersion.of(${m[1]}))` };
  }
  const props = await readFile(path.join(srcDir, "gradle", "wrapper", "gradle-wrapper.properties"), "utf8").catch(() => "");
  const v = props.match(/gradle-(\d+(?:\.\d+)*)-(?:bin|all)\.zip/)?.[1];
  if (v) {
    const [maj, min] = gradleVersion(v);
    if (maj < 7 || (maj === 7 && min < 3)) return { version: 11, why: `Gradle wrapper ${v} 는 JDK 17 에서 실행되지 않는다(Gradle 호환표)` };
  }
  return undefined;
}

/**
 * ORT 저장소 설정(.ort.yml 형식)의 범위(scope) 제외. ORT 101.0.0 의 examples/*.ort.yml(gradle, gradle-android, maven,
 * npm, yarn, cargo, composer, bundler, go-mod)에 실린 패턴을 그대로 합쳤다. 우리가 새로 정한 패턴은 없다.
 * 출처: https://oss-review-toolkit.org/ort/docs/configuration/ort-yml#excluding-scopes
 * fixture 안에 쓰지 않고 작업 디렉토리에 만들어 --repository-configuration-file 로 넘긴다.
 */
export const ORT_SCOPE_EXCLUDES: { pattern: string; reason: string; comment: string }[] = [
  { pattern: "test.*", reason: "TEST_DEPENDENCY_OF", comment: "Packages for testing only. (gradle, gradle-android examples)" },
  { pattern: ".*Test.*", reason: "TEST_DEPENDENCY_OF", comment: "Packages for testing only. (gradle-android example)" },
  { pattern: "test", reason: "TEST_DEPENDENCY_OF", comment: "Packages for testing only. (maven, bundler examples)" },
  { pattern: "provided", reason: "PROVIDED_DEPENDENCY_OF", comment: "Packages provided at runtime by the JDK or container only. (maven example)" },
  { pattern: "devDependencies", reason: "DEV_DEPENDENCY_OF", comment: "Packages for development only. (npm, yarn examples)" },
  { pattern: "dev-dependencies", reason: "DEV_DEPENDENCY_OF", comment: "Packages for development only. (cargo example)" },
  { pattern: "build-dependencies", reason: "BUILD_DEPENDENCY_OF", comment: "Packages for building the code only. (cargo example)" },
  { pattern: "require-dev", reason: "DEV_DEPENDENCY_OF", comment: "Packages for development only. (composer example)" },
  { pattern: "vendor", reason: "DEV_DEPENDENCY_OF", comment: "Packages to build and test the main module. (go-mod example)" },
];

/** ORT_SCOPE_EXCLUDES 를 .ort.yml 형식 문자열로. 값에 YAML 특수문자가 없어 따옴표만 씌운다. */
export function ortRepositoryConfig(): string {
  const q = (s: string): string => JSON.stringify(s);
  const lines = ["# sca-benchmark recommended profile: scope excludes from ORT 101.0.0 examples/*.ort.yml", "excludes:", "  scopes:"];
  for (const e of ORT_SCOPE_EXCLUDES) {
    lines.push(`  - pattern: ${q(e.pattern)}`, `    reason: ${q(e.reason)}`, `    comment: ${q(e.comment)}`);
  }
  return lines.join("\n") + "\n";
}
