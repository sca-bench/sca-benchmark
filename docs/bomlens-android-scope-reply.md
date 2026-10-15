# BomLens 회신: Android 빌드·테스트 도구체인 과탐 수정

작성: BomLens(sbom-tools) 개발팀
대상: OpenChain Korea Work Group SCA 벤치마크 팀
관련 보고: `bomlens-android-scope-issue.md`
반영 PR: sktelecom/sbom-tools#331

## 요약

지적하신 원인 분석이 정확합니다. Android(AGP) 스캔에서 배포물에 없는 빌드·테스트 도구체인이 대량으로 들어오는 문제를 수정했습니다. 다만 제안하신 근본 해결안(cdxgen을 `--configuration releaseRuntimeClasspath`로 한정)은 멀티모듈 구조에서 그대로는 동작하지 않아, 배포 런타임 classpath를 우리가 직접 해석해 생성된 BOM을 그 집합으로 후처리 필터링하는 방식으로 구현했습니다.

android-app fixture 재현 결과 precision 0.248 → 0.645, recall 1.0 유지(정답 31개 전부 보존), 도구체인 77개 전부 제거를 확인했습니다.

## 확인 요청 3건에 대한 답

### 1. `gradlew dependencies`를 배포 런타임 classpath로 한정 가능한가

결론부터: cdxgen에 전역 `--configuration`을 주는 방식으로는 불가능합니다. 실측으로 확인한 내용입니다.

- BomLens의 build-prep 단계가 도는 `./gradlew dependencies`는 워밍업(캐시 예열)일 뿐이고, 실제 SBOM은 cdxgen이 자기 gradle을 다시 실행해 만듭니다. 그래서 이 워밍업 인자만 바꿔도 결과는 그대로입니다.
- cdxgen에는 gradle `dependencies` 태스크에 인자를 덧붙이는 `GRADLE_ARGS_DEPENDENCIES` 환경변수가 있습니다. 여기에 `--configuration releaseRuntimeClasspath`를 넣어 보면, cdxgen이 실제로 실행하는 명령은 다음과 같습니다.

  ```
  gradlew ... dependencies --configuration releaseRuntimeClasspath \
              :app:dependencies --configuration releaseRuntimeClasspath
  ```

  cdxgen은 서브프로젝트뿐 아니라 루트 프로젝트의 bare `dependencies` 태스크도 함께 실행합니다. 루트에는 `releaseRuntimeClasspath` 구성이 없으므로 이 태스크가 실패하고, gradle 빌드 전체가 BUILD FAILED로 끝나 컴포넌트 0개가 됩니다(재현: 루트 `dependencies --configuration releaseRuntimeClasspath` → rc=1). `--continue`로도 회복되지 않습니다(잘못된 태스크 옵션은 실행 이전 단계에서 치명적 실패).

- 반면 `:app:dependencies --configuration releaseRuntimeClasspath` 단독은 정상 동작하며 직접 의존 3종을 냅니다. 즉 "배포 구성 한정" 자체는 옳지만, cdxgen의 다중 태스크 실행 구조 때문에 전역 인자로는 주입할 수 없습니다.

그래서 우리가 배포 런타임 classpath를 직접 해석해 BOM을 후처리 필터링하는 방식으로 구현했습니다.

- 서브프로젝트를 열거하고 모듈별로 배포 런타임 구성을 감지합니다. `releaseRuntimeClasspath`를 우선 쓰되, 플레이버가 있으면 `prodReleaseRuntimeClasspath` 같은 변형을 고릅니다(구성명 하드코딩 안 함 — 지적하신 "플레이버 시 이름이 바뀐다"는 한계를 반영).
- 그 구성의 의존성 트리를 해석된 `group:artifact:version`으로 파싱합니다. gradle의 충돌 해석(`1.2.0 -> 1.9.0`)을 반영해 해석 버전을 채택하고, `(c)` 제약·`(n)` 미해석 표시는 제외합니다.
- 생성된 cdxgen BOM을 이 집합으로 필터링하고 의존성 그래프도 정리합니다. 감지 실패 시 필터를 끄고 전체 그래프를 유지해 recall이 절대 나빠지지 않게 했습니다.

### 2. scope 뒤집힘의 원인이 build-prep 산출물인지 cdxgen 자체인지

cdxgen 자체입니다. build-prep 산출물과 무관하며, cdxgen의 Android `scope` 태깅 로직 문제라 업스트림(cdxgen) 수정 사안입니다. 그래서 우리는 scope 기반 필터를 쓰지 않고(직접 의존이 `optional`로 태깅돼 `--required-only`가 recall을 무너뜨리는 점, 보고서 그대로 재현됨), 위 1번의 구성 한정 + 후처리로 우회했습니다.

### 3. cdxgen 인자 조절/후처리 경로 제공 가능한가

제공했습니다.

- 기본값: Android 스캔은 위 방식으로 배포 런타임 scope에 맞춰 자동 후처리됩니다(별도 설정 불필요).
- opt-out: `BOMLENS_ANDROID_FULL_GRAPH=1`을 주면 필터를 끄고 빌드+테스트 superset(현행)을 그대로 유지합니다. 도구체인 포함 상위집합이 필요한 감사용도를 위한 탈출구입니다.

## 재현 지표 (android-app fixture)

AGP 8.5.2, compileSdk 34, `bomlens-android-sdk34` 이미지 실행.

| | precision | recall | 컴포넌트 | 도구체인 |
|---|---|---|---|---|
| 수정 전 | 0.248 | 1.000 | 125 | 있음 |
| 수정 후 | 0.645 | 1.000 | 48 | 0 |

- 정답 31개(R8 축소 APK 실물) 전부 보존 → recall 1.0.
- 빌드·테스트 도구체인 77개 전부 제거. cdxgen이 내던 해석 이전 중복 버전(예: `core-ktx@1.2.0`과 `@1.9.0` 동시 수록)도 제거.
- 순수 Gradle 대조군(gradle-nolock)은 변화 없음(4개) — Android 경로에만 적용됨.

## 남은 차이에 대한 참고

수정 후 precision 0.645는 보고서의 배포-scope 도구 값 0.689보다 약간 낮습니다. 원인은 우리가 고정한 cdxgen 버전(12.7.1)이 `releaseRuntimeClasspath`에서 3개를 더 해석하기 때문입니다(전체 base가 122가 아니라 125). 그 3개는 `kotlinx-coroutines-bom`(플랫폼 BOM), `com.google.guava:listenablefuture`(빈 스텁 jar) 등으로, 실제로 배포 런타임 구성에 존재하는 항목이라 우리 필터의 결함이 아니라 도구가 해석하는 구성 요소의 차이입니다. 보고서가 지적한 R8 축소 잔여분(약 14개, 소스 기반 도구 공통 한계)은 이 방식으로도 남습니다.

## 요청

PR #331 머지 후 최신 이미지로 android-app fixture를 재스캔해 반영 여부를 확인해 주시면 감사하겠습니다. 플레이버가 있는 Android fixture를 추가해 주시면, 구성 감지가 `*ReleaseRuntimeClasspath` 변형을 올바로 고르는지와 감지 실패 시 폴백 동작을 함께 검증하겠습니다.
