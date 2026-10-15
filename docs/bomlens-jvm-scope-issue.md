# BomLens 이슈 보고: JVM(Maven·Gradle) 직접 의존성이 전이로 분류됨

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀

> 상태: 이미 전달돼 sbom-tools 에서 수정됨. 아래는 기록 보존용이다. 리더보드의 bomlens 직접/전이 수치는 이전 측정이므로, 현 버전으로 재측정하면 반영된다.

## 요약

BomLens 가 Maven·Gradle 프로젝트에서 **모든 의존성을 transitive 로 표시하고 직접(direct) 의존성을 식별하지 못한다.** npm 프로젝트는 정상이며, cdxgen 을 직접 실행하면 같은 입력에서 직접 의존성을 식별한다. 따라서 BomLens 의 build-prep 경로(JVM 빌드·resolve 후 cdxgen)에서 scope 신호가 손실되는 것으로 보인다.

컴포넌트·취약점 매칭 점수에는 영향이 없으나(버전까지 내므로 매칭은 됨), SBOM 의 직접/전이 scope 정확성이 떨어진다. 직접 의존성은 관리 책임과 업그레이드 우선순위 판단의 근거라 SBOM 품질에 영향을 준다.

## 증상 (직접 의존성 수: BomLens vs cdxgen 직접 실행)

| fixture | 생태계 | BomLens 직접/발견 | cdxgen 직접 실행 직접/발견 |
|---|---|---|---|
| java-maven | Maven | **0 / 2** | 1 / 2 |
| gradle-nolock | Gradle | **0 / 4** | 1 / 4 |
| gradle-lock | Gradle | **0 / 4** | 1 / 4 |
| node-lock | npm | 2 / 3 | 2 / 3 |
| npm-nolock | npm | 2 / 3 | 2 / 3 |

- JVM(Maven·Gradle): BomLens 만 직접 0. cdxgen 직접 실행은 직접 의존성(예: jackson-databind, log4j-core)을 식별한다.
- npm: BomLens 와 cdxgen 모두 직접 2 로 정상 — 결함은 npm 에는 없다.
- 예: gradle 프로젝트의 `implementation 'com.fasterxml.jackson.core:jackson-databind:2.13.0'` 은 직접 의존성인데, BomLens 출력에서는 transitive 로 분류된다.

## 재현용 fixture

sca-benchmark 저장소(github.com/haksungjang/sca-benchmark)의 fixture 로 재현할 수 있다. 위치만 안내한다(접근 권한이 필요하면 별도 요청).

- `fixtures/java-maven/` — Maven(pom.xml). 직접 log4j-core + 전이 log4j-api.
- `fixtures/gradle-nolock/` — Gradle, lockfile 없음. 직접 jackson-databind + 전이 jackson-core, jackson-annotations.
- `fixtures/gradle-lock/` — Gradle, gradle.lockfile 사용. 같은 의존성.
- `fixtures/node-lock/` — npm(정상 대조군). 직접 minimist, debug + 전이 ms.

각 fixture 의 기대 scope 는 `expected/<name>.json` 의 components[].scope(direct/transitive)에 있다.

## 원인 추정

cdxgen 을 소스에 직접 실행하면 pom.xml·build.gradle 의 직접 선언(dependencies / implementation)을 직접 의존성으로 식별한다. 반면 BomLens 는 build-prep 으로 JVM 을 빌드·resolve 한 뒤 cdxgen 이 그 산출물(해석된 전체 그래프)을 읽는데, 이때 직접/전이 구분이 사라지고 전부 transitive 로 표시된다. 근본 원인이 build-prep 의 JVM resolve 산출물에 직접 의존성 표시가 없어서인지, cdxgen 이 그 입력에서 scope 를 못 읽어서인지는 BomLens 팀의 확인이 필요하다.

## 확인 요청

- BomLens 의 JVM build-prep 산출물(또는 cdxgen 에 넘기는 입력)에 직접/전이 구분 정보가 보존되는가?
- cdxgen 을 build-prep 없이 직접 실행했을 때와 scope 결과를 비교(위 표 재현).
- npm 은 정상인데 JVM 만 다른 이유(예: npm 은 lockfile 파싱, JVM 은 빌드 그래프 경유).
