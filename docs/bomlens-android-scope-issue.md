# BomLens 이슈 보고: Android 프로젝트에서 빌드·테스트 도구체인이 앱 컴포넌트로 과탐됨

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀

> 상태: 해결, 리더보드 반영 완료. BomLens 팀이 PR sktelecom/sbom-tools#331 로 수정했고(`bomlens-android-scope-reply.md` 회신), 벤치마크 팀이 재현 검증했다. 배포 런타임 classpath 로 후처리 필터링하는 방식이며, android-app fixture 에서 precision 0.254 → 0.646(recall 1.0 유지, 빌드·테스트 도구체인 77개 전부 제거)을 실측으로 확인했다. PR 이 main 에 머지된 뒤(커밋 10d31d4) 릴리스된 소스로 재검증해 같은 값을 얻고 공개 리더보드에 반영했다(BomLens 버전 v1.6.0-2-g10d31d4). 남은 과탐 17개는 R8 축소 잔여분 14개(소스 기반 도구 공통 한계)와 cdxgen 버전 차이 3개(coroutines-bom, KMP 부모 모듈명)로, 도구체인은 남지 않는다.

## 요약

BomLens 가 Android(Android Gradle Plugin, 이하 AGP) 프로젝트를 스캔하면, 배포물(APK)에 들어가지 않는 빌드·테스트 도구체인을 앱 컴포넌트로 대량 포함한다. 의존성 3개짜리 최소 Android 앱에서 122개를 내고, 그중 91개가 배포물 기준 과탐이다(precision 0.254). 같은 앱을 배포 변형의 런타임 classpath 로만 해석하는 도구는 45개를 내 precision 0.689 다.

순수 Gradle(Android 아님) 프로젝트에서는 이 문제가 없다. 따라서 AGP 프로젝트 처리에 한정된 문제다.

recall 은 1.0 으로 실제 의존성을 모두 찾는다. 문제는 precision 이다. 빌드 그래프를 완전히 해석하는 강점이, 배포물에 없는 것까지 담는 약점으로 이어진다.

## 증상 (component 축, sca-benchmark 측정)

| fixture | 입력 | BomLens 검출/과탐 | precision | recall |
|---|---|---|---|---|
| android-app | Android(AGP), lockfile 없음 | 122 / 91 | 0.254 | 1.0 |
| gradle-nolock | 순수 Gradle, lockfile 없음 | 4 / 1 | 0.75 | 1.0 |
| gradle-lock | 순수 Gradle, lockfile 있음 | 4 / 1 | 0.75 | 1.0 |

- 순수 Gradle 은 실제 의존성만 깔끔히 낸다(과탐 1개는 jackson-bom 으로, 별개 사안).
- Android 만 과탐이 91개로 급증한다.
- 참고: BomLens 의 android-app 결과는 cdxgen 을 직접 실행한 결과와 동일하다(검출 122, 과탐 91). BomLens 가 내부적으로 cdxgen(bomlens-android-sdk34 이미지)을 실행하기 때문이다.

## 과탐 91개의 구성

두 갈래로 나뉜다.

1. 빌드·테스트 도구체인 약 77개 (AGP 고유, 이 이슈의 핵심)
   - 계측 테스트 실행기(Unified Test Platform): `com.android.tools.utp:*`, `com.google.testing.platform:*`
   - 테스트 실행기의 기기 통신 스택: `io.netty:*`, `io.grpc:*`, `com.google.protobuf:*`
   - 빌드 도구: `com.android.tools:*`, `com.android.tools.ddms:ddmlib`, `net.java.dev.jna:*`
   이들은 APK 를 빌드하고 테스트하는 데 쓰일 뿐 배포 APK 에 들어가지 않는다.

2. R8 축소로 제거되는 런타임 전이 약 14개
   - `androidx.core:core-ktx`, `androidx.viewpager:viewpager`, `androidx.drawerlayout:drawerlayout` 등.
   - 배포 변형의 런타임 classpath 에는 있으나, R8(안드로이드 빌드의 코드 축소 도구, ProGuard 후속)이 실제 패키징 때 코드 참조가 없다고 잘라낸다.
   - 이 14개는 배포-scope 로 스코핑하는 도구도 과탐한다. 소스 기반 도구의 공통 한계다(아래 한계 절 참조).

## 원인

BomLens 의 build-prep 단계가 Android/Gradle 에서 다음을 실행한다.

```
./gradlew --no-daemon dependencies
```

`gradlew dependencies` 는 배포 구성(configuration) 하나가 아니라 프로젝트의 모든 구성을 해석한다. 순수 Gradle 은 의미 있는 구성이 사실상 런타임 classpath 뿐이라 이래도 실제 의존성만 나온다. 반면 AGP 는 자신의 빌드, 계측 테스트 인프라를 별도 구성(androidTestUtil, 계측 테스트, lint 등)으로 등록하므로, 모든 구성을 긁으면 그 도구체인까지 앱 컴포넌트로 들어온다.

즉 빌드 해석이 부정확한 것이 아니라, 배포에 무관한 구성까지 전부 담는 구성 선택의 문제다.

추가로, cdxgen 이 Android 에서 매기는 CycloneDX `scope` 필드가 신뢰할 수 없다. android-app 에서 실제 직접 의존 3종(appcompat, okhttp, gson)이 `optional` 로, 배포물에 없는 일부가 `required` 로 태깅된다(정답 31개 중 required 태깅은 5개뿐). 그래서 cdxgen `--required-only` 로 걸러도 직접 의존이 빠지고 recall 이 0.19 로 무너진다. scope 기반 필터가 현재로선 안전한 완화책이 아니다.

## 해결안 제안

1. 근본: Android 프로젝트는 배포 변형의 런타임 classpath 만 해석한다.
   `./gradlew :app:dependencies --configuration releaseRuntimeClasspath` 처럼 배포 구성으로 한정하면 빌드, 테스트 도구체인 약 77개가 빠진다. 검산: 이 구성의 해석 결과가 정확히 45개이고, 이 방식으로 스코핑하는 도구가 precision 0.689, recall 1.0 을 낸다. BomLens 도 같은 값에 도달할 수 있다.
2. 전제: cdxgen 의 Android `scope` 태깅을 바로잡으면(런타임을 required, 빌드·테스트를 excluded) 다운스트림에서 scope 로 안전하게 필터할 수 있다. 이는 근본 원인이 cdxgen(업스트림)에 있어, cdxgen 수정이 필요한 부분이다.
3. 완화: 위 근본 수정 전까지, BomLens 가 cdxgen 인자를 조절할 수단(환경변수 등)을 노출하거나 생성 BOM 을 런타임 스코프로 후처리하면, 사용자가 배포물 기준 SBOM 을 얻을 수 있다. 현재 build-prep 의 cdxgen 인자는 고정돼 있고 주입 지점이 없다.

## 한계 (참고)

과탐 14개(R8 축소로 제거되는 런타임 전이)는 위 구성 선택으로도 제거되지 않는다. 배포 런타임 classpath 에는 실제로 있고, R8 이 빌드 시점에 코드 참조 여부로 제거하기 때문이다. 이를 없애려면 실제로 빌드한 APK 나 R8 산출물(mapping.txt, usage.txt)을 읽어야 하는데, 이는 의존성 그래프 해석의 범위를 넘는다. 따라서 소스 기반 도구의 현실적 precision 상한은 약 0.689 이며, 위 해결안은 BomLens 를 그 상한까지 끌어올리는 것이 목표다.

## 재현용 fixture

sca-benchmark 저장소(github.com/haksungjang/sca-benchmark)의 fixture 로 재현할 수 있다.

- `fixtures/android-app/` — Android 앱 소스, AGP 8.5.2, lockfile 없음. 직접 의존 appcompat(AAR), okhttp, gson. 정답은 R8 축소한 release APK 에 실제 남는 31개(`expected/android-app.json`, componentsComplete=true).
- `fixtures/gradle-nolock/`, `fixtures/gradle-lock/` — 순수 Gradle 대조군(과탐 없음).

정답 도출 절차는 `expected/android-app.json` 의 notes 에 있다(release APK 빌드 후 R8 mapping.txt 와 releaseRuntimeClasspath 해석 아티팩트를 교집합).

## 확인 요청

- Android build-prep 의 `gradlew dependencies` 를 배포 변형의 런타임 classpath 로 한정할 수 있는가?
- cdxgen 의 Android `scope` 태깅이 뒤집히는 원인이 build-prep 산출물인지 cdxgen 자체인지.
- BomLens 에서 cdxgen 인자를 조절하거나 BOM 을 후처리할 경로를 제공할 수 있는지.
