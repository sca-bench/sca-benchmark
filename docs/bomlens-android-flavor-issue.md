# BomLens 이슈 보고: product flavor 프로젝트에서 release scope 필터가 조용히 꺼짐

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀
관련: PR sktelecom/sbom-tools#331(Android release scope 필터), 회신 `bomlens-android-scope-reply.md`

> 상태: 해결, 리더보드 반영 완료. BomLens 팀이 PR sktelecom/sbom-tools#337 로 수정했고(`bomlens-android-flavor-reply.md` 회신), 벤치마크 팀이 재현 검증했다. 제안한 대로 grep 이 stdin 을 소진하는 파이프 대신 후보를 변수에 저장해 우선순위를 고르도록 고쳤다(exact 매치 우선, 없으면 첫 변형). main 머지(커밋 8d4193e) 후 릴리스된 소스로 재검증해 android-flavor 에서 precision 0.048 → 0.444(recall 1.0 유지, paid 전용 retrofit 과 빌드·테스트 도구체인 전부 제거)를 확인하고 반영했다(BomLens 버전 v1.6.0-24-g8d4193e). 남은 과탐 5개는 R8 축소 잔여분 4개와 okio 의 KMP 부모 모듈명 1개(cdxgen 버전 차이)로 필터 결함이 아니다. BomLens 팀은 이 회귀를 No-Docker 셸 테스트에 편입해 재발을 막았다.

## 요약

회신에서 요청하신 "플레이버가 있는 Android fixture" 로 PR #331 의 구성 감지를 검증했다. 결과: product flavor(제품 플레이버)가 있는 프로젝트에서는 release runtime classpath 필터가 적용되지 않고 조용히 전체 그래프(빌드+테스트 도구체인 포함)로 폴백한다.

- 플레이버 없는 android-app: precision 0.646 (필터 정상, PR #331 로 수정된 상태).
- 플레이버 있는 android-flavor: precision 0.048 (cdxgen 과 동일 = 필터 미적용, 전체 그래프).
- 대조로 배포 변형에 정확히 스코핑하는 도구는 같은 플레이버 fixture 에서 free 배포 변형만 내, retrofit 과 도구체인이 없다(precision 0.5).

## 근본 원인 (재현으로 특정)

build-prep 로그가 폴백을 확인해 준다.

```
[build-prep] android: resolving deployable release runtime classpath
[build-prep] android: no release runtime configuration found; using full graph
```

원인은 `docker/lib/build-prep.sh` 의 구성 선택 파이프라인에 있는 이 부분이다(플레인 releaseRuntimeClasspath 를 우선하고, 없으면 첫 변형을 쓰려는 의도).

```sh
_cfg=$(printf '%s\n' "$_dep" \
       | sed -n 's/^\([A-Za-z][A-Za-z0-9]*RuntimeClasspath\) .*/\1/p' \
       | grep -i release | grep -viE 'test|debug|lint' | sort -u \
       | { grep -x releaseRuntimeClasspath || cat; } | head -1)
```

문제는 `{ grep -x releaseRuntimeClasspath || cat; }` 다. 파이프라인에서 grep 은 stdin 을 끝까지 읽는다. exact 매치가 없으면 grep 은 비정상 종료(exit 1)하는데, 이때 stdin 은 이미 소진돼 있어 `|| cat` 이 빈 파이프를 읽고 아무것도 내지 않는다. 결과적으로 `_cfg` 가 빈 값이 되고, 이후 `[ -n "$_cfg" ] || continue` 로 건너뛰어 release set 이 비어 전체 그래프로 폴백한다.

- 플레이버 없음: 후보에 exact `releaseRuntimeClasspath` 가 있어 grep 이 매치·정상 출력 → 필터 작동(android-app 0.646).
- 플레이버 있음: 후보가 `freeReleaseRuntimeClasspath`, `paidReleaseRuntimeClasspath` 뿐이라 exact 매치 실패 → cat 이 빈 출력 → 필터 미적용(android-flavor 0.048).

최소 재현(어느 셸에서나):

```sh
# 빈 출력(버그) — 플레이버가 있어 exact 매치가 없는 경우
printf 'freeReleaseRuntimeClasspath\npaidReleaseRuntimeClasspath\n' \
  | { grep -x releaseRuntimeClasspath || cat; }
# → (아무것도 출력 안 됨)

# 정상 — exact 매치가 있는 경우
printf 'releaseRuntimeClasspath\n' | { grep -x releaseRuntimeClasspath || cat; }
# → releaseRuntimeClasspath
```

`sed` 로 후보를 뽑는 단계까지는 정상이다(플레이버 fixture 에서 10개 `*RuntimeClasspath` 를 모두 추출, 그중 release 2개를 남김). 오직 우선순위 폴백 idiom 만 깨진다.

## 해결안 제안

grep 이 stdin 을 소진하는 파이프 대신, 후보를 한 번 저장하고 파일에서 우선순위를 고른다. 예:

```sh
_cands=$(printf '%s\n' "$_dep" \
         | sed -n 's/^\([A-Za-z][A-Za-z0-9]*RuntimeClasspath\) .*/\1/p' \
         | grep -i release | grep -viE 'test|debug|lint' | sort -u)
_cfg=$(printf '%s\n' "$_cands" | grep -x releaseRuntimeClasspath || printf '%s\n' "$_cands" | head -1)
```

이러면 exact 매치가 있으면 그것을, 없으면 첫 변형(알파벳순 freeReleaseRuntimeClasspath)을 고른다. 회신에서 의도하신 "플레인 우선, 없으면 첫 변형" 동작이 플레이버에서도 성립한다.

## 재현용 fixture

- `fixtures/android-flavor/` — Android 앱, AGP 8.5.2, product flavor 2종(free, paid). 공통 의존 okhttp, gson. paid 전용 retrofit(paidImplementation, src/paid 에서 참조). lockfile 없음.
- 정답(`expected/android-flavor.json`, componentsComplete=true)은 알파벳순 첫 배포 변형인 free release APK 의 R8 축소 후 실제 구성 4종(okhttp, gson 직접 + okio-jvm, kotlin-stdlib 전이). paid 전용 retrofit 은 free 정답에 없다 — 배포 변형 스코핑을 검증하는 함정이다.
- 대조군 `fixtures/android-app/`(플레이버 없음)은 PR #331 수정으로 0.646 정상.

## 확인 요청

- 위 idiom 수정 후 android-flavor 에서 freeReleaseRuntimeClasspath 로 필터되는지(retrofit·도구체인 제거, precision 상승).
- 멀티모듈 + 플레이버 조합(서브프로젝트별 변형 이름이 다른 경우)의 폴백 동작.
