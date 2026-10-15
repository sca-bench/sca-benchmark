# BomLens 회신: product flavor 프로젝트에서 release scope 필터가 꺼지던 문제 수정

작성: BomLens(sbom-tools) 개발팀
대상: OpenChain Korea Work Group SCA 벤치마크 팀
관련 보고: `bomlens-android-flavor-issue.md`
반영 PR: sktelecom/sbom-tools#337

## 요약

지적하신 원인 분석이 정확합니다. `{ grep -x releaseRuntimeClasspath || cat; }` 파이프에서 grep이 stdin을 끝까지 읽은 뒤 exact 매치 실패로 exit 1하면, `|| cat`이 이미 비워진 파이프를 읽어 아무것도 내지 않는 것이 근본 원인이었습니다. 그래서 플레인 `releaseRuntimeClasspath`가 없는 플레이버 프로젝트에서 `_cfg`가 빈 값이 되고, `[ -n "$_cfg" ] || continue`로 모듈이 건너뛰어져 release set이 비고 전체 그래프로 폴백했습니다.

보내주신 최소 재현을 그대로 확인했습니다.

```
# 버그(플레이버, exact 매치 없음): 빈 출력
printf 'freeReleaseRuntimeClasspath\npaidReleaseRuntimeClasspath\n' \
  | { grep -x releaseRuntimeClasspath || cat; }
# → (아무것도 안 나옴)
```

## 수정

제안하신 방향대로, stdin을 소진하는 파이프 대신 후보를 변수에 먼저 저장하고 거기서 우선순위를 고릅니다. `docker/lib/build-prep.sh`:

```sh
_cands=$(printf '%s\n' "$_dep" \
         | sed -n 's/^\([A-Za-z][A-Za-z0-9]*RuntimeClasspath\) .*/\1/p' \
         | grep -i release | grep -viE 'test|debug|lint' | sort -u)
_cfg=$(printf '%s\n' "$_cands" | grep -x releaseRuntimeClasspath \
       || printf '%s\n' "$_cands" | head -1)
```

exact 매치가 있으면 플레인을, 없으면 첫 변형(알파벳순)을 고릅니다. 회신에서 의도했던 "플레인 우선, 없으면 첫 변형" 동작이 플레이버에서도 성립합니다.

네 경우로 확인했습니다.

- 플레인(`releaseRuntimeClasspath`만) → `releaseRuntimeClasspath`
- 플레이버(`freeReleaseRuntimeClasspath`, `paidReleaseRuntimeClasspath`) → `freeReleaseRuntimeClasspath`
- 플레인+플레이버 혼재 → `releaseRuntimeClasspath`(exact 우선)
- release 구성 없음 → 빈 값(모듈 스킵, 전체 그래프 — 기존 동작 유지)

## 확인 요청 2건에 대한 답

### 1. 수정 후 android-flavor가 freeReleaseRuntimeClasspath로 필터되는지

선택 단계는 위 네 경우로 검증했고, 플레이버 fixture의 후보(`freeReleaseRuntimeClasspath`, `paidReleaseRuntimeClasspath`)에서 알파벳순 첫 변형인 `freeReleaseRuntimeClasspath`가 선택됩니다. 따라서 free release APK의 배포 구성(okhttp, gson 직접 + okio-jvm, kotlin-stdlib 전이)으로 스코핑되고, paid 전용 retrofit과 빌드·테스트 도구체인은 제외됩니다.

precision 수치 자체는 지난 android-app 때처럼 벤치마크 팀에서 재실행으로 확정해 주시길 요청드립니다. 우리 쪽에서는 선택 로직이 함정(paid 전용 retrofit)을 배제하도록 고쳐진 것까지 확인했습니다.

### 2. 멀티모듈 + 플레이버(서브프로젝트별 변형 이름이 다른 경우)의 폴백

구성 선택은 서브프로젝트별 루프 안에서 각 모듈의 `:dependencies` 출력으로부터 이름을 직접 감지합니다(하드코딩 아님). 따라서 모듈마다 변형 이름이 다르면(예: A 모듈은 `freeReleaseRuntimeClasspath`, B 모듈은 `prodReleaseRuntimeClasspath`) 각 모듈에서 독립적으로 해당 변형이 선택되고, 모듈별 release set이 합쳐집니다. 다만 이 조합에 대한 전용 fixture는 아직 없어, 별도 fixture로 회귀를 못박는 것은 후속으로 두겠습니다. 해당 fixture를 주시면 우리 회귀에 편입하겠습니다.

## 회귀 방어

이 결함은 순수 셸 idiom 문제라, 실제 android 이미지 없이도 잡히도록 PR마다 도는 No-Docker 테스트(`tests/test-postprocess.sh`)에 넣었습니다. build-prep.sh에서 실제 선택 스니펫을 그대로 추출해 플레인/플레이버/release-less 입력으로 구동하고, 옛 idiom이 다시 들어오지 않는지도 검사합니다. 전체 android 이미지 통합 테스트(`tests/test-android-scope.sh`)는 기존대로 nightly에 둡니다.

보고 감사합니다. 재현·근본 원인·최소 재현·해결안까지 짚어 주셔서 바로 반영할 수 있었습니다.
