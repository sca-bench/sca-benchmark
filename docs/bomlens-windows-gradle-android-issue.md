# BomLens 이슈 보고: Windows 어댑터 경유에서 gradle 빌드가 컴포넌트를 0개 낸다

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀
관련: bomlens-windows-revalidation-handoff.md, bomlens-windows-reproducibility.md, bomlens-windows-ui-cdxgen-sibling-mount-issue.md

> 상태: 규명·해결 완료(2026-07-08). 결론부터 적는다. 이 gradle 0개는 BomLens/cdxgen 결함이 아니라 우리 저장소 fixture의 `gradlew`가 Windows 체크아웃(`core.autocrlf=true`, `.gitattributes` 부재)에서 CRLF로 손상돼, 리눅스 스캐너 컨테이너 안에서 `bad interpreter: /bin/sh^M`로 실행 실패한 것이었다. `build-prep.sh`가 이 실패를 조용히 삼켜 cdxgen이 빈 SBOM을 냈다. `.gitattributes`로 `gradlew`를 LF로 강제해 해결했고, gradle 4종이 Windows에서도 정상 산출된다(android-app 0→48, android-flavor 0→9, gradle-lock 0→4, gradle-nolock 0→4). 상세는 하단 "원인 규명과 해결 (CRLF gradlew)". BomLens에 남은 유효 요청은 `build-prep.sh`가 `gradlew` 실행 실패를 조용히 삼키지 말고 표면화하는 것 하나다. 이 아래 본문은 규명에 이르기까지의 시간순 조사 기록이라, 중간의 "cdxgen이 gradle을 해석하지 못한다", "OS 차원 원인 규명이 필요하다", "gradle 스캔 로그를 받아야 한다" 등은 규명 이전의 잠정 서술이며 하단 결론으로 대체됐다.

## 요약

sbom-tools main `e69e39a`(`v1.6.0-41`)로 Windows(벤치마크 어댑터 경유)와 macOS에서 같은 fixture를 스캔해 대조했다. gradle 빌드 fixture 4종이 Windows에서 컴포넌트를 하나도 못 잡았다. maven, npm, pip, go, cargo는 양쪽이 완전히 일치했다. gradle 빌드만 Windows 컨테이너에서 실패하는 것으로 보인다. 스캔은 `[ERROR] ... stage 1` 없이 정상 종료했으나 결과 SBOM이 비어 있어, gradle 단계가 조용히 실패한 것으로 추정한다.

## 대조 데이터

각 fixture의 컴포넌트 수(어댑터의 `parseRaw`로 복원한 CycloneDX `components` 길이).

| fixture | macOS | Windows | 빌드 |
|---|---|---|---|
| android-app | 48 | 0 | gradle |
| android-flavor | 9 | 0 | gradle |
| gradle-lock | 4 | 0 | gradle |
| gradle-nolock | 4 | 0 | gradle |
| java-maven | 13 | 13 | maven |
| node-lock | 3 | 3 | npm |
| py-pinned | 11 | 11 | pip |
| go-mod | 2 | 2 | go |
| rust-cargo | 8 | 8 | cargo |

- 양쪽 cdxgen 버전은 `12.7.1`로 동일하다. 도구 버전 차이가 아니다.
- Windows `android-app`의 raw는 스캔이 에러 없이 끝났지만 `components`가 0이고 `metadata.component.type`이 `null`이다(macOS는 `application`). 루트 컴포넌트 메타조차 완성되지 않았다.
- gradle 빌드만 선택적으로 실패한다. 다른 빌드 시스템은 컴포넌트 수까지 정확히 일치한다.

## 진단

cdxgen은 gradle 프로젝트에서 컨테이너 안 gradle 빌드를 돌려 의존성을 해석한다. Windows 호스트에서 그 gradle 실행이 실패해 빈 SBOM이 나온 것으로 보인다. 앞선 마운트 수정(PR #345)과 유사하게, gradle이 의존하는 컨테이너 마운트나 경로(예: gradle 캐시 볼륨, `GRADLE_USER_HOME`), 또는 gradle daemon 기동 문제가 Windows에서만 드러나는 것으로 추정한다. stage 1을 통과하고 조용히 빈 결과를 내는 점이, 실패가 gradle 서브단계에서 삼켜지고 있음을 시사한다.

## 진입점 무관성과 UI 경로 대조

이 gradle 0개는 벤치마크 어댑터나 특정 진입점의 산물이 아니라 cdxgen 자체가 Windows에서 gradle을 해석하지 못해 나온 결과다. 어댑터는 CLI(`scan-sbom.sh`)만 쓰지만, CLI든 UI든 같은 cdxgen 언어 이미지를 그대로 호출한다. 별도 보고 `bomlens-windows-ui-cdxgen-sibling-mount-issue.md`의 측정치에서도 Windows CLI(cdxgen) 경유 gradle 컴포넌트가 0으로, 이 보고의 Windows 열과 일치한다. 즉 0개의 출처는 진입점이 아니라 cdxgen이다.

다만 그 UI 마운트 이슈 때문에 Windows에서는 UI 경유로 cdxgen의 gradle 동작을 대조할 수 없다. Windows UI는 cdxgen 형제 컨테이너 마운트가 깨져 syft 폴백으로 떨어지므로, UI가 gradle에서 낸 수(예: gradle-lock 5, android 1)는 cdxgen이 아니라 syft 산출이다. 따라서 "UI 경유 cdxgen도 CLI와 같은 gradle 0을 내는가"는 Windows에서 확정할 수 없다.

이 확인은 macOS/Linux 재대조로 넘긴다. 두 OS에서는 UI가 cdxgen을 형제 컨테이너로 정상 기동하고, cdxgen이 gradle을 실제로 해석한다(macOS 기준 android 48, gradle 4). 따라서 macOS/Linux에서 CLI와 UI를 같은 gradle fixture로 대조하면, 진입점 무관성(두 경로가 같은 cdxgen 결과를 낸다)을 오염 없이 확인할 수 있다. Windows 고유의 gradle 0 원인 규명은 아래 요청대로 Windows CLI 경유 로그로 진행한다.

## 요청

- gradle fixture(예: `android-app`) 스캔의 상세 로그, 특히 cdxgen의 gradle 단계 출력을 확인해, 컨테이너 안 gradle 빌드가 Windows에서 어디서 실패하는지 알려 달라.
- Windows에서 gradle 빌드가 컨테이너 마운트나 경로에 의존하는 부분이 있는지(gradle 캐시 `-v` 마운트, `GRADLE_USER_HOME`, Android SDK 경로 등) 점검해 달라.
- gradle 단계 실패가 조용히 삼켜지지 않고 스캔이 명확히 실패하도록(비어 있는 SBOM을 성공으로 내지 않도록) 처리해 주면, 이후 회귀 감지가 쉬워진다.

## 재현 환경

- OS: Windows 11(벤치마크 재검증팀)
- sbom-tools: main `e69e39a`, `v1.6.0-41`
- cdxgen: `12.7.1`
- 실행: 벤치마크 어댑터 경유 `npx tsx runner/cli.ts run --only bomlens`(내부적으로 Git bash로 `scan-sbom.sh` 호출)

## 우리 쪽 남은 일

- Windows CLI 경유 gradle fixture(예: `android-app`) 스캔의 상세 로그(cdxgen gradle 단계 출력)를 받아 이 문서에 첨부한다. Windows 고유 실패의 원인 규명에 필요하다.
- macOS/Linux에서 CLI와 UI를 같은 gradle fixture로 대조해, 진입점 무관성(두 경로가 같은 cdxgen 결과)을 오염 없이 확인한다. Windows UI는 마운트 이슈로 이 대조에서 제외한다.

## 갱신 (2026-07-08): Windows 진입점 무관성 확정

bomlens 팀이 UI 형제 마운트 결함을 고친 뒤(PR #348 `--volumes-from`) Windows UI에서도 cdxgen이 정상 실행된다. 수정 이미지로 CLI cdxgen과 UI cdxgen을 같은 Windows에서 gradle 4종으로 대조하니 **둘 다 0으로 완전 일치**했다(`compare-machines` gradle 4종 `PASS`, 상세는 `bomlens-windows-ui-mount-revalidation-results.md`). 따라서 Windows의 gradle 0은 **진입점 무관**이다 — 어댑터(CLI) 경로의 아티팩트가 아니라, 부르는 경로와 무관하게 Windows에서 cdxgen이 gradle 빌드를 해석하지 못하는 문제로 확정된다. 위 "우리 쪽 남은 일"의 "Windows UI 제외" 전제는 이 수정으로 해소됐다(Windows UI 실측 완료). 남은 것은 OS 차원(Windows 0 vs macOS android 48/gradle 4)의 원인 규명이며, 위 요청대로 Windows CLI 경유 gradle 빌드 로그가 필요하다.

## 원인 규명과 해결 (2026-07-08): CRLF gradlew

로그 확보 핸드오프(`bomlens-windows-gradle-log-handoff.md`)의 방법 B로 cdxgen java 이미지(`ghcr.io/cyclonedx/cdxgen-temurin-java21:v12`)에서 gradle fixture를 직접 열어 gradle 단계를 관찰한 결과, 원인은 **fixture의 `gradlew`가 Windows 체크아웃에서 CRLF로 변환된 것**이었다. bomlens/cdxgen의 문제가 아니라 우리 저장소의 줄바꿈 문제다.

컨테이너 안(리눅스)에서 CRLF `gradlew`를 실행하면 shebang이 깨진다.

```
$ head -1 gradlew | cat -v          # #!/bin/sh^M  (CRLF)
$ ./gradlew --version
sh: ./gradlew: /bin/sh^M: bad interpreter: No such file or directory
$ sed 's/\r$//' gradlew > g.lf && ./g.lf --version   # LF로 고치면
Welcome to Gradle 9.3.1!            # 정상 실행
```

`build-prep.sh`의 gradle 블록은 `./gradlew`를 우선 실행하는데(`[ -x ./gradlew ]`이면 `GRADLEW=./gradlew`), CRLF라 `bad interpreter`로 즉시 실패한다. build-prep은 best-effort(prep에서 절대 실패시키지 않음)라 이 오류를 조용히 삼키고, cdxgen이 gradle 해석 없이 진행해 컴포넌트 0개를 낸다. 이것이 "스캔은 에러 없이 끝나고 SBOM만 빈" 증상의 정체다.

이 저장소의 `.gitattributes` 부재 + Windows의 `core.autocrlf=true`가 원인이다(`git ls-files --eol`: index=lf, worktree=crlf). macOS는 autocrlf가 꺼져 있어 LF로 체크아웃돼 정상이었다. CLI·UI 공통(같은 파일)이고 Windows 한정인 이유가 정확히 설명된다.

해결: `gradlew`(와 `*.sh`)를 `eol=lf`로 강제하는 `.gitattributes`를 추가하고 작업 트리를 LF로 정규화했다. 검증(Windows, 어댑터 경유). 네 fixture 모두 컴포넌트 recall=1(정답 전부 포함), 라이선스 matchRate=1이고, cdxgen 산출 수가 macOS와 일치한다.

| fixture | 수정 전 | 수정 후 | recall | macOS cdxgen |
|---|---|---|---|---|
| gradle-lock | 0 | 4 | 1.0 | 4 |
| gradle-nolock | 0 | 4 | 1.0 | 4 |
| android-app | 0 | 48 | 1.0 | 48 |
| android-flavor | 0 | 9 | 1.0 | 9 |

`gradle-lock`은 jackson-annotations/core/databind + jackson-bom(정답 gradle=4 일치). android 계열도 같은 CRLF `gradlew`를 쓰므로 동일 수정으로 정상화됐다(android-app 0→48은 androidx 전이 포함 over-scan이라 precision 0.65지만 정답 31개를 전부 잡아 recall=1, android-flavor 0→9). 즉 Windows가 gradle 축에서 macOS와 같은 결과를 낸다.

(참고: 진행 중 `grep -qU $'\r'` 줄바꿈 검사가 gradlew를 CRLF로 오판한 적이 있으나, `od`로 바이트 확인하면 LF다. 검증엔 `od -c`/`git ls-files --eol`를 쓴다. 이미 CRLF로 체크아웃된 로컬 클론은 `rm <gradlew> && git checkout HEAD -- <gradlew>` 또는 재클론으로 LF화된다.)

## 남은 bomlens 쪽 권고 (2차, 견고성)

원인은 우리 쪽에서 해결됐지만, `build-prep.sh`가 `gradlew` 실행 실패를 조용히 삼켜 빈 SBOM을 "성공"으로 내는 동작은 그대로다. 이 이슈 상단 요청대로, gradle 단계 실패(특히 `bad interpreter`/`gradlew` 실행 불가)를 스캔 실패나 명확한 경고로 표면화하면 이런 환경 문제가 조용히 0컴포넌트로 나타나지 않아 회귀 감지가 쉬워진다. CRLF `gradlew`를 만나면 실행 전 정규화하거나 시스템 `gradle`로 폴백하는 것도 방법이다.
