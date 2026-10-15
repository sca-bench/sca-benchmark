# BomLens Windows 재현성 검증

BomLens는 로컬 시스템에 관계없이 하나의 도구로 스캔해 동일한 SBOM을 만든다고 홍보한다. 이 문서는 그 주장이 이 벤치마크 하네스에서 실제로 성립하는지 검증하는 방법을 정리한다. 같은 저장소를 macOS와 Windows PC 두 곳에서 돌려 BomLens 결과(컴포넌트, 라이선스, 취약점)를 결정적으로 대조한다.

## 배경

BomLens의 SBOM 생성 로직(build-prep + cdxgen)은 Docker 컨테이너 안에서 돌아 호스트 운영체제와 분리된다. 여기까지는 로컬 무관 주장이 코드상 뒷받침된다. 다만 어댑터가 컨테이너를 기동하는 배선이 POSIX 전용이라, 이번 작업 전에는 순수 Windows(PowerShell, cmd)에서 실행 자체가 되지 않았다. 이를 해소하기 위해 어댑터를 크로스플랫폼으로 수정했다(아래 참조). macOS와 Linux 동작은 그대로 보존한다.

동일성을 흔들 수 있는 비결정 요소가 셋 있다. 비교 스크립트는 차이가 났을 때 이들을 태그로 구분해, 순수한 운영체제 종속 차이와 알려진 비결정을 갈라 보여준다.

- 플랫폼 미고정: source, image, binary 입력은 `DOCKER_DEFAULT_PLATFORM`을 강제하지 않아 arm64 Mac과 amd64 Windows에서 다른 아키텍처 이미지를 당길 수 있다(firmware만 amd64로 고정).
- 라이선스 네트워크 조회: 어댑터가 `FETCH_LICENSE=true`를 항상 주입해 라이선스를 레지스트리에서 조회한다. 응답 시점에 따라 흔들릴 수 있다.
- 취약점 데이터베이스 시점: Trivy 기반 `--security` 결과는 스캔 시점의 데이터베이스 스냅샷에 의존한다.

## 어댑터 크로스플랫폼 수정

`adapters/util.ts`의 `which`는 Windows에서 `where`, 그 외에서 기존 `sh -c command -v`를 쓴다. `adapters/bomlens.ts`는 Windows에서 `bash.exe`를 찾아 `scan-sbom.sh`를 실행하고(`resolveBash`, `runScan`), HOME과 작업 디렉토리 경로를 크로스플랫폼으로 계산하며, 파일 존재 확인을 외부 프로세스 대신 `access`로 한다. 모든 Windows 전용 경로는 `process.platform === "win32"` 뒤에서만 타므로 macOS와 Linux 동작은 바뀌지 않는다.

주의: `scan-sbom.sh`는 bash 스크립트다. 따라서 네이티브 지원이라 해도 Windows에 bash 실행기(Git for Windows의 `bash.exe`)는 반드시 필요하다. 순수 cmd나 PowerShell만으로 bash 스크립트를 실행할 방법은 없다. 목표는 PowerShell에서 `npx tsx runner/cli.ts run --only bomlens`를 실행하면 어댑터가 내부적으로 `bash.exe`를 찾아 스크립트를 호출하는 것이다.

## Windows Git bash docker 마운트: 해결 경과

Windows 검증에서 `scan-sbom.sh`가 `docker run -v`로 거는 마운트가 Git bash(MSYS)의 경로 처리와 충돌해 SOURCE 스캔이 stage 1에서 실패하는 문제가 드러났다. 컨테이너 경로는 변환되면 안 되고 호스트 소스는 Windows 경로여야 하는데, 전역 온오프로는 둘을 동시에 만족할 수 없었다. 경위와 원인 분석은 `bomlens-windows-gitbash-mount-issue.md`에 정리해 bomlens 팀에 전달했다.

bomlens 팀이 `scan-sbom.sh`를 고쳐 반영했다(회신: `bomlens-windows-gitbash-mount-reply.md`, main merge `3a35d27`). MSYS 감지 시 docker 호출마다 컨테이너 경로 변환을 끄고 호스트 소스를 `cygpath -m`으로 `C:/...`로 바꾼다. 이에 맞춰 어댑터가 넣던 `MSYS_NO_PATHCONV=1` 주입은 중복이라 제거했다(`bash.exe` 탐색과 인자 경로 정규화는 그대로 유지). 재검증 시 `SCAB_BOMLENS_SCAN_SH`가 이 수정이 반영된 sbom-tools(main `3a35d27` 이후)를 가리키게 한다. Windows SOURCE 스캔 통과 실측은 대기 중이다.

## Windows 실행 사전조건

- Docker Desktop(WSL2 백엔드 권장). 스캔 대상이 있는 드라이브의 파일 공유를 활성화한다. `scan-sbom.sh` 내부가 `docker run -v`로 작업 디렉토리를 컨테이너에 마운트하므로, 공유되지 않은 경로면 마운트가 실패한다.
- Git for Windows(`bash.exe` 제공).
- `scan-sbom.sh`가 있는 sbom-tools 저장소를 별도로 clone.
- Node.js와 이 저장소를 clone한 뒤 `npm install`.

환경변수(필요 시 PowerShell에서 지정):

- `SCAB_BOMLENS_SCAN_SH`: `scan-sbom.sh`의 경로. 기본값은 `%USERPROFILE%\projects\sbom-tools\scripts\scan-sbom.sh`에 해당하는 경로다.
- `SCAB_BOMLENS_BASH`: `bash.exe`의 경로. 지정하지 않으면 PATH의 `bash`, 이어서 Git for Windows 기본 설치 경로를 차례로 찾는다.
- `SCAB_BOMLENS_WORK`: 작업 디렉토리. Docker Desktop이 공유하는 드라이브로 옮겨야 할 때 사용한다.

## 실행과 raw 수집

두 머신 모두 아래로 BomLens만 전체 fixture(20종)를 실행한다. 결과 raw는 `results/public/raw/<fixture>__bomlens.rawbom.json`에 남는다.

```
npx tsx runner/cli.ts run --only bomlens
```

`results/*/raw/`는 gitignore라 커밋으로 넘어오지 않는다. Windows에서 만든 raw 20개를 macOS로 모으려면 비교 전용 브랜치에 `git add -f`로 강제 추가해 push하고, macOS에서 그 브랜치를 받아 별도 디렉토리로 꺼낸다. raw는 작은 JSON 20개라 부담이 없다. 압축 파일을 수동으로 전송해도 된다.

## 비교

macOS에서 두 raw 디렉토리를 대조한다. 첫 인자가 기준(A), 둘째가 대상(B)이다.

```
npx tsx runner/compare-machines.ts results/public/raw <대상머신-raw-디렉토리>
```

옵션으로 `--fixture <name>`(단일 fixture), `--json`(기계 판정), `--only-diffs`(동일 fixture 생략)를 받는다.

비교 스크립트는 BomLens 어댑터의 `parseRaw`를 재사용해 벤치마크가 채점에 쓰는 것과 같은 값을 복원한 뒤, 컴포넌트와 라이선스와 취약점 세 축을 대칭 비교한다. removed는 기준(A)에만, added는 대상(B)에만 있는 항목이다. 컴포넌트는 버전까지 보는 해상도와 이름만 보는 해상도를 함께 내, 버전만 다른 경우를 자동으로 분리한다. firmware와 바이너리 계열은 도구별 purl 타입 차이를 흡수하도록 name@version으로 매칭한다.

## 판정 해석

각 차이 항목에 버킷 태그가 붙는다.

- `os-real`: 위 비결정 요소에 해당하지 않는 차이. 특히 소스 fixture의 이름 단위 컴포넌트 차이. 운영체제 종속 진짜 차이 후보다.
- `license-fetch`: 라이선스 축 차이. 네트워크 라이선스 조회 탓일 수 있다.
- `vuln-db-time`: 취약점 축 차이. 데이터베이스 시점 차이일 수 있다.
- `platform-arch`: image, binary 컴포넌트 차이. arm64와 amd64 미고정 탓일 수 있다.
- `version-drift`: 버전만 다른 컴포넌트 차이.

fixture 판정은 세 가지다. 차이가 없으면 `PASS`, 차이가 있으나 전부 비결정 버킷이면 `PASS*`, `os-real`이 하나라도 있으면 `DIFF`다. `DIFF`가 하나라도 있으면 스크립트가 종료 코드 1을 낸다.

`os-real` 태그가 붙은 차이가 있으면, BomLens의 로컬 무관 주장이 이 fixture에서 성립하지 않는 지점이다. 전부 `PASS`나 `PASS*`면 비결정 요소를 통제했을 때 주장이 성립한다고 볼 수 있다. 비결정 버킷을 줄이려면 두 머신에서 같은 날 또는 고정된 취약점 데이터베이스로 스캔하고, `FETCH_LICENSE` 설정을 맞추고, image와 binary에도 `DOCKER_DEFAULT_PLATFORM`을 명시한다. 한계로, raw에는 데이터베이스 시점과 환경변수가 기록되지 않아 `vuln-db-time`과 `license-fetch`는 자동 태그일 뿐이며 실제 원인은 실행 조건으로 확인해야 한다.

## 재검증 결과 (2026-07-08)

sbom-tools main `e69e39a`(`v1.6.0-41`)로 Windows(어댑터 경유)와 macOS raw를 대조했다. 판정은 `PASS` 12, `PASS*` 2, `DIFF` 6이나, 태그를 액면대로 보지 말고 원인을 가려야 한다.

가장 큰 발견은 gradle 빌드다. gradle 계열 fixture 4종이 Windows에서 컴포넌트를 0개 냈다(android-app 48→0, android-flavor 9→0, gradle-lock 4→0, gradle-nolock 4→0). 양쪽 cdxgen `12.7.1`로 같으므로 도구 버전 차이가 아니라 실행 환경 차이다. maven, npm, pip, go, cargo, 이미지, 바이너리는 컴포넌트 수까지 완전히 일치했다.

원인은 규명·해결됐다(2026-07-08). BomLens/cdxgen이 아니라 **이 저장소의 줄바꿈 문제**였다. fixture의 `gradlew`가 Windows 체크아웃(`core.autocrlf=true`, `.gitattributes` 부재)에서 CRLF로 바뀌어, 리눅스 스캐너 컨테이너 안에서 `bad interpreter: /bin/sh^M`로 실행 실패했고, `build-prep.sh`가 이를 조용히 삼켜 cdxgen이 빈 SBOM을 냈다. `.gitattributes`로 `gradlew`를 LF로 강제하니 gradle-lock·gradle-nolock이 Windows에서도 4개씩 정상 산출된다(0→4). 상세는 `bomlens-windows-gradle-android-issue.md`. 즉 gradle 0은 BomLens의 로컬 무관 주장을 깨는 것이 아니라 우리 fixture 자산의 CRLF 손상이었고, 수정 후에는 gradle을 포함해 로컬 무관성이 성립한다.

나머지 `DIFF`는 OS 차이가 아니다. license-mix와 src-licenses의 `pkg:generic` 합성 컴포넌트 차이는 `SCAB_BOMLENS_DEEP_LICENSE` 옵션이 두 머신에서 달라서다(macOS만 켰다). binary-go 취약점과 py-range 전이 버전은 DB 시점과 버전 드리프트다.

이 대조에는 통제되지 않은 변수가 섞였다(deep-license 옵션 불일치, DB 시점). 라이선스와 취약점 축의 확정 결론은 옵션과 DB를 통일한 재대조가 필요하다. gradle 컴포넌트 누락은 옵션이나 DB와 무관하므로 그대로 유효하다.

## 진입점 무관성과 UI 마운트 수정 (2026-07-08)

OS 대조(위)와 별개 축인 진입점 무관성(같은 Windows에서 CLI·웹UI·Windows UI가 같은 결과)을 확인했다. 처음엔 Windows UI 소스 스캔이 cdxgen 형제 컨테이너의 드라이브 경로 마운트 실패로 syft로 폴백해 CLI(cdxgen)와 갈렸다(`bomlens-windows-ui-cdxgen-sibling-mount-issue.md`). bomlens 팀이 형제를 `--volumes-from`으로 띄우게 고친 뒤(PR #348 소스, #349 firmware/aibom), 수정 이미지로 재검증하니 CLI cdxgen과 UI cdxgen이 7종(gradle 4 + maven/npm/pip)에서 완전히 일치했다(`compare-machines` PASS 7/7, 상세 `bomlens-windows-ui-mount-revalidation-results.md`). 웹UI ≡ Windows UI는 그 전부터 일치했으므로, 이제 세 진입점이 Windows에서 같은 결과를 낸다. 즉 우리 CLI 기반 벤치마크가 bomlens의 Windows 결과(UI 사용자 경험 포함, 소스 축)를 대표한다. gradle 0은 세 진입점 모두 0이라 진입점 무관하며, 남은 OS 차원(Windows 0 vs macOS 정상)만 gradle 이슈로 규명한다. firmware 형제 마운트도 수정됐다(PR #349). firmware BOM(`metadata.component.type=firmware`)을 trivy가 파싱 못 하던 별개 버그(CLI·UI 동일, 진입점·OS 무관, `bomlens-windows-firmware-trivy-metadata-type-issue.md`)는 bomlens 팀이 PR #350으로 고쳤다(scan-security.sh가 `unsupported type` 시 Trivy 입력 복사본의 루트 타입만 `application`으로 바꿔 재시도, 전달 SBOM 불변). 수정 로직은 Windows에서 실제 firmware 이미지 Trivy 0.70으로 검증했다(ScanError 소멸, 루트 타입 firmware 유지 — `bomlens-windows-firmware-trivy-metadata-type-reply.md` 재검증 노트). 다만 공개 firmware 이미지가 아직 PR #350 반영 전(digest 274d02da)이라, 일반 스캔의 `ok:true` 종단 확인은 이미지 재빌드 후로 남았다.

## macOS 무회귀

어댑터 수정이 macOS 동작을 바꾸지 않았는지 확인하려면, 수정 전 raw를 별도 디렉토리에 보존한 뒤 수정 후 다시 `run --only bomlens`를 실행하고 두 raw를 `compare-machines.ts`로 대조해 모두 `PASS`인지 본다. 이 재실행은 `scan-sbom.sh`가 있는 환경에서만 가능하다. 스크립트가 없는 환경에서는 `available()`이 false를 반환해 BomLens가 건너뛰어지므로, 그 경우 타입체크와 `available()` 동작 확인으로 대신한다.
