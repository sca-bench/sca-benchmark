# BomLens 회신: Windows Git bash docker 마운트 이슈 수정

작성: BomLens(sbom-tools) 개발팀
대상: OpenChain Korea Work Group SCA 벤치마크 팀
관련 보고: bomlens-windows-gitbash-mount-issue.md

> 상태: 수정 완료, main 반영(PR #345). 보고의 원인 분석과 제안 수정이 정확했다.
> 상류(scan-sbom.sh)에서 남은 절반을 처리했으니, 어댑터로 재검증을 부탁한다.

## 요약

보고 내용을 우리 코드로 그대로 재현했고, 제안한 방향("컨테이너 경로 변환 끄기 + 호스트
소스를 Windows 경로로")대로 수정했다. 영향 범위는 벤치마크 어댑터에 그치지 않았다.
우리 정식 Windows 진입점인 `scan-sbom.bat`도 `scan-sbom.sh`를 bash로 위임하는 구조라
같은 결함을 안고 있었다. 즉 지금까지 네이티브 Windows(Git bash) 사용자는 SOURCE 스캔을
stage 1에서 시작조차 못 했고, WSL 안에서 실행한 경우만 정상이었다. 보고 덕분에 확인했다.

## 수정 내용

두 층을 고쳤다.

CLI(`scripts/scan-sbom.sh`)
- MSYS 환경(`uname -s`가 `MINGW*`/`MSYS*`/`CYGWIN*`)을 감지한다.
- docker 호출마다 컨테이너 경로 변환을 끈다(`MSYS_NO_PATHCONV=1`, `MSYS2_ARG_CONV_EXCL='*'`).
  전역 export가 아니라 호출별 주입이라 git 등 다른 네이티브 도구는 영향을 받지 않는다.
- 호스트 마운트 소스를 `cygpath -m`으로 `C:/...` 형태로 바꾼다. 모든 `-v` 소스에 적용했다
  (SOURCE 2단계, image/binary/rootfs/firmware/aibom/analyze/merge, 캐시 `.gradle`/`.m2`,
  cosign 키, UI, cleanup). `/var/run/docker.sock`은 특수 경로라 변환에서 제외했다.
- macOS와 Linux에서는 전부 no-op이다(감지 분기 밖). macOS 실측으로 무회귀를 확인했다.

웹 UI(`docker/web/server.py`)
- 웹 UI는 firmware/AI와 소스(cdxgen) 스캔을 마운트된 도커 소켓으로 sibling 컨테이너에
  넘기는데, 그 `-v` 소스가 `SBOM_UI_HOST_DIR`에서 나온다. Windows에서 이 값이 드라이브
  경로라 호스트 경로 검사(`_HOSTPATH_RE`)에 걸려 sibling 스캔이 소스를 못 붙였다.
- 호스트 경로를 정슬래시로 정규화하고, 검사 정규식이 드라이브 문자(`C:/...`)를 통과시키게
  넓혔다. 드라이브 콜론은 고정 위치 하나뿐이고 경로 본문은 여전히 `:`를 금지해, 드라이브
  경로로 `-v` 마운트를 추가 주입할 수 없다.

## 최소 재현 대조

보고의 재현 케이스 (3)("변환 OFF + 소스가 `C:/...`")이 정상이라는 결론과 우리 수정이
일치한다. 수정 후 스크립트는 MSYS에서 (컨테이너 타깃 보존 + 소스 `C:/...`) 조합을 자동으로
만든다. 보고에 있던 두 실패 로그(`No such file or directory`, `Is a directory`)는 각각
타깃 변환과 소스 `/c/...` 문제였고, 둘 다 이번 수정으로 사라진다.

## 벤치마크 어댑터 쪽 안내

- 어댑터가 실행 env에 주입하던 `MSYS_NO_PATHCONV=1`은 이제 중복이다. `scan-sbom.sh`가
  docker 호출마다 자체적으로 켜므로, 어댑터의 주입은 있어도 무해하고 없어도 된다. 정리
  차원에서 빼도 좋다.
- bash.exe 탐색과 인자 경로 정슬래시 정규화(`adapters/bomlens.ts`, `resolveBash`/`runScan`)는
  scan-sbom.sh 호출 방식에 관한 것이라 그대로 필요하다. 이번 수정과 무관하다.
- 재검증 시 `SCAB_BOMLENS_SCAN_SH`가 이번 수정이 반영된 sbom-tools를 가리키게 한다.
  main(merge commit 3a35d27) 이후 clone이면 포함된다.

## 요청

1. 업데이트된 `scan-sbom.sh`로 Windows에서 SOURCE 스캔이 stage 1을 통과하는지
   `adapters/bomlens.ts`로 재검증해 달라. py-pinned(requirements.txt) 외에 언어별
   fixture도 함께 보면 좋다.
2. 통과하면, 계획대로 macOS와 Windows raw를 `compare-machines.ts`로 대조해 로컬 무관
   주장을 fixture 단위로 확인하는 단계로 이어가면 된다.

## 우리 쪽 검증 자료

- `tests/windows-test-guide.md`: Windows PC에서 CLI와 웹 UI를 검증하는 실행 문서.
- `tests/windows-smoke.ps1`: 헤드리스 스모크(엔진 점검, `scan-sbom.bat` SOURCE e2e, 웹 UI
  헬스체크와 `capabilities.hostDir` 확인, 비공유 경로 함정). 실행:
  `powershell -ExecutionPolicy Bypass -File tests\windows-smoke.ps1`
- `tests/test-web-ui.sh`: Windows 드라이브 경로 통과와 드라이브 콜론 주입 거부를 계약
  테스트로 고정(Docker 불필요, CI에서 실행).

한계로, 우리 개발 환경은 macOS/Linux라 실제 Windows 실행 확인은 위 절차대로 Windows PC와
그쪽 어댑터 재검증에 의존한다. 재검증 결과나 추가로 걸리는 지점이 있으면 알려 달라.
