# BomLens 이슈 보고: Windows Git bash 에서 scan-sbom.sh 의 docker 마운트가 깨짐

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀

> 상태: 신규 보고. 벤치마크 측 어댑터는 호출자 쪽 절반(MSYS_NO_PATHCONV)을 적용했으나, 나머지 절반(호스트 마운트 소스의 Windows 경로화)은 scan-sbom.sh 내부라 수정이 필요하다.

## 요약

Windows 에서 `scan-sbom.sh` 를 Git for Windows 의 `bash.exe` 로 실행하면 SOURCE 스캔이 stage 1 에서 실패한다. `scan-sbom.sh` 가 `docker run -v` 로 거는 볼륨 마운트가 MSYS(Git bash) 의 경로 처리와 충돌해, 컨테이너 안에서 `build-prep.sh` 가 마운트되지 않기 때문이다. 두 갈래로 실패한다.

- 경로 변환이 켜진 기본 상태: `sh: /tmp/build-prep.sh: No such file or directory`
- `MSYS_NO_PATHCONV=1` 로 변환을 끈 상태: `/tmp/build-prep.sh: Is a directory` (도커가 빈 디렉토리를 만들어 붙임)

어느 쪽도 스캔이 진행되지 못하고 `[ERROR] SBOM generation failed (stage 1)` 로 끝난다. BomLens 의 SBOM 생성 로직 자체는 컨테이너 안에서 호스트 OS 와 분리돼 돌지만, 그 컨테이너를 띄우는 배선이 POSIX(bash on Linux/macOS) 를 전제해 순수 Windows + Git bash 에서 깨진다.

## 배경

BomLens 는 로컬 환경과 무관하게 같은 SBOM 을 낸다고 홍보한다. 우리는 이 주장을 macOS 와 Windows 두 곳에서 같은 fixture 를 돌려 결정적으로 대조하려 한다. 이를 위해 벤치마크 어댑터가 Windows 에서 `bash.exe` 를 찾아 `scan-sbom.sh` 를 호출하도록 배선을 크로스플랫폼화했다(어댑터 쪽 작업은 완료). 그 상태에서 실제로 실행하니 `scan-sbom.sh` 내부의 docker 마운트에서 위 문제가 드러났다.

주의: `scan-sbom.sh` 는 bash 스크립트라 Windows 에서도 bash 실행기(Git for Windows 의 `bash.exe`)가 필요하다. 이 보고의 대상은 그 bash 아래에서 `docker` 를 호출할 때 MSYS 가 경로를 처리하는 방식과 스크립트의 마운트 구성이 어긋나는 지점이다.

## 원인 분석

Git bash(MSYS)는 네이티브 Windows 실행 파일(`docker.exe`)에 인자를 넘길 때 POSIX 처럼 보이는 경로를 자동으로 Windows 경로로 변환한다. `docker run -v <소스>:<타깃>` 의 값은 소스와 타깃이 콜론으로 붙은 하나의 인자다. 두 쪽의 요구가 반대다.

- 타깃(컨테이너 경로 `/tmp/build-prep.sh`, `/app`, `/out`, `/src`, `/host-output`)은 변환되면 안 된다. 변환되면 컨테이너 안 엉뚱한 경로에 마운트돼 파일을 못 찾는다.
- 소스(호스트 경로)는 Docker Desktop/Rancher 가 이해하는 Windows 경로(`C:/...`)여야 한다. `scan-sbom.sh` 는 `pwd` 와 `$(cd ... && pwd)` 로 소스를 만드는데, Git bash 의 `pwd` 는 `/c/...` 형태(MSYS 경로)를 낸다. Docker Desktop/Rancher 는 `/c/...` 를 파일로 해석하지 못해, 소스가 없는 것으로 보고 타깃 위치에 빈 디렉토리를 만든다.

따라서 경로 변환을 끄면(`MSYS_NO_PATHCONV=1`) 타깃은 살지만 소스(`/c/...`)가 죽고, 켜면 소스(`C:\...`)는 살지만 타깃이 죽는다. 전역 온오프로는 둘을 동시에 만족할 수 없다.

## 최소 재현

정리하면, 소스가 `C:/...`(Windows 경로)이고 타깃 변환이 꺼져 있을 때만 파일이 정상 마운트된다.

```sh
# (1) 기본(변환 ON): 타깃 /tmp/bp.sh 가 변환돼 파일이 그 자리에 없음
docker run --rm -v "/c/projects/sbom-tools/docker/lib/build-prep.sh":/tmp/bp.sh:ro \
  alpine sh -c 'ls -la /tmp/bp.sh'
# -> ls: /tmp/bp.sh: No such file or directory

# (2) 변환 OFF + 소스가 /c/... : 소스를 못 찾아 도커가 빈 디렉토리를 붙임
MSYS_NO_PATHCONV=1 docker run --rm -v "/c/projects/sbom-tools/docker/lib/build-prep.sh":/tmp/bp.sh:ro \
  alpine sh -c 'test -f /tmp/bp.sh && echo FILE_OK || echo NOT_FILE'
# -> NOT_FILE (/tmp/bp.sh 는 빈 디렉토리)

# (3) 변환 OFF + 소스가 C:/... (Windows 경로): 정상
MSYS_NO_PATHCONV=1 docker run --rm -v "C:/projects/sbom-tools/docker/lib/build-prep.sh":/tmp/bp.sh:ro \
  alpine sh -c 'test -f /tmp/bp.sh && echo FILE_OK || echo NOT_FILE'
# -> FILE_OK
```

실제 `scan-sbom.sh` 실행 로그(SOURCE, py-pinned, `MSYS_NO_PATHCONV=1` 지정)는 위 (2) 에 해당한다.

```
[INFO] Language: python -> ghcr.io/cyclonedx/cdxgen-python312:v12
[1/2] Generating SBOM (cdxgen)...
/tmp/build-prep.sh: /tmp/build-prep.sh: Is a directory
[ERROR] SBOM generation failed (stage 1)
```

## 관련 코드 위치 (sbom-tools, v1.6.0 기준)

- `scripts/scan-sbom.sh:25` `BUILD_PREP="$REPO_DIR/docker/lib/build-prep.sh"` (호스트 소스, `pwd` 유래라 `/c/...`)
- `scripts/scan-sbom.sh:543` SOURCE stage 1 `eval docker run ... -v "\"$BUILD_PREP\"":/tmp/build-prep.sh:ro ...`
- `scripts/scan-sbom.sh:563` post-process stage 2 `eval docker run ...`
- `scripts/scan-sbom.sh:599` image/binary/rootfs/firmware `eval docker run $VOL ...`
- 이 세 곳의 모든 `-v <소스>:<타깃>` 과 `$CACHE_MOUNTS`, `--entrypoint`, `-c '...'` 안의 컨테이너 경로가 같은 영향을 받는다.

문제는 build-prep 마운트 하나에 그치지 않는다. `/app`, `/out`, `/src`, `/host-output`, `/target`, 캐시(`/root/.gradle`, `/root/.m2`)까지 모든 컨테이너 경로가 변환 대상이고, 모든 호스트 소스가 `pwd` 유래 `/c/...` 다. 즉 Windows + Git bash 에서는 SOURCE 뿐 아니라 image, binary, firmware 경로도 같은 이유로 실패할 것으로 본다.

## 제안 수정 (scan-sbom.sh 쪽)

검증된 조합은 "타깃 변환 끄기 + 소스를 Windows 경로로" 다. MSYS 환경을 감지해 두 가지를 함께 적용하면 macOS/Linux 동작을 건드리지 않고 Windows 를 커버할 수 있다.

1. docker 호출 구간에서 컨테이너 경로 변환을 끈다. `MSYS_NO_PATHCONV=1` 또는 더 좁게 `MSYS2_ARG_CONV_EXCL='*'` 를 스크립트 안에서 export 한다(MSYS 일 때만).
2. 호스트 마운트 소스를 Windows 경로로 만든다. Git bash 에는 `pwd -W` 와 `cygpath -w`(또는 `cygpath -m` 으로 정슬래시)가 있다. MSYS 감지 시 `REPO_DIR`, `OUTPUT_HOST_DIR`, `SCAN_INPUT_DIR`, `SOURCE_DIR`, 캐시 경로를 `cygpath -m` 등으로 변환해 `-v` 소스에 쓴다.

MSYS 감지는 `uname -s` 가 `MINGW*`/`MSYS*` 인지, 또는 `$OSTYPE` 로 할 수 있다. 아래는 방향 예시다(정확한 반영은 개발팀 판단).

```sh
case "$(uname -s)" in
  MINGW*|MSYS*)
    export MSYS_NO_PATHCONV=1           # 컨테이너 경로 보존
    hostpath() { cygpath -m "$1"; }     # 호스트 소스를 C:/... 로
    ;;
  *)
    hostpath() { printf '%s' "$1"; }    # 그 외는 그대로
    ;;
esac
# 사용: -v "$(hostpath "$BUILD_PREP")":/tmp/build-prep.sh:ro
```

대안으로 Windows 사용자에게 WSL 안에서 실행하도록 문서로 안내하는 방법도 있으나, 그 경우 "네이티브 Windows 지원" 은 아니게 된다.

## 벤치마크 측에서 한 것과 남는 것

- 어댑터가 Windows 에서 `bash.exe` 로 `scan-sbom.sh` 를 호출하고, 넘기는 인자 경로를 정슬래시로 정규화하며, 실행 env 에 `MSYS_NO_PATHCONV=1` 을 주입한다(위 제안의 1번, 호출자 쪽 절반). 이것만으로는 부족하다. 소스 경로 Windows 화(2번)는 `scan-sbom.sh` 가 `pwd` 로 소스를 만드는 구조라 어댑터 밖에서 손댈 수 없다.
- 개발팀이 위 수정을 반영하면, 어댑터의 `MSYS_NO_PATHCONV` 주입과 맞물려 Windows 에서 stage 1 이 통과하는지 `adapters/bomlens.ts` 로 재검증하겠다. 이후 macOS 와 Windows 결과를 결정적으로 대조해 로컬 무관 주장을 fixture 단위로 확인할 계획이다.

## 재현 환경

- OS: Windows 11
- bash: Git for Windows `C:\Program Files\Git\usr\bin\bash.exe`
- Docker: Rancher Desktop(WSL2 백엔드), server 29.1.3, linux/x86_64
- sbom-tools: v1.6.0
- 입력: py-pinned(requirements.txt, SOURCE 모드)
