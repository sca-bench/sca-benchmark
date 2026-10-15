# BomLens 이슈 보고: Windows UI 경로에서 cdxgen 형제 컨테이너 마운트가 깨져 소스 스캔이 syft 로 폴백

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀
관련: bomlens-windows-entrypoint-parity-handoff.md, bomlens-windows-entrypoint-parity-results.md, bomlens-windows-gradle-android-issue.md

> 상태: 신규 보고. Windows 한 대에서 진입점 무관성(CLI, 웹UI, Windows UI 결과 일치)을 대조하다 발견했다. CLI 경유는 정상, UI 경유만 영향을 받는다.

## 요약

Windows 에서 웹UI/Windows UI(둘 다 `docker/web/server.py`, `MODE=UI`)로 소스 스캔을 하면 cdxgen 언어 이미지를 형제 컨테이너로 띄우는 단계가 실패하고 syft 폴백(직접 의존성만)으로 떨어진다. 그 결과 UI 사용자는 전이 의존성이 빠진 얕은 SBOM 을 받는다. CLI(`scan-sbom.sh`, 호스트 Git bash) 경유는 같은 머신에서 cdxgen 이 정상 동작해 전이까지 해석한다.

원인은 UI 컨테이너 안에서 도는 Linux docker CLI 가 형제 컨테이너 bind-mount 의 소스로 Windows 드라이브 경로(`C:/…`)를 받는다는 데 있다. `-v "$src_host":/app` 에서 드라이브 문자의 콜론 `C:` 가 마운트 구분자로 오인돼 파싱이 깨진다(`invalid mode: /app`). 호스트의 Windows docker CLI 는 드라이브 경로를 데몬 네임스페이스로 자동 변환하지만, 컨테이너 안 Linux docker CLI 는 그대로 전달해 데몬이 거부한다.

## 배경

우리 벤치마크 어댑터는 CLI(`scan-sbom.sh`) 하나만 쓴다. "CLI 결과 = bomlens 의 Windows 결과 = UI 사용자 경험" 이라고 말하려면 세 진입점이 같은 결과를 내야 한다. 이를 확인하려고 한 Windows 머신에서 7 fixture(gradle 4종 + maven/npm/pip 대표)를 세 경로로 스캔해 대조했다. 웹UI 와 Windows UI 는 서로 완전히 일치했으나(둘 다 같은 server.py), CLI 와는 갈렸다. 갈린 원인을 추적하니 UI 쪽 cdxgen 형제 컨테이너 실패였다.

## 증상과 재현

UI 소스 스캔의 실시간 로그(`/scan-stream` SSE)에 원인이 그대로 찍힌다.

```
[1/2] cdxgen: source dir /host-output/.uploads/<token>/extracted (transitive resolution)
[INFO] Language: python -> ghcr.io/cyclonedx/cdxgen-python312:v12
docker: Error response from daemon: invalid mode: /app.
[WARN] cdxgen sibling container failed (rc=125).
[WARN] cdxgen path failed; falling back to syft (direct deps only).
```

재현.

```sh
# UI 컨테이너를 sbom-ui.bat 과 동일 구성으로 띄운다(전체 bomlens 이미지, docker.sock,
# SBOM_UI_HOST_DIR 는 cygpath -m 형 C:/… ). 그 뒤 소스 fixture 를 zip-upload 로 스캔하면
# 위 로그와 함께 syft 폴백 SBOM 이 나온다.
docker run -d --name bomlens-ui -p 8080:8080 \
  -v C:/Users/<user>/sbom-output:/src -v C:/Users/<user>/sbom-output:/host-output \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e MODE=UI -e UI_PORT=8080 -e SBOM_UI_HOST_DIR=C:/Users/<user>/sbom-output \
  ghcr.io/sktelecom/bomlens:latest
```

파싱 실패 자체는 컨테이너 안 Linux docker CLI 로 최소 재현된다(형제 실행과 같은 조건).

```sh
# 컨테이너 안 Linux docker CLI 로 드라이브 경로를 -v 소스로 넘기면:
$ docker run --rm -v C:/Users/<user>/sbom-output:/app alpine ls /app
docker: Error response from daemon: invalid mode: /app

# --mount 로 콜론 분리를 피해도 데몬이 드라이브 경로를 절대경로로 인정하지 않는다:
$ docker run --rm --mount type=bind,source=C:/Users/<user>/sbom-output,target=/app alpine ls /app
docker: Error response from daemon: invalid mount config for type "bind":
        invalid mount path: 'C:/Users/<user>/sbom-output' mount path must be absolute
```

즉 `-v` 를 `--mount` 로 바꾸는 것만으로는 해결되지 않는다. 문제는 구분자 파싱이 아니라, 컨테이너 안 Linux docker 가 Windows 드라이브 경로를 bind 소스로 받지 못한다는 점이다.

## 원인

형제 컨테이너를 띄우는 코드는 스캔 대상 트리를 호스트 경로로 bind-mount 한다(형제는 호스트 데몬이 띄우므로 호스트 경로만 마운트 가능).

`docker/entrypoint.sh` 의 `generate_sbom_cdxgen`:

```sh
# docker/entrypoint.sh:84
docker run --rm -u 0:0 \
    -v "$src_host":/app \        # $src_host = SOURCE_ROOT_HOST = C:/…/extracted  ← 여기서 깨짐
    ...
    --entrypoint sh "$img" -c "$prep" _ /app "/app/$out" 1.6
```

`$src_host` 는 `SOURCE_ROOT_HOST` 로, server.py 의 `host_path_of()` 가 `SBOM_UI_HOST_DIR`(Windows 에선 cygpath -m 형 `C:/…`)를 이어붙여 만든다. 이 값이 컨테이너 안 Linux docker CLI 에 그대로 전달되면서 드라이브 콜론이 문제를 일으킨다.

호스트에서 도는 `scan-sbom.sh`(CLI 경유)는 호스트의 **Windows** docker CLI 를 쓴다. 이 CLI 는 `C:/…` 를 데몬 네임스페이스로 자동 변환하므로 cdxgen 형제가 정상 동작한다. 차이는 "누가 docker CLI 를 부르는가"다. CLI 경유는 호스트 Windows CLI, UI 경유는 컨테이너 안 Linux CLI.

같은 `-v <winpath>:<container>` 패턴이 firmware/aibom 형제 실행에도 있다.

```python
# docker/web/server.py:1127  (run_sibling_scan)
"-v", "%s:/host-output" % host_out,   # host_out 도 C:/… 형이면 동일하게 깨질 것
```

`_HOSTPATH_RE` 는 드라이브 콜론을 허용(검증)만 할 뿐 데몬용 경로로 재작성하지는 않는다. 그 주석은 "docker 의 -v 파서가 드라이브로 취급한다"고 하지만, 그건 호스트 Windows CLI 기준이고 컨테이너 안 Linux CLI 에는 해당하지 않는다. cdxgen 경로는 실측으로 확인했고, firmware/aibom 경로는 같은 패턴이라 Windows 에서 같은 실패가 예상된다(이번엔 실측하지 않음).

## 영향

- Windows 에서 UI(웹/데스크톱/sbom-ui.bat) 로 소스를 스캔하면 전이 의존성이 빠진 syft 폴백 SBOM 이 나온다. `sbom-ui.bat`, Electron 앱(`electron/lib/container.mjs` 도 `SBOM_UI_HOST_DIR=<outputDir>` 를 `C:\…` 로 넘김), `scan-sbom.sh --ui` 모두 같은 실패 경로다.
- 벤치마크 관점: Windows 에서 CLI 어댑터(cdxgen) 결과가 UI 사용자 경험(syft) 을 대표하지 못한다. gradle 0컴포넌트 이슈(별도 보고)의 진입점 무관성도 이 때문에 UI 에서 확정할 수 없다 — UI 에서는 cdxgen 이 아예 실행되지 못해, gradle 에서 UI 가 잡은 컴포넌트는 syft 산출이다.

## 측정치 (참고)

한 Windows 머신, 정규화(purl) 컴포넌트 수. CLI=cdxgen, UI=syft.

| fixture | CLI | UI | | fixture | CLI | UI |
|---|---|---|---|---|---|---|
| android-app | 0 | 1 | | java-maven | 13 | 7 |
| android-flavor | 0 | 1 | | node-lock | 3 | 3 |
| gradle-lock | 0 | 5 | | py-pinned | 11 | 4 |
| gradle-nolock | 0 | 1 | | | | |

## 제안 방향 (참고, 처방 아님)

- UI 컨테이너 안에서 형제를 띄울 때 bind 소스를 **데몬 네임스페이스 경로**로 변환해 넘긴다. Rancher/Docker Desktop(WSL2) 에서 호스트 `C:\Users\…` 는 데몬 VM 에 마운트돼 있으니, `SBOM_UI_HOST_DIR` 을 그 데몬 가시 경로(예: WSL 측 `/mnt/…` 또는 Docker Desktop 의 호스트 경로 변환)로 매핑한 뒤 `-v`/`--mount` 소스로 쓴다.
- 또는 스캔 대상 트리를 호스트 경로가 아니라 **공유 named volume** 으로 형제와 주고받아 드라이브 경로 자체를 피한다.
- 최소한 Windows 드라이브 경로를 감지하면 명확한 진단(현재는 `invalid mode` 뒤 `rc=125` 로만 보임)과 함께 사용자에게 원인을 알린다.

우리 재검증 raw 와 재현 절차는 `bomlens-windows-entrypoint-parity-results.md` 에 있다. 필요하면 실패 로그 전문과 두 진입점 raw 를 제공한다.
