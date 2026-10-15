# BomLens Windows 진입점 대조 결과

`bomlens-windows-entrypoint-parity-handoff.md`의 절차대로 한 Windows 머신에서 세 진입점(CLI 어댑터, 웹UI, Windows UI)으로 같은 fixture를 스캔해 raw를 대조했다. 결론부터: **UI 계열끼리는 완전 일치(웹UI ≡ Windows UI), 그러나 CLI ≠ UI**다. 다만 그 CLI 대 UI 차이는 순수 진입점 차이가 아니라 Windows 한정 bomlens 버그(UI 경로에서 cdxgen 형제 컨테이너 마운트 실패 → syft 폴백)에 오염돼 있다.

## 통제 변수

- sbom-tools: 세 진입점 모두 main `e69e39a`(`v1.6.0-41`) 동일 이미지(`ghcr.io/sktelecom/bomlens:latest`).
- deep-license: 셋 다 끔(`deep_license=false`, CLI는 `SCAB_BOMLENS_DEEP_LICENSE` 미설정).
- 같은 머신에서 연이어 실행(Trivy DB 시점 동일).
- fixture: 핸드오프의 최소 집합 7종 — gradle 4종(android-app, android-flavor, gradle-lock, gradle-nolock) + 대표 3종(java-maven=maven, node-lock=npm, py-pinned=pip).

## 진입점 구현

- **CLI**: 우리 어댑터가 호스트 Git bash로 `scan-sbom.sh`를 직접 실행. `results/public/raw/`에 합본 저장(브랜치 `windows-raw/bomlens-2026-07-08`).
- **웹UI**: `docker/web/server.py`(MODE=UI) 컨테이너를 띄우고 HTTP(`/upload`→`/scan-stream` SSE→`/file`)로 헤드리스 구동. zip-upload로 fixture 소스를 올려 SOURCE 스캔.
- **Windows UI**: `sbom-ui.bat`와 동일 구성(전체 bomlens 이미지, `%USERPROFILE%\sbom-output`를 `/src`·`/host-output`에 마운트, docker.sock, `SBOM_UI_HOST_DIR`=cygpath `C:/…` 형)으로 컨테이너를 띄우고 같은 방식으로 구동. Electron 데스크톱 앱은 `electron/lib/container.mjs`가 같은 이미지·`MODE=UI`·같은 마운트/`SBOM_UI_HOST_DIR`로 동일 컨테이너를 기동하므로 산출물이 구조적으로 동일하다(아래 웹UI≡WinUI 실측이 런처가 결과를 바꾸지 않음을 뒷받침).

## 결과

`compare-machines.ts`(벤치마크 자체 정규화 = 실제 채점 기준) 판정. OS가 같으므로 `os-real` 태그는 "진입점 종속 차이"로 재해석한다.

### 웹UI vs Windows UI: PASS 7 / 7

전 fixture에서 컴포넌트·라이선스·취약점이 완전히 일치했다. 두 UI 진입점(그리고 구조적으로 Electron)은 서로 무관성이 선다. 런처가 무엇이든 같은 `server.py`/entrypoint를 타므로 결과가 같다.

### CLI vs 웹UI(=WinUI): PASS 1 / DIFF 6

정규화 컴포넌트 수(purl 기준)와 실제 사용된 SBOM 도구:

| fixture | CLI 도구:개수 | UI 도구:개수 | 판정 |
|---|---|---|---|
| android-app | cdxgen:0 | syft:1 | DIFF |
| android-flavor | cdxgen:0 | syft:1 | DIFF |
| gradle-lock | cdxgen:0 | syft:5 | DIFF |
| gradle-nolock | cdxgen:0 | syft:1 | DIFF |
| java-maven | cdxgen:13 | syft:7 | DIFF |
| node-lock | cdxgen:3 | syft:3 | PASS |
| py-pinned | cdxgen:11 | syft:4 | DIFF |

CLI는 7종 모두 cdxgen(전이 해석), UI는 7종 모두 syft로 갈렸다. node-lock만 PASS인 건 lockfile이 있어 syft가 cdxgen과 같은 3개를 낸 우연이다.

## 왜 UI가 syft로 폴백하나 (근본 원인)

UI 스캔 로그에 원인이 그대로 찍힌다.

```
[1/2] cdxgen: source dir /host-output/.uploads/<token>/extracted (transitive resolution)
[INFO] Language: python -> ghcr.io/cyclonedx/cdxgen-python312:v12
docker: Error response from daemon: invalid mode: /app.
[WARN] cdxgen sibling container failed (rc=125).
[WARN] cdxgen path failed; falling back to syft (direct deps only).
```

메커니즘. UI는 **Linux UI 컨테이너 안의** entrypoint.sh가 마운트된 host docker 소켓으로 cdxgen 언어 이미지를 형제 컨테이너로 띄운다. 그때 소스 트리를 `-v C:/…/extracted:/app`로 넘기는데, 컨테이너 안의 Linux docker CLI의 `-v` 파서가 드라이브 문자 `C:`의 콜론을 마운트 구분자로 오인해(`invalid mode: /app`) 형제 컨테이너가 rc=125로 실패하고 syft로 폴백한다. 반면 CLI 어댑터는 **호스트 Git bash의 Windows 인식 docker CLI**로 `scan-sbom.sh`를 돌려(드라이브 경로 정상 처리, bomlens PR #345의 MSYS 대응 포함) cdxgen이 정상 동작한다.

`sbom-ui.bat`·Electron 앱·`scan-sbom.sh --ui`가 모두 `C:/…` 형 `SBOM_UI_HOST_DIR`를 넘기므로 셋 다 같은 실패를 탄다. 문제는 구분자 파싱만이 아니다 — `-v`를 `--mount`로 바꿔도 컨테이너 안 Linux docker/데몬은 `C:/…`를 절대경로로 인정하지 않는다(`mount path must be absolute`, 실측). 호스트의 Windows docker CLI는 드라이브 경로를 데몬 네임스페이스로 자동 변환하지만 컨테이너 안 Linux CLI는 그러지 않는다. `server.py`의 firmware·aibom 형제 실행(`run_sibling_scan`, `server.py:1127`)도 같은 `-v C:/…:…` 패턴이라 Windows에서 같은 실패가 예상된다(cdxgen 경로만 실측, 그 경로는 미실측). 상세 보고는 `bomlens-windows-ui-cdxgen-sibling-mount-issue.md`. 즉 sbom-tools UI 경로의 Windows 버그다.

## 판정의 의미

- **UI 무관성은 섰다**: 웹UI ≡ Windows UI(≡ Electron, 구조적). UI로 부르는 경로가 무엇이든 같은 결과다.
- **CLI 무관성은 Windows에서 깨졌다 — 단 오염됨**: CLI(cdxgen)와 UI(syft)의 차이는 진입점 자체가 아니라 위 마운트 버그로 UI에서 cdxgen이 아예 실행되지 못한 데서 온다. 따라서 이 머신에서는 "CLI = bomlens Windows 결과 = UI 사용자 경험"이 소스 fixture 전반에서 성립하지 않는다. 이는 핸드오프가 우려한 어댑터 대표성 리스크가 gradle에 국한되지 않고 일반적으로 발생함을 뜻한다(마운트 버그가 고쳐지기 전까지).
- **gradle 질문은 아직 확정 못 함**: CLI(cdxgen)는 gradle 4종 0, UI는 1~5를 잡지만 그건 UI의 **syft**가 낸 값이다. UI의 cdxgen은 실행조차 안 됐으므로, "UI의 cdxgen도 0을 내는가"는 이 결과로 답할 수 없다. gradle 0컴포넌트는 cdxgen이 gradle 빌드 fixture를 해석하는 문제로 남고(OS 대조에서 CLI가 macOS·Windows 모두 0), 진입점 무관성을 깨끗이 보려면 cdxgen이 UI에서도 도는 환경이 필요하다.

## 권고

1. **bomlens 팀 보고**: UI/entrypoint의 cdxgen 형제 컨테이너 마운트가 Windows 드라이브 경로(`C:/…`)에서 `invalid mode`로 깨진다. `run_sibling_scan`처럼 드라이브 콜론을 처리하도록 entrypoint.sh 형제 실행 경로를 고쳐야 UI가 Windows에서 cdxgen을 탄다.
2. **macOS/Linux에서 CLI vs UI 재대조**: 거기선 형제 마운트에 드라이브 콜론이 없어 UI도 cdxgen을 탄다. cdxgen 대 cdxgen의 깨끗한 진입점 비교가 가능하고, 특히 gradle 0이 UI의 cdxgen에서도 재현되는지 확정할 수 있다.
3. **Windows 결론**: UI 계열 내 진입점 무관성은 확인됨. CLI 대 UI는 위 버그로 이 OS에서 판정 보류.

## 재현 방법

```sh
# 웹UI 컨테이너(예: 포트 8091). Windows UI는 -v를 %USERPROFILE%\sbom-output로.
MSYS_NO_PATHCONV=1 docker run -d --name bomlens-webui -p 8091:8080 \
  -v "$HOSTM":/host-output -v "$HOSTM":/src \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e MODE=UI -e UI_PORT=8080 -e SBOM_UI_HOST_DIR="$HOSTM" \
  ghcr.io/sktelecom/bomlens:latest

# fixture를 tar.gz로 올려 SOURCE 스캔, 산출물을 합본 raw로 저장:
#   POST /upload?kind=zip  →  {token}
#   GET  /scan-stream?project=<f>&version=1.0.0&source=zip-upload&token=<t>&deep_license=false&security=true
#   GET  /file?id=<f>_1.0.0&name=<f>_1.0.0_bom.json  (+ _security.json)
#   → {bom, security, scancode:null} 로 webui-raw/<f>__bomlens.rawbom.json
# (드라이버: scratch의 driver.mjs, node 내장 fetch/FormData + SSE 파싱)

npx tsx runner/compare-machines.ts cli-raw webui-raw   # DIFF 6/1
npx tsx runner/compare-machines.ts webui-raw winui-raw # PASS 7/7
```
