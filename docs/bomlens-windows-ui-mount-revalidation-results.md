# BomLens Windows UI 마운트 수정 재검증 결과

`bomlens-windows-ui-mount-revalidation-handoff.md`의 절차대로 PR #348(cdxgen 형제)·#349(firmware/aibom 형제)의 `--volumes-from` 수정을 Windows 종단에서 재검증했다. 결론: **수정이 Windows에서 확인됐다.** UI 소스 스캔이 cdxgen을 정상으로 타고, CLI cdxgen과 UI cdxgen이 완전히 일치한다(PASS 7/7). gradle 0의 진입점 무관성이 Windows에서 확정됐다. firmware 형제도 드라이브 경로 실패 없이 산출물을 낸다(단 별개의 trivy 파싱 이슈 관찰).

## 전제 확인

- sbom-tools: main `58f4383`(PR #348 `4c710e0`, #349 `b1b296e` 반영). `run-scan`(이미지의 entrypoint)의 `generate_sbom_cdxgen`이 `--volumes-from "$self"`를 쓴다(호스트 경로 `-v` 제거).
- 이미지: `ghcr.io/sktelecom/bomlens:latest` 재-pull(digest `sha256:c64c2128…`, 오늘 빌드). 이미지 안 `/usr/local/bin/run-scan`에 `--volumes-from` 반영 확인.
- 실행: UI 컨테이너를 `sbom-ui.bat`과 동일 구성으로 기동(`-v C:/…:/src -v C:/…:/host-output`, docker.sock, `SBOM_UI_HOST_DIR=C:/…`, `--hostname` 미지정 → HOSTNAME이 컨테이너 id라 `--volumes-from`이 자기 컨테이너를 참조). deep-license 끔, CLI raw는 앞선 진입점 대조의 것 재사용.
- fixture: gradle 4종(android-app, android-flavor, gradle-lock, gradle-nolock) + 대표 3종(java-maven, node-lock, py-pinned) + firmware-busybox.

## A. UI 소스 스캔 정상화 (PR #348) — 통과

py-pinned UI 스캔 로그.

```
[1/2] cdxgen: source dir /host-output/.uploads/<token>/extracted (transitive resolution)
[INFO] Language: python -> ghcr.io/cyclonedx/cdxgen-python312:v12
[build-prep] cdxgen (/opt/cdxgen/bin/cdxgen.js)
```

`invalid mode` / `rc=125` / `falling back to syft`가 모두 사라졌다. cdxgen 언어 이미지가 형제로 실행되고, 결과는 전이 의존성 11개(scope=transitive, 라이선스 포함), `sbomToolDegraded: null`. 수정 전 syft 폴백 5개에서 CLI와 같은 11개로 돌아왔다.

## B. 진입점 무관성 완성 (UI cdxgen vs CLI cdxgen) — PASS 7 / 7

`compare-machines.ts cli-raw ui-raw` 판정(컴포넌트·라이선스·취약점 전 축 `=`):

| fixture | CLI cdxgen | UI cdxgen | 판정 |
|---|---|---|---|
| android-app | 0 | 0 | PASS |
| android-flavor | 0 | 0 | PASS |
| gradle-lock | 0 | 0 | PASS |
| gradle-nolock | 0 | 0 | PASS |
| java-maven | 13 | 13 | PASS |
| node-lock | 3 | 3 | PASS |
| py-pinned | 11 | 11 | PASS |

이전 대조(수정 전)에서 비-gradle 3종은 CLI=cdxgen vs UI=syft로 DIFF였는데, 이제 UI도 cdxgen을 타 모두 `PASS`다. 진입점 무관성(같은 Windows에서 CLI·웹UI·Windows UI가 같은 결과)이 오염 없이 섰다. 웹UI ≡ Windows UI는 앞선 대조에서 이미 확인됐고(둘 다 같은 server.py), 이제 그 UI 계열이 CLI와도 일치한다.

## C. gradle 질문 확정 — Windows에서 진입점 무관

CLI cdxgen과 UI cdxgen이 gradle 4종을 모두 0으로 냈다(B에서 gradle 4종 `PASS`, 둘 다 0). 즉 Windows의 gradle 0컴포넌트는 **진입점 무관**하다 — 어댑터(CLI) 경로의 아티팩트가 아니라, 어떻게 부르든 Windows에서 cdxgen이 gradle 빌드를 해석하지 못하는 문제다. 핸드오프가 "UI에서 cdxgen이 안 돌아 미확정"으로 macOS/Linux에 미뤘던 확인을, 마운트 수정 덕에 Windows에서 채웠다.

남는 것은 OS 차원이다. 팀의 macOS 데이터는 cdxgen이 gradle을 해석한다고 기록돼 있다(android 48, gradle 4). 그렇다면 gradle 0은 진입점 무관하되 **Windows 고유**다(Windows 0 vs macOS 정상). 원인 규명은 여전히 Windows CLI 경유 gradle 빌드 로그가 필요하며, `bomlens-windows-gradle-android-issue.md`의 요청 그대로다.

## D. firmware 재검증 (PR #349) — 마운트 수정 통과, 별개 이슈 관찰

firmware-busybox(`rootfs.squashfs`)를 UI로 firmware-upload 스캔했다. firmwareSibling=true라 firmware 이미지(`ghcr.io/sktelecom/sbom-scanner-firmware:latest`)를 형제로 띄운다(PR #349 경로).

마운트 수정은 확인됐다. 로그에 `invalid mode` / `rc=125` / 드라이브 경로 실패가 없고, `[ui] launching firmware in a sibling container` 후 unblob/unsquashfs, syft, cve-bin-tool이 실행돼 SBOM을 냈다(components=3, busybox 1.35.0 `pkg:generic/busybox@1.35.0`, `sbomToolDegraded: null`).

다만 별개 실패가 드러났다. security(trivy) 단계가 firmware BOM 파싱에서 죽었다.

```
[security] ... (SCAN FAILED — ... failed to parse metadata component:
           failed to unmarshal component type: unsupported type)
```

원인은 firmware BOM의 `metadata.component.type = "firmware"`를 trivy의 CycloneDX 파서가 받지 못하는 것이다(`firmware`는 CycloneDX 1.4+ 정식 타입이나 이 trivy 빌드가 루트 컴포넌트 타입으로 거부). 이 때문에 스캔이 `ok: false`로 끝난다(SBOM 생성은 성공, trivy 취약점 단계만 실패).

이는 마운트 수정과 무관하고 **진입점 종속도 아니다**. CLI와 UI의 `security.json`을 직접 대조하니 둘 다 동일한 trivy `ScanError`(같은 `unsupported type` 메시지, `Results: []`)를 담고 있었다. 같은 firmware 이미지(`274d02da`, 2026-07-03 빌드)에서 CLI 경유도 지금 재실행하면 동일하게 실패하고, 며칠 전 full-run의 CLI firmware raw(`windows-raw/bomlens-2026-07-08` 브랜치)에도 같은 `ScanError`가 이미 들어 있다. 즉 마운트 수정 PR 이전부터 있던, 진입점·OS 무관한 firmware+trivy 이슈다.

(주의: 이 문서 초판에서 "CLI는 정상, UI만 실패 → 이미지 회귀 의심"이라 적었으나 이는 잘못이었다. `security.json`의 필드는 Trivy 형식 `ScanError`(PascalCase)인데 초기 점검 때 `scanError`(camelCase)를 읽어 CLI가 정상인 것으로 오독했다. 실제로는 CLI도 같은 에러를 낸다.)

firmware 취약점 매칭은 trivy가 아니라 cve-bin-tool이 담당하므로(위 로그에서 실행됨), 영향은 trivy 기반 `security.json`이 비는 것에 국한된다. 별도 bomlens 이슈로 다룬다.

## 판정

- **A 통과, B PASS 7/7, C 확정(Windows 진입점 무관)**: UI 마운트 수정(PR #348)이 Windows에서 확인됐다. Windows에서 CLI 어댑터가 UI 사용자 경험을 대표한다(소스 축).
- **D**: firmware 마운트 수정(PR #349)도 드라이브 경로 실패 없이 통과(형제 스캔 SBOM 산출, degraded 아님). 단 trivy security 단계가 firmware BOM(`metadata.component.type=firmware`)을 파싱 못 하는 별개 버그가 있다 — CLI·UI 동일, 진입점·OS 무관, 마운트 수정 이전부터 존재. bomlens 이슈로 별도 보고 대상.

## 반영

- `bomlens-windows-gradle-android-issue.md`: gradle 0의 진입점 무관성(Windows)에 UI cdxgen 실측(0)을 근거로 추가. OS 차원 원인 규명은 그대로.
- `bomlens-windows-reproducibility.md`: UI 마운트 수정 확인, 진입점 무관성이 Windows에서 성립함을 반영.

## 재현

```sh
# 수정 이미지로 UI 기동(sbom-ui.bat 구성). --hostname 지정 금지(--volumes-from 자기참조).
MSYS_NO_PATHCONV=1 docker run -d --name bomlens-ui -p 8093:8080 \
  -v "$HOSTM":/src -v "$HOSTM":/host-output \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e MODE=UI -e UI_PORT=8080 -e SBOM_UI_HOST_DIR="$HOSTM" \
  ghcr.io/sktelecom/bomlens:latest
# fixture를 zip-upload로 스캔해 합본 raw 저장(driver.mjs), 그리고:
npx tsx runner/compare-machines.ts cli-raw ui-raw   # PASS 7/7
```
