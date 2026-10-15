# BomLens 1.13.2 측정에서 확인한 사항 (2026-10 회차)

2026-10-14 DB 스냅샷 회차에서 BomLens 1.13.2(`ghcr.io/sktelecom/bomlens:1.13.2`, digest `sha256:e357e634ef64`)를 측정하며 확인한 사항이다. 측정 환경은 macOS arm64 + Colima(Virtualization.Framework)다. 재현에 쓴 명령과 원시 출력은 `results/public/raw/<fixture>__bomlens.rawbom.json` 에 있다.

## 해결된 것

- go-mod 라이선스: 1회차에 pflag 가 `custom` 으로 나오던 문제(`bomlens-go-license-issue.md`)가 해결됐다. go-mod 라이선스 일치율 0.5 에서 1.0.

## 결함 후보

취약점 축(npm-vuln-pinned, image-log4shell, image-debian-backport)은 1회차와 같은 수준이다. image-debian-backport 의 0.992 는 CVE 가 아닌 Debian LTS 권고 식별자(DLA-4792-1)를 함께 내서다(trivy 도 같다).

### 1. deep-license 이미지가 본 이미지로 떨어진다

`scan-sbom.sh` 는 `SBOM_DEEP_LICENSE_IMAGE` 가 없으면 `SBOM_SCANNER_IMAGE` 를 쓴다(`DEEP_LICENSE_IMAGE="${SBOM_DEEP_LICENSE_IMAGE:-${SBOM_SCANNER_IMAGE:-...bomlens-deep-license:latest}}"`). 1.13.2 부터 ScanCode 가 별도 이미지로 분리됐으므로, 본 이미지만 지정한 사용자가 `--deep-license` 를 켜면 ScanCode 가 없는 본 이미지에서 돈다.

- 재현: `SBOM_SCANNER_IMAGE=ghcr.io/sktelecom/bomlens:1.13.2 scan-sbom.sh --deep-license ...`
- 기대: 본 이미지 태그를 따라 같은 태그의 deep-license 이미지를 쓰거나, 최소한 ScanCode 가 없다는 안내를 낸다.
- 벤치마크는 `SBOM_DEEP_LICENSE_IMAGE` 를 따로 지정해 피했다.

### 2. 펌웨어 패키지 단계가 실패해도 결과 상태가 succeeded

firmware-busybox 에서 펌웨어 이미지 안의 syft 가 비정상 종료해(`[firmware] WARN: syft directory scan failed; continuing without package components.`) 패키지 구성요소 없이 cve-bin-tool 결과(busybox, purl 없음)만 남았다. 로그 끝에는 `Steps that failed: firmware-packages` 가 나오지만 `bomlens-result.json` 의 `run.status` 는 `succeeded` 이고 steps 목록에 `firmware-packages` 가 없다. 1.13.2 에서 도입한 `succeeded_degraded` 가 이 경우를 잡지 못한다.

- 원인: 펌웨어 이미지는 v1.12.0 부터 arm64 로도 발행되는데, 벤치마크 어댑터가 낡은 판단으로 펌웨어에만 amd64 를 강제해 에뮬레이션으로 돌았다. 그 안의 syft(Go 1.26.3 빌드)가 에뮬레이션에서 런타임 오류로 끝났다. 어댑터의 강제 설정을 뺐고 네이티브 arm64 로 다시 잰다. BomLens 쪽 결함(단계 실패가 결과 상태에 반영되지 않음)은 그대로 남는다.
- 결과: 에뮬레이션 측정에서는 firmware-busybox 컴포넌트 재현율 1.0 에서 0 이었다(남은 busybox 구성요소에 purl 이 없어 대조에서 빠짐). 하네스를 고쳐 네이티브 arm64 로 다시 재니 1.0 이다.
- 기대: 단계 실패를 `succeeded_degraded` 로 표시하고, cve-bin-tool 이 찾은 구성요소에도 purl(`pkg:generic/busybox@1.35.0`)을 붙인다.

### 3. Gradle 래퍼 jar 가 구성요소로 나온다

android-app, android-flavor, gradle-lock, gradle-nolock 에서 `pkg:generic/gradle-wrapper.jar` 가 새로 나온다(1회차에는 없었다). 래퍼는 빌드 도구라 배포물에 들어가지 않는다. 같은 구성요소를 cdxgen 13.2.0 도 내므로 엔진(cdxgen) 쪽 변화로 보인다. BomLens 의 배포되지 않는 경로 제외(`gradle/wrapper/`)로 거를 수 있다.

## 참고: 1회차 대비 변화

| fixture | 축 | 1회차(v1.8.3) | 2회차(1.13.2) | 원인 |
|---|---|---|---|---|
| go-mod | 라이선스 | 0.5 | 1.0 | 해결 |
| firmware-busybox | 컴포넌트 | 1.0 | 1.0 | 첫 측정 0 은 하네스의 amd64 강제 때문(재측정) |
| android-app | 컴포넌트 | 0.785 | 0.775 | 결함 후보 3 |
| android-flavor | 컴포넌트 | 0.615 | 0.571 | 결함 후보 3 |
| gradle-lock, gradle-nolock | 컴포넌트 | 0.857 | 0.750 | 결함 후보 3 |
