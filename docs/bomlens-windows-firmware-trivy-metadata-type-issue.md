# BomLens 이슈 보고: firmware 스캔의 trivy security 단계가 `metadata.component.type=firmware` 를 파싱 못 해 실패

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀
관련: bomlens-windows-ui-mount-revalidation-results.md, bomlens-windows-reproducibility.md

> 상태: 신규 보고. UI 마운트 수정 재검증 중 firmware fixture 를 스캔하다 발견했다. 마운트 이슈와 무관하고, CLI·UI 양쪽에서 동일하게 재현된다(진입점 무관).

## 요약

firmware 스캔이 생성한 CycloneDX BOM 의 루트 컴포넌트가 `metadata.component.type = "firmware"` 인데, 이어지는 trivy 기반 security 단계가 이 타입을 파싱하지 못하고 죽는다. 그 결과 `security.json` 이 빈 결과 + `ScanError` 로 남고 스캔이 `ok: false` 로 끝난다. SBOM 생성 자체는 성공한다(컴포넌트, cve-bin-tool 취약점 매칭은 정상). trivy 취약점 축만 비게 된다.

`firmware` 는 CycloneDX 1.4+ 의 정식 컴포넌트 타입이지만, firmware 이미지에 들어 있는 trivy 빌드가 이를 루트/metadata 컴포넌트 타입으로 받지 못한다.

## 증상

스캔 로그와 `security.json`.

```
[security] ... (SCAN FAILED — ... 2026-...\tFATAL\tFatal error\trun error: sbom scan error:
           scan error: scan failed: failed analysis: SBOM decode error: failed to decode:
           failed to parse sbom: failed to parse root component: failed to parse metadata
           component: failed to unmarshal component type: unsupported type)
```

```json
// firmware-busybox_1.0.0_security.json
{ "Results": [], "ScanError": { "Engine": "Trivy",
  "Message": "... failed to parse metadata component: failed to unmarshal component type: unsupported type" } }
```

생성된 BOM 의 루트 컴포넌트.

```json
// firmware-busybox_1.0.0_bom.json → metadata.component
{ "type": "firmware", "name": "rootfs.squashfs", "version": "1.0.0",
  "description": "Squashfs filesystem, little endian, version 4.0, ..." }
```

## 진입점·이미지 무관

같은 fixture(`firmware-busybox`, `rootfs.squashfs`)를 두 경로로 스캔해 `security.json` 을 직접 대조했다.

- CLI(어댑터 경유, `scan-sbom.sh --target … FIRMWARE`): `ScanError` 동일.
- UI(웹UI firmware-upload, firmware 이미지 형제 실행): `ScanError` 동일(같은 메시지).

며칠 전 full-run 의 CLI firmware raw(브랜치 `windows-raw/bomlens-2026-07-08`)에도 같은 `ScanError` 가 이미 들어 있다. 즉 마운트 수정 PR(#348/#349) 이전부터 있던 문제이고, 진입점(CLI/UI)과 무관하다. firmware 이미지는 `ghcr.io/sktelecom/bomlens-firmware:latest`(= `sbom-scanner-firmware:latest`, digest `274d02da`, 2026-07-03 빌드) 하나를 양쪽이 공유한다.

## 재현

```sh
# CLI 경유
SCAB_BOMLENS_SCAN_SH=<sbom-tools>/scripts/scan-sbom.sh \
  npx tsx runner/cli.ts run firmware-busybox --only bomlens
# → results/public/raw/firmware-busybox__bomlens.rawbom.json 의 .security.ScanError 확인

# UI 경유(firmware 이미지 형제): 웹UI 를 띄우고 rootfs.squashfs 를 firmware-upload 로 스캔
#   POST /upload?kind=firmware  →  {token}
#   GET  /scan-stream?...&source=firmware-upload&token=<t>&security=true
# → security.json 에 같은 ScanError
```

## 영향

- firmware fixture 의 trivy 기반 `security.json` 이 항상 비고 스캔이 `ok: false` 로 표시된다. 사용자에겐 "취약점 스캔 실패" 로 보인다.
- firmware 취약점 매칭 자체는 cve-bin-tool 이 하므로(로그에서 실행됨) 취약점 정보가 전무해지는 건 아니다. 다만 trivy 축과 위험 보고서의 취약점 요약이 빠진다.
- 벤치마크: firmware 축에서 trivy 경유 취약점 결과를 bomlens 로부터 얻지 못한다.

## 제안 방향 (참고, 처방 아님)

- firmware BOM 의 `metadata.component.type` 을 trivy 가 받는 타입(예: `application`/`operating-system`/`container`)으로 두거나, security 단계 직전 정규화에서 매핑한다.
- 또는 firmware 이미지의 trivy 를 `firmware` 컴포넌트 타입을 지원하는 버전으로 올린다.
- 최소한 이 파싱 실패를 스캔 전체 실패(`ok: false`)로 올리지 말고, cve-bin-tool 결과가 있으면 취약점 축을 그쪽으로 채우고 trivy 실패는 경고로 낮춘다.

우리 쪽 raw(양쪽 `security.json`)와 BOM 을 제공할 수 있다.
