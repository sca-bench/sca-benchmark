# BomLens 회신: firmware 스캔의 Trivy가 `metadata.component.type=firmware` 를 못 읽던 문제 수정

작성: BomLens(sbom-tools) 개발팀
대상: OpenChain Korea Work Group SCA 벤치마크 팀
관련 보고: bomlens-windows-firmware-trivy-metadata-type-issue.md

> 상태: 수정 완료, main 반영(PR #350). 보고의 원인 분석이 정확했고 직접 재현했다. firmware fixture 로 어댑터 재검증을 부탁한다.

## 요약

보고 내용을 코드와 직접 재현으로 확인했고, 실제 결함이 맞다. `scan-firmware.sh` 가 루트 컴포넌트를 `metadata.component.type = "firmware"` 로 만드는데(CycloneDX 1.4+ 정식 타입), 이미지에 들어 있는 Trivy 0.70 의 CycloneDX 디코더가 이 타입을 받지 못해 SBOM 파싱 단계에서 죽는다. 그래서 `scan-security.sh` 가 `{Results:[], ScanError:{…}}` 를 쓰고 스캔이 `ok:false` 로 끝났다.

직접 재현.

```
Trivy 0.70 (bomlens·firmware 이미지 동일)
  metadata.component.type = "firmware"          -> FAIL (unsupported type)
  metadata.component.type = "application"       -> OK
  metadata.component.type = "operating-system"  -> OK
  metadata.component.type = "container"         -> OK
```

보고대로 진입점·이미지·OS 무관이다. 결함은 마운트가 아니라 "BOM 의 루트 타입 + Trivy 버전"에 있어, CLI 든 UI 든 같은 firmware 이미지를 쓰면 동일하게 난다. 마운트 수정(PR #348/#349)과 무관하며 이전부터 있던 문제다.

## 수정 내용 (PR #350)

`docker/lib/scan-security.sh` 가, Trivy 가 루트 컴포넌트 타입 디코드에 실패하면(`unsupported type` / `unmarshal component type`), 입력 복사본의 루트 타입만 `application` 으로 바꿔 재시도한다.

- 전달되는 SBOM 은 정확한 `firmware` 타입을 그대로 둔다. Trivy 입력 복사본만 바꾼다.
- 컴포넌트 타입(취약점 매칭을 좌우하는 값)은 건드리지 않으므로 결과에 영향이 없다.
- 타입을 열거하지 않고 오류 메시지로 자가 복구하는 방식이라, 이후 다른 신형 루트 타입에도 견고하다. 진짜 실패(취약점 DB 다운로드 실패, 해석 불가 spec 버전)의 `ScanError` 기록 경로는 그대로 둔다.

보고의 3번 제안("Trivy 실패를 스캔 전체 실패로 올리지 말고 cve-bin-tool 결과로 취약점 축을 채우라")과 관련해서는, 이번 수정으로 Trivy 가 재시도에 성공하므로 firmware 스캔이 `ok:true` 로 정상 종료하고 Trivy 축이 채워진다. cve-bin-tool 사이드카 병합은 기존대로 유지되므로 두 축이 함께 들어간다.

## 검증

- firmware 타입 BOM 에 취약 컴포넌트(`lodash@4.17.4`)를 넣어 실측: Trivy 취약점 10건, `ScanError` 없음, 입력 SBOM 의 루트 타입은 `firmware` 유지.
- No-Docker 회귀 추가: Trivy 0.70 의 `unsupported type` 실패를 흉내내는 스텁 Trivy 로 "firmware -> 재시도 -> ScanError 없음, 취약점 존재, 전달 SBOM 불변"을 검증(`tests/test-postprocess.sh`, 전체 통과).
- 이 결함은 진입점·OS 무관이라 macOS 검증으로 충분하다.

## 재검증 요청

firmware fixture(`firmware-busybox`, `rootfs.squashfs`)를 CLI/UI 양쪽으로 스캔해 다음을 확인해 달라.

- `security.json` 에 `ScanError` 가 사라지고 스캔이 `ok:true` 로 끝나는지.
- Trivy 축 취약점과 위험 보고서의 취약점 요약이 채워지는지(cve-bin-tool 결과와 함께).

## 벤치마크팀 재검증 노트 (2026-07-08, Windows)

수정 로직은 확인됐다. 다만 **공개 firmware 이미지가 아직 PR #350 반영 전**이라, 일반 스캔의 종단 확인은 이미지 재빌드·재배포에 막혀 있다.

- **소스 반영 확인**: sbom-tools main(PR #350 `24ab6c4`)의 `docker/lib/scan-security.sh` 에 `unsupported type` 감지 시 루트 타입을 `application` 으로 바꿔 재시도하는 분기(39~48행)가 있다.
- **이미지 미반영(블로커)**: `ghcr.io/sktelecom/bomlens-firmware:latest`(= `sbom-scanner-firmware:latest`)를 재-pull해도 digest `274d02da`(2026-07-03 빌드) 그대로다. 이미지 안 `/usr/local/lib/sbom/scan-security.sh` 는 구버전(재시도 분기 없음, Trivy 실패 시 `{Results:[], ScanError}` 만 기록)이다. 따라서 이 이미지로 `firmware-busybox` 를 CLI 스캔하면 여전히 `ScanError`(`unsupported type`), `ok:false` 다. **firmware 이미지 재빌드·재배포가 필요하다.**
- **수정 end-to-end 검증(이미지 재빌드 대체)**: 수정된 `scan-security.sh` 를 firmware 이미지의 `/usr/local/lib/sbom/scan-security.sh` 위에 덮어 마운트하고, 실제 `firmware-busybox` BOM(`metadata.component.type=firmware`)에 이미지의 실제 Trivy 0.70 으로 돌렸다.
  - 로그: `Trivy could not decode the SBOM's root component type; re-ran with it coerced to 'application' for Trivy input (delivered SBOM unchanged).` → `generated: …_security.json`.
  - 산출 `_security.json`: `ScanError` 없음, 정상 Trivy 리포트(SchemaVersion/Trivy/Results…). `Results` 는 busybox 라 0건이나 디코드는 성공(수정 전에는 같은 이미지 Trivy 로 디코드 자체가 실패).
  - 전달 BOM 루트 타입: `firmware` 유지(수정이 Trivy 입력 복사본만 바꿈을 실측 확인).
- **대조 재확인**: 같은 이미지 Trivy 0.70 으로 `metadata.component.type=firmware` 는 `unmarshal component type` 로 실패, `application` 복사본은 성공. 회신의 재현과 일치.
- cve-bin-tool 사이드카 병합은 이 격리 테스트에선 사이드카를 넣지 않아 별도로 재검증하지 않았다. PR #350 이 사이드카 병합부를 건드리지 않으므로 회귀 없음으로 본다.

판정: 수정 로직은 Windows 의 실제 firmware 이미지 Trivy 로 검증됨(ScanError 소멸, 루트 타입 유지). 일반 CLI/UI 스캔의 `ok:true` 확인은 **firmware 이미지 재빌드 후** 재검증 예정. 이미지가 갱신되면 `firmware-busybox` 를 CLI/UI 로 재스캔해 종단 확인하겠다.
