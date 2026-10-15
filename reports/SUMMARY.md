# SCA Benchmark 결과 요약 (공개, 2026-10 회차)

OpenChain Korea Work Group SCA Benchmark 공개 트랙(오픈소스 도구, 누구나 재현 가능)의 결과 요약이다. 점수는 `results/public` 의 JSON 에서 나오고, 리더보드는 `site/index.html` 이다. 표의 값은 카테고리 안 fixture 평균이다.

## 회차 정보

- 측정일 2026-10-15(버전이 바뀌지 않은 OSV-SCALIBR, dependency-check, ScanCode Toolkit 은 2026-10-14 측정), 취약점 DB 스냅샷 2026-10-14(dependency-check 만 2026-06-28 데이터 재사용, NVD API 키 없음).
- 측정 환경: macOS arm64, Colima(Docker). arm64 이미지가 없는 도구는 에뮬레이션으로 돈다.
- 도구 버전(`tools.lock`, 2026-10-15 기준 최신 정식판): syft 1.54.1, grype 0.120.1, trivy 0.76.0, osv-scanner 2.7.0, osv-scalibr 0.5.3, cdxgen 13.4.0, ORT 96.0.0, dependency-check 13.0.0, ScanCode Toolkit 32.5.0, BomLens 1.13.4.
- 버전 규칙: 기본 규칙은 "동결일 기준 출시 14일 이상 지난 최신판"이다. 이번 회차는 BomLens 만 최신판으로 다시 잰 불균형을 없애려고, 예외로 전 도구를 최신 정식판으로 다시 측정했다.
- 채점 규칙(이번 회차부터): 라이선스 일치율은 도구가 찾은 컴포넌트만 대조한다. CycloneDX `scope: excluded` 와 `type: file` 항목은 컴포넌트로 세지 않는다. 자세한 근거는 docs/methodology.md.
- fixture 31종: 의존성 18, 이미지 3, 바이너리와 펌웨어 3, 파일 라이선스 2, 도달성 4, AI 모델 파일 1.

## 의존성 (18종)

| 도구 | 컴포넌트 | 라이선스 | 취약점 재현 | 대응 |
|---|---|---|---|---|
| BomLens | 0.95 | 1.00 | 1.00 | 1.00 |
| ORT | 0.74 | 0.92 | — | — |
| cdxgen | 0.70 | 1.00 | — | — |
| osv-scanner | 0.54 | — | 0.71 | 0.71 |
| trivy | 0.49 | 0.40 | 0.71 | 0.71 |
| OSV-SCALIBR | 0.46 | — | — | — |
| syft | 0.43 | 0.30 | — | — |
| dependency-check | 0.25 | — | 0.43 | 0 |
| grype | 0.18 | — | 0.71 | 0.71 |

컴포넌트는 F1(정답이 직접 의존성만 담으면 재현율)이다. 라이선스는 도구가 찾은 컴포넌트 중 정답 라이선스와 맞는 비율이다(찾지 못한 컴포넌트는 컴포넌트 열에서 감점한다). 취약점 매처(grype, dependency-check)의 컴포넌트 값은 취약한 패키지만 내는 출력 특성을 반영한다.

이번 회차에 추가한 의존성 fixture 6종에서 도구가 갈렸다.

- 배포되지 않는 매니페스트(npm-nonshipped): BomLens 가 개발 의존성과 examples/, test/ 아래 하위 패키지의 의존성을 모두 빼 1.00. osv-scanner 는 하위 패키지는 빼고 개발 의존성은 남겨 0.80, syft 와 trivy 는 반대로 개발 의존성만 빼 0.67, cdxgen, ORT, OSV-SCALIBR 은 모두 담아 0.57.
- 새 lockfile(bun.lock, pnpm-lock.yaml v9, uv.lock): trivy 가 셋 모두에서 개발 의존성을 정확히 뺐다(1.00). 다른 도구는 형식에 따라 개발 의존성을 포함했다(예: uv.lock 의 dev 그룹은 trivy 만 뺐고, ORT 는 uv.lock 을 읽지 못했다).
- lockfile 없는 PHP, Ruby: 컨테이너에서 해석하는 BomLens 가 둘 다 찾았고, ORT 는 Ruby 만 찾았다. cdxgen 과 ORT 는 호스트에 composer, 최신 bundler 가 있어야 해석하는데 측정 환경에 없었다.

## 컨테이너 이미지 (3종)

syft, trivy, OSV-SCALIBR, BomLens 가 컴포넌트 1.00, cdxgen 0.91. cdxgen 은 이미지의 파일 항목(`type: file`)을 함께 내는데, 이번 회차부터 이를 컴포넌트로 세지 않는다. 남은 과탐은 설치된 패키지의 원본 소스 패키지(예: openssl)를 별도 구성요소로 낸 것이다.

취약점은 trivy, grype, osv-scanner, BomLens 모두 재현율 1.00 이다. image-debian-backport 는 이번 회차에 Debian 보안 추적기로 확인한 CVE 23건을 정답에 보탰다(42건에서 65건).

## 바이너리와 펌웨어 (3종)

syft 와 BomLens 가 바이너리 2종을 모두 찾았다. firmware-busybox 는 BomLens 가 펌웨어를 풀어 1.00, syft 는 squashfs 를 풀지 못해 0 이다. 첫 측정에서는 어댑터가 펌웨어 이미지를 amd64 로 강제해 에뮬레이션에서 BomLens 가 0 이 됐는데, 이 이미지는 arm64 로도 발행돼 어댑터를 고치고 다시 쟀다.

## 도달성, VEX 판정 (Go 4종, 이번 회차 신설)

| 도구 | 호출 취약점 유지 | 미호출 취약점 거름 |
|---|---|---|
| osv-scanner | 1.00 | 1.00 |
| BomLens | 1.00 | 1.00 |
| grype | 1.00 | 0.50 |
| trivy | 0.50 | 0 |

osv-scanner 는 소스에서 호출 분석으로, grype 는 바이너리에서 링크 분석으로 거른다(osv-scanner 는 바이너리 입력을 받지 않는다). BomLens 는 1.13.4 의 `--reachability` 로 소스와 바이너리 모두에서 걸렀다. trivy 는 이 바이너리에서 Go 모듈을 찾지 못했다.

## AI 모델 파일 (1종, 이번 회차 신설)

| 도구 | 모델 검출 | 형식 식별 | 위험 직렬화 탐지 |
|---|---|---|---|
| BomLens | 1.00 | 1.00 | 1.00 |
| cdxgen | 0.50 | 0.50 | 0 |

cdxgen 은 GGUF, safetensors, ONNX 의 형식과 메타데이터를 정확히 읽었지만 pickle 과 PyTorch 파일은 잡지 않았다.

## SBOM 품질 (CISA 2026 최소 요소 충족률, 이번 회차 신설)

cdxgen 0.84, BomLens 0.78, ORT 0.70, syft 0.62, trivy 0.62, OSV-SCALIBR 0.44. 구성요소가 없는 출력은 잴 대상이 없어 뺀다. 생산자(supplier, manufacturer)와 해시를 채우는 도구가 드물고, 작성자 서명은 어느 도구도 내지 않는다. 채웠는지만 보고 값이 맞는지는 보지 않는다.

## 1회차(2026-07) 대비 주요 변화

- 좋아진 것: cdxgen 의 py-pinned 전이 해석(0.53 에서 1.00), BomLens 와 syft 의 go-mod 라이선스(0.5, 0 에서 1.00), ORT 의 Android 와 py-range 라이선스.
- 나빠진 것: cdxgen 13.4.0 은 npm-nolock 에서 같은 패키지를 버전 없는 `pkg:generic/<이름>#node_modules/<이름>` 항목으로 한 번 더 내 1.00 에서 0.67 이 됐다.
- 이미지와 Gradle 계열은 채점 규칙(`type: file` 제외)이 바뀌어 1회차 값과 직접 비교할 수 없다. 규칙을 바꾼 뒤 cdxgen 의 Gradle 계열은 0.86 으로 BomLens 와 같다.

## 한계

- 측정 환경이 arm64 라 arm64 이미지가 없는 도구는 에뮬레이션으로 돈다.
- 저작권은 구성요소 단위로 내는 공개 도구가 하나뿐이라 축을 만들지 않았다.
