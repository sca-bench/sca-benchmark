# SCA Benchmark 결과 요약 (공개, 2026-11 회차)

sca-bench SCA Benchmark 공개 트랙(오픈소스 도구, 누구나 재현 가능)의 결과 요약이다. 점수는 `results/public` 의 JSON 에서 나오고, 리더보드는 `site/index.html`(영어, 한국어판은 `site/ko/index.html`)이고 https://sca-bench.github.io/leaderboard/ 에 게시한다. 표의 값은 카테고리 안 fixture 평균이다.

## 회차 정보

- 측정일 2026-11-14(BomLens 는 1.15.0 출시를 기다려 2026-11-15 측정), 취약점 DB 스냅샷 2026-11-14. dependency-check 도 이번 회차부터 NVD API 키로 같은 날 받은 데이터를 쓴다(지난 회차까지는 2026-06-28 데이터 재사용).
- 측정 환경: macOS arm64, Colima(Docker). arm64 이미지가 없는 도구는 에뮬레이션으로 돈다. 호스트에 composer 2.11.2, Ruby 4.0.9, PHP, Java 25 를 새로 갖췄다.
- 도구 버전(`tools.lock`, 동결일 기준 최신 정식판): syft 1.57.1, grype 0.121.3, trivy 0.76.2, osv-scanner 2.7.1, osv-scalibr 0.5.3, cdxgen 13.7.0, ORT 99.0.0, dependency-check 13.0.0, ScanCode Toolkit 32.5.0, BomLens 1.15.0.
- 버전 규칙(이번 회차부터): 출시 14일 규칙을 없애고 DB 동결일 기준 최신 정식판을 쓴다. 자세한 근거는 docs/methodology.md.
- fixture 38종: 의존성 25, 이미지 3, 바이너리와 펌웨어 3, 파일 라이선스 2, 도달성 4, AI 모델 파일 1. 이번 회차에 의존성 fixture 7종을 보탰다(Maven 2, Gradle 4, Go 1).

## 의존성 (25종)

| 도구 | 컴포넌트 | 라이선스 | 취약점 재현 | 대응 |
|---|---|---|---|---|
| BomLens | 0.96 | 1.00 | 1.00 | 1.00 |
| cdxgen | 0.76 | 1.00 | - | - |
| ORT | 0.70 | 0.89 | - | - |
| osv-scanner | 0.48 | - | 0.75 | 0.75 |
| trivy | 0.47 | 0.54 | 0.75 | 0.75 |
| OSV-SCALIBR | 0.39 | - | - | - |
| syft | 0.36 | 0.31 | - | - |
| dependency-check | 0.19 | - | 0.40 | 0 |
| grype | 0.16 | - | 0.75 | 0.75 |

컴포넌트는 F1(정답이 직접 의존성만 담으면 재현율)이다. 라이선스는 도구가 찾은 컴포넌트 중 정답 라이선스와 맞는 비율이다(찾지 못한 컴포넌트는 컴포넌트 열에서 감점한다). 취약점 매처(grype, dependency-check)의 컴포넌트 값은 취약한 패키지만 내는 출력 특성을 반영한다. 새 fixture 7종이 대부분 Java 라 지난 회차(18종) 평균과 직접 비교하지 않는다.

이번 회차에 추가한 fixture 에서 도구가 갈렸다.

- Maven 범위 혼합(maven-scope-mix, compile, optional, provided, system, test 범위를 섞은 war): trivy 와 BomLens 가 1.00. dependency-check 0.80, cdxgen 0.53, ORT 0.50 이고, 나머지는 war 에 들어가지 않는 범위의 의존성을 담거나 전이 의존성을 놓쳤다.
- 같은 의존성을 두 번 선언한 POM(maven-duplicate-dependency, Maven 3.10 은 이 POM 을 거부한다): trivy 와 BomLens 가 1.00, ORT 와 osv-scanner 가 0.86. cdxgen 과 syft 는 전이 의존성을 해석하지 못하고, test 범위인 junit 을 두 버전 모두 냈다.
- 옛 Gradle Wrapper(gradle-wrapper-legacy, Gradle 6.9.4): Gradle 이 요구하는 JDK 로 다시 실행하는 BomLens 만 0.95 이고 다른 도구는 모두 0 이다. Gradle 6.9.4 는 JDK 17 이상에서 빌드 스크립트를 컴파일하지 못한다.
- Gradle 툴체인 25(gradle-toolchain25): BomLens 와 ORT 가 1.00, 나머지는 해석하지 못했다.
- Gradle 하위 프로젝트(gradle-distinct-subproject, gradle-samename-subproject): BomLens 1.00, cdxgen 0.92. ORT 는 이름이 다른 경우 0.86, 루트와 이름이 같은 하위 프로젝트에서는 0 이다.
- Go 하위 패키지 취약점(go-vuln-subpackage): 취약점은 grype, osv-scanner, trivy, BomLens 가 재현율 1.00, dependency-check 0.80 이다.

지난 회차 fixture 로 한정해 보면 cdxgen 이 0.70 에서 0.85 로 올랐다. Android(0.41, 0.09 에서 0.79, 0.57)와 Gradle(0.86 에서 1.00)은 cdxgen 13.7.0 에서 좋아졌고, PHP 와 Ruby(0 에서 0.80, 0.75)는 호스트에 composer 와 최신 Ruby 를 갖춘 효과다. 다른 도구는 지난 회차와 같다.

## 컨테이너 이미지 (3종)

syft, trivy, OSV-SCALIBR, BomLens 가 컴포넌트 1.00, cdxgen 0.91 로 지난 회차와 같다.

취약점은 trivy, grype, osv-scanner, BomLens 모두 재현율 1.00 이다. 정답을 2026-11-14 스냅샷으로 다시 검증했다. image-debian-backport 에 glibc 3건과 OpenSSL 1건을 보탰고(65건에서 69건), OpenSSL 3.5 이상에만 있는 4건은 이 이미지(3.0.17)에 해당하지 않아 과탐 사유로 적었다. image-log4shell 은 변화가 없다.

## 바이너리와 펌웨어 (3종)

syft 와 BomLens 가 바이너리 2종을 모두 찾았다. firmware-busybox 는 BomLens 가 펌웨어를 풀어 1.00, syft 는 squashfs 를 풀지 못해 0 이다.

## 도달성, VEX 판정 (Go 4종)

| 도구 | 호출 취약점 유지 | 미호출 취약점 거름 |
|---|---|---|
| osv-scanner | 1.00 | 1.00 |
| BomLens | 1.00 | 1.00 |
| grype | 1.00 | 0.50 |
| trivy | 0.50 | 0 |

지난 회차와 같다. osv-scanner 는 소스에서 호출 분석으로, grype 는 바이너리에서 링크 분석으로, BomLens 는 `--reachability` 로 소스와 바이너리 모두에서 거른다.

## AI 모델 파일 (1종)

| 도구 | 모델 검출 | 형식 식별 | 위험 직렬화 탐지 |
|---|---|---|---|
| BomLens | 1.00 | 1.00 | 1.00 |
| cdxgen | 0.50 | 0.50 | 0 |

## SBOM 품질 (CISA 2026 최소 요소 충족률)

cdxgen 0.82, BomLens 0.79, ORT 0.68, syft 0.62, trivy 0.62, OSV-SCALIBR 0.44. 구성요소가 없는 출력은 잴 대상이 없어 뺀다. 생산자(supplier, manufacturer)와 해시를 채우는 도구가 드물고, 작성자 서명은 어느 도구도 내지 않는다.

## 측정 중 고친 것

- ORT 는 해석하지 못한 의존성이 있으면 종료 코드 2 로 끝나지만 결과 파일은 정상으로 쓴다. 어댑터가 이를 실행 실패로 보고 점수에서 빼던 것을 고쳐, 그 결과를 채점한다(Maven 과 Gradle fixture 3종).
- dependency-check 는 온라인 분석기가 네트워크 실패로 꺼져도 정상 종료한다. 이 경우를 일시 오류로 기록하도록 고쳤다. 이번 회차 npm-vuln-pinned 의 dependency-check 칸은 측정망의 프록시가 NPM Audit API 응답을 끊어 오류(⚠)로 남았다.

## 한계

- 측정 환경이 arm64 라 arm64 이미지가 없는 도구는 에뮬레이션으로 돈다.
- 저작권은 구성요소 단위로 내는 공개 도구가 하나뿐이라 평가 항목을 만들지 않았다.
