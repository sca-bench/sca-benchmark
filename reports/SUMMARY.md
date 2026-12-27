# SCA Bench 결과 요약 (공개, 2026-12 회차)

공개 트랙(오픈소스 도구, 누구나 재현 가능)의 결과 요약이다. 점수는 `results/public` 의 JSON 에서 나오고, 리더보드는 `site/index.html`(영어)과 `site/ko/index.html`(한국어)이다. 표의 값은 카테고리 안 fixture 평균이며, "-" 는 채점하지 않는 평가 항목이다.

이 결과는 2026-12-14 에 게시한 결과를 대신한다. 2026-12-17 에 검토 기간 없이 게시했으며, 도구 메인테이너와 외부 검토자가 확인한 결과는 아니다(GOVERNANCE 의 "메인테이너 의견 요청", "게시 전 검토 시작 시점").

## 회차 정보

- 측정: 2026-12-16, 표준 GitHub 러너(`ubuntu-latest`, linux/amd64), [실행 49776238302](https://github.com/sca-bench/sca-benchmark/actions/runs/49776238302). 이전 회차까지는 운영자의 노트북(macOS arm64)에서 측정했다. 2026-12-18 에 trivy 와 dependency-check 만 같은 DB 스냅샷으로 다시 측정했다(실행 50301530225, 아래 정정).
- 취약점 DB: grype, trivy, OSV, dependency-check(NVD), Go 취약점 DB 를 모두 2026-12-16 에 동결했다.
- 도구 버전(동결일 기준 최신 정식판): syft 1.57.2, grype 0.122.1, trivy 0.77.0, osv-scanner 2.7.1, osv-scalibr 0.5.4, cdxgen 13.10.0, ORT 101.0.0, dependency-check 13.1.0, BomLens 1.15.16, ScanCode Toolkit 33.0.0.
- fixture 54종: 의존성 36, 바이너리와 펌웨어 8, 도달성 4, 이미지 3, 파일 라이선스 2, AI 모델 파일 1. 12종은 취약점 정답이 완전하다.
- 이해관계: BomLens 는 이 벤치마크의 운영자가 관리한다. 1.15.13 이후의 BomLens 수정에는 이 벤치마크의 공개 fixture 에서 발견한 결함이 들어 있다.

## 의존성

컴포넌트 평균은 컴포넌트를 채점하는 35종에서 낸다. 라이선스만 재는 license-metadata-hard 는 라이선스 평균에만 들어간다.

| 도구 | 컴포넌트 F1 | 라이선스 일치율 | 취약점 재현율 | 대응 제시율 |
|---|---|---|---|---|
| BomLens | 0.96 | 1.00 | 0.82 | 0.82 |
| cdxgen | 0.80 | 0.96 | - | - |
| ORT | 0.72 | 0.86 | - | - |
| trivy | 0.57 | 0.39 | 0.68 | 0.68 |
| osv-scanner | 0.53 | - | 0.75 | 0.75 |
| syft | 0.47 | 0.33 | - | - |
| osv-scalibr | 0.43 | - | - | - |
| dependency-check | 0.34 | - | 0.43 | 0 |
| grype | - | - | 0.66 | 0.66 |

grype 는 취약점이 있는 패키지만 출력하므로 이번부터 컴포넌트를 채점하지 않는다. osv-scanner 는 lockfile 이 없는 입력 등 12종을 받지 않으며, 이 칸은 0 으로 평균에 넣었다.

### 실제 애플리케이션 4종 (컴포넌트 F1)

| 도구 | bat (Rust) | BookStack (PHP) | Caddy (Go) | Saleor (Python) |
|---|---|---|---|---|
| BomLens | 0.54 | 0.95 | 0.99 | 0.78 |
| cdxgen | 0.53 | 0.32 | 0.95 | 0.47 |
| ORT | 0.65 | 0.35 | 0.94 | 0 |
| trivy | 0.67 | 0.95 | 0.96 | 0.99 |
| osv-scanner | 0.65 | 0.32 | 0.96 | 0.49 |
| syft | 0.59 | 0.95 | 0.76 | 0.69 |
| osv-scalibr | 0 | 0.10 | 0.96 | 0.49 |
| dependency-check | 0 | 0.71 | 0.41 | 0 |

네 애플리케이션 모두에서 앞선 도구는 없다. bat 에서는 가장 높은 값이 0.67 이다. Saleor 에서 ORT 가 0 인 것은 uv.lock 을 읽지 않기 때문이다.

### 기존 fixture 와 새 fixture (컴포넌트 F1)

컴포넌트를 채점하는 35종을 2026-12-14 이전부터 있던 30종과 새로 넣은 5종(실제 애플리케이션 4종, maven-shaded-dependency)으로 나눈 평균이다.

| 도구 | 기존 30종 | 새 5종 |
|---|---|---|
| BomLens | 0.99 | 0.78 |
| cdxgen | 0.84 | 0.58 |
| ORT | 0.76 | 0.51 |
| trivy | 0.53 | 0.85 |
| osv-scanner | 0.52 | 0.61 |
| osv-scalibr | 0.45 | 0.32 |
| syft | 0.44 | 0.61 |
| dependency-check | 0.34 | 0.36 |

BomLens 는 새 fixture 에서 0.21 낮고 trivy 보다도 낮다. 운영자가 기존 공개 fixture 로 BomLens 의 결함을 찾아 고쳐 온 영향일 수 있고, 새 fixture 가 실제 애플리케이션 위주라 더 어려운 영향일 수도 있다. 새 5종에는 모두 lockfile 이나 pom 이 있어, lockfile 이 없는 입력에서 0 을 받는 도구(trivy, syft, osv-scanner)는 오히려 높다. 새 fixture 는 도구 버전을 확정하기 전(2026-12-14)에 공개됐으므로, 이번 회차에서는 도구가 처음 보는 입력이라고 단정할 수 없다.

### 다른 라이브러리를 내장한 의존성

maven-shaded-dependency 는 Netty 를 패키지 이름을 바꿔 내장한 라이브러리(grpc-netty-shaded)를 쓴다. 적용 CVE 39건 가운데 38건이 내장된 Netty 에 있어, 취약점 재현율은 가장 높은 도구도 0.05 다.

## 바이너리와 펌웨어

| 도구 | 컴포넌트 |
|---|---|
| BomLens | 0.88 |
| osv-scanner | 0.80 |
| trivy | 0.80 |
| cdxgen | 0.75 |
| dependency-check | 0.75 |
| osv-scalibr | 0.67 |
| syft | 0.63 |
| ORT | 0 |

도구마다 받는 입력이 달라 평균을 낸 fixture 도 다르다. 순위는 같은 fixture 끼리 비교해 읽어야 한다.

- uber JAR 4종 가운데 메타데이터가 남은 3종(maven-uber-jar, maven-shade-relocated, maven-patched-fork)에서는 JAR 입력을 받지 않는 ORT 를 뺀 모든 도구가 컴포넌트를 찾았다. 메타데이터를 지운 maven-uber-jar-bare 에서는 모두 0 이다.
- 펌웨어 2종은 BomLens 만 1.00 이고, 함께 측정한 syft(2종)와 osv-scalibr(firmware-openwrt)는 0 이다.

## 컨테이너 이미지

컴포넌트는 BomLens, osv-scalibr, osv-scanner, syft, trivy 가 1.00, cdxgen 0.91 이다. 취약점 재현율은 채점한 2종에서 BomLens, grype, osv-scanner, trivy 가 모두 1.00 이다. ORT 와 dependency-check 는 이미지를 받지 않는다.

## 파일 라이선스

BomLens 와 ScanCode Toolkit 이 2종 모두 1.00 이다.

## 도달성 (VEX 판정)

| 도구 | 호출 취약점 유지 | 미호출 취약점 거름 |
|---|---|---|
| BomLens | 1.00 | 1.00 |
| osv-scanner(소스만) | 1.00 | 1.00 |
| grype | 1.00 | 0.50 |
| trivy | 1.00 | 0 |

## AI 모델 파일

| 도구 | 모델 검출 | 형식 식별 | 위험 직렬화 탐지 |
|---|---|---|---|
| BomLens | 1.00 | 1.00 | 1.00 |
| cdxgen | 1.00 | 1.00 | 1.00 |

## SBOM 품질 (CISA 2026 최소 요소 충족률)

cdxgen 0.83, BomLens 0.80, ORT 0.69, trivy 0.63, syft 0.63, osv-scalibr 0.44. 값을 채웠는지만 보며, 구성요소가 없는 출력은 뺀다.

## 2026-12-14 게시본과 달라진 점

두 결과에 모두 있는 463칸 가운데 35칸에서 점수가 달라졌다. 2026-12-18 과 2026-12-20 의 정정까지 반영한 현재 값과 비교한 것이다. 측정 장비, 취약점 DB, 일부 도구의 버전이 함께 바뀌었으므로, 원인을 하나로 확인하지 못한 칸은 그렇게 적는다.

| 도구 | fixture | 바뀐 값 | 원인 |
|---|---|---|---|
| trivy | go-reach-called-bin | 호출 취약점 유지 0 → 1.00 | 벤치마크의 실행 오류 수정(아래 정정) |
| trivy, osv-scanner, dependency-check, BomLens | go-midsize | 컴포넌트 F1 0.98 → 0.95, 0.98 → 0.95, 0.81 → 0.78, 0.98 → 0.97 | 정답에서 실행 파일에 코드가 남지 않는 모듈 4개를 뺐다. BomLens 와 dependency-check 는 버전도 바뀌었다 |
| osv-scanner | npm-vuln-transitive | 취약점 정밀도 0.50 → 0.56 | 정답에 CVE-2026-137201 을 더했다 |
| trivy | go-midsize, go-mod, go-vuln-subpackage | 라이선스 0.13 → 0, 1.00 → 0, 1.00 → 0 | 정정(#31). 스캔 전에 Go 모듈을 받아 두던 것을 그만뒀다. 권장 설정에만 해당하는 준비였다 |
| grype | image-debian-backport | 취약점 재현율 0.99 → 1.00 | 같은 버전이다. DB 동결일 차이로 추정한다 |
| cdxgen | gradle-toolchain25 | 컴포넌트 F1 0 → 1.00, 라이선스 값 없음 → 1.00 | 버전(13.9.0 → 13.10.0)과 측정 환경이 함께 바뀌어 구분하지 못했다 |
| cdxgen | maven-duplicate-dependency | 컴포넌트 F1 0.22 → 0.86 | 위와 같다 |
| cdxgen | aibom-model-files | 모델 검출 0.50 → 1.00, 형식 식별 0.50 → 1.00, 위험 직렬화 탐지 0 → 1.00 | 형식 식별은 정정(#31, 모델 형식 이름 정규화)이다. 나머지는 기록된 판이 같아 원인을 확인하지 못했다 |
| dependency-check | maven-duplicate-dependency, maven-scope-mix, java-maven | 컴포넌트 F1 0 → 1.00, 0.80 → 0.91, 0.96 → 1.00 | 버전(13.0.0 → 13.1.0)과 측정 환경이 함께 바뀌어 구분하지 못했다 |
| BomLens | cpp-conan | 컴포넌트 F1 0.55 → 1.00, 라이선스 0.33 → 1.00 | 버전(1.15.13 → 1.15.16)과 측정 환경이 함께 바뀌었다 |
| BomLens | firmware-openwrt | 컴포넌트 재현율 0 → 1.00 | 위와 같다 |
| BomLens | android-app, android-flavor, maven-scope-mix, ruby-nolock | 컴포넌트 F1 0.82 → 0.85, 0.67 → 0.89, 0.91 → 1.00, 0.86 → 1.00 | 위와 같다 |
| BomLens | license-metadata-hard | 라이선스 0.83 → 1.00 | 위와 같다 |
| BomLens | go-vuln-subpackage | 미호출 취약점 거름 0 → 1.00 | 위와 같다 |
| osv-scanner | container-image, image-debian-backport | 컴포넌트 F1 0.48 → 1.00, 0.67 → 1.00 | 정정(#31). OS 패키지 purl 을 설치된 패키지 이름으로 만든다 |
| ORT | android-app, android-flavor, go-vuln-subpackage, gradle-distinct-subproject, pnpm-workspace | 컴포넌트 F1 0.40 → 0.41, 0.09 → 0.09, 0.91 → 1.00, 0.86 → 0.92, 0.67 → 0.86 | 정정(#33). 스캔 대상 프로젝트 자신을 과탐으로 세지 않는다 |
| osv-scalibr | node-lock | 컴포넌트 F1 0.86 → 1.00 | 위와 같다 |
| osv-scalibr | npm-nolock | 컴포넌트 정밀도 0 → 1.00 | 위와 같다 |

2026-12-14 게시본에는 다음 칸도 빠져 있었고, 이번에 모두 측정했다.

- cdxgen, ORT, syft, osv-scalibr 의 fixture 6종(cpp-conan, go-midsize, license-metadata-hard, maven-vuln-pinned, npm-vuln-transitive, py-vuln-pinned). 이 도구들의 평균은 다른 도구보다 적은 fixture 로 낸 값이었다.
- dependency-check 의 npm-vuln-pinned, npm-vuln-transitive. 측정망이 NPM Audit API 응답을 끊어 오류로 남았다.

## 정정

trivy 의 go-reach-called-bin 점수(호출 취약점 유지 0)는 2026-10, 2026-11 회차와 2026-12-14 게시본에서 모두 틀렸다. trivy 는 바이너리 안의 Go 모듈을 `rootfs` 대상에서만 읽는데, 벤치마크가 `fs` 로 실행해 빈 결과가 나왔다. trivy 의 결함이 아니다. 실행 방식은 2026-12-14 에 고쳤고 이번 회차 값은 1.00 이다.

2026-12-17 게시 뒤에는 2026-12-18(#31)과 2026-12-20(#33)에 우리 실행 오류와 채점 오류를 정정했다. 위 표와 본문은 정정한 값이다.

## 측정 중 있었던 일

- 첫 실행(49754780186)은 쓰지 않았다. 공개 저장소로 파일을 옮기는 스크립트가 실행 권한을 빠뜨려, 실행 권한이 없는 바이너리를 건너뛰는 도구가 0 을 받았다. 권한을 되돌리고 전체를 다시 측정했다.
- 채택한 실행의 첫 시도에서 ORT 와 dependency-check 가 Maven, Gradle fixture 에 빈 결과를 냈다. 같은 커밋과 DB 로 두 작업만 다시 실행했다. Maven Central 이 러너의 요청을 거부한 것으로 추정하지만 응답을 남기지 못해 확인하지는 못했다.
- 게시 전 점검에서 빈 칸 9개가 걸렸고, 모두 원인을 `results/public/gate-decisions.json` 에 적고 받아들였다.

## 한계

- 외부 검토자가 아직 없다. 운영자의 이해관계에 걸린 변경은 "외부 검토 대기" 상태다.
- fixture 구성과 도구 버전이 바뀌어 이전 회차의 평균과 바로 비교할 수 없다.
- 취약점 정답이 완전하지 않은 fixture 에서는 재현율만 본다.
