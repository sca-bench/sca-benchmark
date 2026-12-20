# 관련 연구: SCA, SBOM 도구에 관한 연구와 벤치마크

[English](related-work.md) | 한국어

이 문서는 이 벤치마크와 관련된 기존 연구, 공개 벤치마크, 인접 분야의 벤치마크 규칙을 요약하고, 그 방법과 결과가 우리와 어디서 일치하고 어디서 다른지를 기록한다. 독자가 우리 결과를 다른 근거와 함께 놓고 읽을 수 있게 하고, 어떤 설계가 기존 연구와 같고 어떤 설계가 다른지를 보이려는 것이다. 우리 방법은 저장소 안내([README.ko.md](../README.ko.md)), [methodology.ko.md](methodology.ko.md), [fixtures.ko.md](fixtures.ko.md)를 본다.

자료는 2026년 12월에 읽었다. 아래 수치는 각 자료에서 가져온 것이고, 그 자료가 쓴 도구 버전 기준이다. 이 버전은 우리 회차의 버전보다 1년에서 3년 오래된 경우가 많다. 전문을 읽지 못한 자료는 그 사실을 적었다.

## SCA, SBOM 도구 연구 요약

| 자료 | 측정 대상 | 정답 | 생태계, 규모 | 도구(자료에 적힌 버전) | 공개 자료 |
|---|---|---|---|---|---|
| Yu 외, DSN 2024 | 생성 도구 간 일치도, Python requirements 파일에서의 정확성 | 대부분 없음(차등 분석), 소규모는 `pip install` dry run 결과 | 9개 언어, 저장소 7,876개 | Trivy 0.43.0, Syft 0.84.1, sbom-tool 1.1.6, GitHub dependency graph | 시험 파일과 소규모 정답 공개 |
| Balliu 외, IEEE S&P 2023 | Java SBOM 생성 도구의 정밀도와 재현율, 결정성, scope 표시 | `mvn dependency:tree` 결과(test scope 포함) | Maven, 프로젝트 26개 | cdxgen 8.4.3, CycloneDX Maven plugin 2.7.8 외 4종 | 커밋 기록, Docker 실행, 코드 공개 |
| Wu 외, TOSEM 2026 | 빌드 도구, 동적 로딩, 소스 복사로 들어온 컴포넌트에 대한 Java 생성 도구 | 빌드 도구 해석에 수작업 보강(본문 미열람) | Maven, 프로젝트 약 150개 | cdxgen 9.9.1, Trivy 0.45.1, Dependency-Check 9.0.8, Syft 0.91.0 외 | 정답, SBOM, 채점 코드 공개 |
| Rabbi 외, SAC 2024 | npm 컴포넌트, 버전, 의존 관계의 정확도 | `npm list` 결과 | npm, lockfile 이 있는 프로젝트 50개 | ORT, cyclonedx-node-module 1.13.0, Syft 0.85.0, cdxgen 9.2.2 | 버전 기록, 데이터 링크 없음 |
| Cofano 외, TrustCom 2024 | Python SBOM 이 불완전하거나 틀리는 원인 | 합성 프로젝트, 수작업 판정 | Python, 프로젝트 12개 | Trivy 0.49.1, Syft 1.0.1, cdxgen 10.2.2, ORT 17.0.0 | 공개 예정이라 했으나 링크 확인 안 됨 |
| Benedetti 외, ACNS 2025 | SBOM 생성 도구가 취약점 결과에 주는 영향 | 전체 설치의 `pip freeze` 를 pip-audit 으로 점검 | PyPI, 패키지 1,000개 | cdxgen, ORT, Syft, Trivy, GitHub export, 스캐너는 Grype(버전 미기재) | 사전 공개본에 링크 없음 |
| Wang 외, TOSEM 2026 | 필드 준수, 도구 간과 버전 간 일치도, 정확도 | Python 에서 매니페스트와 import 를 저자 2명이 점검 | C/C++, Java, Python, 저장소 3,287개, 1년 간격 두 단계 | cdxgen, ORT, Syft, ScanCode, sbom-tool, GitHub export(각 두 버전) | 코드, Docker 이미지, Zenodo 데이터 |
| Zhou 외, CODASPY 2026 | lockfile 이 있을 때 생성 도구 일치도, 취약점 스캐너 오탐, 호출 분석의 효과 | lockfile, 취약점은 소스 수작업 검토 | Python, Rust, Ruby, PHP, 저장소 2,414개(수작업 16개) | Syft 1.33.0, Trivy 0.66.0, Grype(버전 미기재) | 코드 공개 |
| Prado 외, 사전 공개 2026 | 새로 만든 lockfile 대비 포함률, 차이의 분류 | 새로 생성한 lockfile, 모든 종류의 의존성 포함 | JavaScript 2,050개, Rust 1,276개 | Syft 1.38.2, Trivy 0.68.2, cdxgen 12.0.0 | SWHID 로 저장소 상태 고정, 코드 링크는 찾지 못함 |
| Reichmann 외, 사전 공개 2026 | 포함 방식별 컴포넌트 검출 | 시험 프로젝트를 빌드하고 실행한 결과, 차이는 수작업 확인 | 6개 언어, 시험 45개 | cdxgen 12.1.5, Syft 1.42.4, Trivy 0.69.3, ORT 83.1.0, sbom-tool 4.1.5 | 공개 예정 |
| Mirakhorli 외, 2024 | 도구 84종 조사와 소규모 상호운용 실험 | 합성 Maven 프로젝트 하나 | Maven, 프로젝트 1개 | cdxgen, Syft, Trivy, ORT, spdx-sbom-generator(버전 없음) | 공개 예정, 링크 없음 |
| Imtiaz 외, ESEM 2021 | SCA 도구 간 취약점 보고 차이 | 없음(저자가 명시) | Maven 과 npm, 저장소 44개로 된 애플리케이션 하나 | OWASP Dependency-Check 5.3.2, Eclipse Steady 3.1.10 을 포함한 9종 | 링크 없음 |
| Mandl 외, 사전 공개 2026 | 여러 생태계의 취약점 검출 | OSV 에서 도출한 데이터셋과 재구축 도구(초록만 읽음) | 여러 생태계 | 초록에 없음 | 재구축 도구 공개 |
| SBOM-Generator-Benchmark(GitHub) | 소스, 빌드 산출물, 이미지 단계의 내용 정확성, 형식 준수, 취약점 조회 | 빌드 산출물에서 손으로 작성, 사례마다 확인 스크립트 | 사례 7개, 생태계 5개 | Syft 1.51.0, Trivy 0.74.0, cdxgen 11.3.2 를 포함한 생성 도구 14종 | 저장소, 버전 기록 |
| Agarwal 외, 2026(GitHub, Zenodo) | 소스, 빌드 산출물, 이미지 단계의 생성 도구 정밀도와 재현율, 필드 정확성, 취약점 스캔에 주는 영향 | 패키지 DB, 패키지 메타데이터, 빌드 기록에서 추출하고 독립 도구 대조와 평가자 2명의 표본 감사로 확인 | 대상 45개(이미지 34개), Maven, Gradle, npm, Python, Go, C, OS 패키지 | Syft 1.57.2, Trivy 0.76.2, cdxgen 13.2.0, 스캐너는 Grype 와 Trivy | 코드(MIT), 데이터(CC BY 4.0), Zenodo 보관 |
| Zehetleitner, 2026(GitHub) | 아홉 가지 방식으로 들어온 C 라이브러리 하나의 검출 | 구성으로 정해짐 | C/C++, zlib 변형 9개 | Syft 1.45.1, Trivy 0.71.0, Conan 2.29.0, pkgconf bomtool 2.5.1, Surfactant 0.0.0rc17, CENTRIS | 저장소(MIT) |
| Raman 외, 2026(GitHub) | 컨테이너 이미지에서 생성 도구 정밀도와 재현율 시범 측정 | 패키지 DB, Python 메타데이터, JAR 좌표 | 이미지 7개 | Syft 1.54.1, Trivy 0.75.0, cdxgen 13.0.0 | 저장소, 라이선스 파일 없음 |
| Ning 외, IEEE Access 2024 | C/C++ 바이너리의 이름과 버전 검출 | 배포판 패키지의 이름과 버전, 펌웨어는 전문가 확인 | 라이브러리 1,190개(파일 16,713개)와 결합, 난독화, 자동차 펌웨어 집합 | 상용 바이너리 분석 제품 3종, 학술 서비스 1종 | 데이터 링크 없음 |
| Dann 외, IEEE TSE 2021(Achilles) | 수정되지 않은 Java 의존성과 수정된 의존성에서 알려진 취약 의존성 검출 | 스캐너 3종의 (아티팩트, CVE) 보고를 취약 바이트코드 포함 여부로 판정 | Maven, 아티팩트 버전 723개에 대한 판정 2,505건, 스캐너 실험은 아티팩트 7개와 CVE 15개 | Dependency-Check, Eclipse Steady, GitHub Security Alerts, 익명 처리한 상용 스캐너 3종(버전 없음) | 시험 사례, 생성기, 사례 연구(LGPL-3.0) |
| Schott 외, 사전 공개 2025 | 수정된 Java 취약 의존성의 바이트코드 기반 검출 | 수정하지 않은 프로젝트에서 각 도구와 일치한 결과(Achilles 정답은 쓰지 않음) | Maven, 생성 프로젝트 5개에 아티팩트 56개 | Dependency-Check 11.1.0, OSV-Scanner 1.4.3, Eclipse Steady 3.2.5, Dependabot(2024-12), 상용 스캐너 1종 | 도구 저장소 |
| Rasheed 외, 사전 공개 2026 | 선언되지 않은 코드 수준 의존성과 컴포넌트 변형이 SBOM, VEX 기반 스캔에 주는 영향 | 설계한 사례마다 기대 결과 | Maven, 애플리케이션 4개와 SBOM 파일 4개 | Grype 0.109.0, Trivy 0.69.3, OSV-Scanner 2.3.3, CVE-Bin-Tool 3.4 | 벤치마크 저장소 |
| Sharma 외, IEEE S&P 매거진 2024 | SCA 도구의 기능과 보고 취약점 비교 | 없음 | Maven, 프로젝트 5개 | OSV-Scanner, Dependency-Check, Dependabot, 상용 도구 2종의 무료판(버전 없음) | 없음 |

## SBOM 생성 정확성 연구

### On the Correctness of Metadata-based SBOM Generation (DSN 2024)

Sheng Yu, Wei Song, Xunchao Hu, Heng Yin. DSN 2024, 29~36쪽, DOI [10.1109/DSN58291.2024.00018](https://doi.org/10.1109/DSN58291.2024.00018). 논문: <https://cs.ucr.edu/~heng/pubs/sbom-dsn24.pdf>. 공개 자료: <https://github.com/DeepBitsTechnology/sbom-benchmark>.

9개 언어의 GitHub 저장소 7,876개에서 생성 도구 4종을 차등 분석(이름과 버전 집합의 Jaccard 유사도, 중복 비율)으로 비교한다. 저자들은 대규모 정답을 만드는 것이 현실적이지 않다고 보았다. Python requirements 파일에 한해서는 `pip install` dry run 이 설치할 목록을 정답으로 삼았고, 이 정답에서 Trivy 와 Syft 는 정밀도 0.25, 재현율 0.10, sbom-tool 은 0.74 와 0.73 이었다. Trivy 와 Syft 가 버전을 고정하지 않은 requirement 를 버린다는 점, Python 의존성의 74% 가 전이 의존성이라는 점, 검출 의존성의 약 10% 가 중복이라는 점을 보고한다. 문법상 허용되는 매니페스트 표기로 생성 도구에게서 의존성을 숨기는 "parser confusion" 공격도 제시한다. 저자들은 SBOM 서비스를 판매하는 회사 소속이고, 논문에 이해관계 공개 문구는 없다.

우리와의 비교: 설치 도구가 실제로 설치할 것을 정답으로 보는 점은 우리 정답 기준과 같다. 우리 Python fixture 에서도 같은 양상이 보인다. 직접 의존성만 고정하고 lockfile 이 없는 py-pinned 에서 Syft 와 Trivy 는 설치된 컴포넌트의 36% 를 찾고, 설치를 해석하는 도구는 모두 찾는다. 개발 의존성을 SBOM 에 넣어야 하는지는 논문이 열어 둔 문제이고, 우리는 목적에 따라 정했다(아래 참조).

### Challenges of Producing Software Bill of Materials for Java (IEEE S&P 2023)

Musard Balliu, Benoit Baudry, Sofia Bobadilla 외(KTH). IEEE Security & Privacy 21(6), 2023. 사전 공개본: <https://arxiv.org/abs/2303.11102>. 코드: <https://github.com/chains-project/SBOM-2023>.

Java 용 CycloneDX 생성 도구 6종을 커밋으로 고정한 Maven 프로젝트 26개에 Docker 안에서 실행한다. 정답은 `mvn dependency:tree` 의 전체 결과이고 test scope 의존성을 포함한다. 저자들은 빌드 시점 공급망 공격과 관련이 있다는 이유로 test 의존성을 넣었다. F1 이 가장 높은 것은 Build-Info-Go(정밀도 94%, 재현율 87%)이고, CycloneDX Maven plugin 은 정밀도 92%, 재현율 66% 다. 불일치 원인으로 test 의존성 제외, Maven property 미해석, 트리 안의 여러 버전, 로컬 jar 파일, 루트 프로젝트를 의존성으로 넣는 경우를 든다. 같은 입력으로 두 번 실행해도 원소 순서나 해시 값이 바뀌는 도구가 있었고, 같은 의존성에 도구마다 다른 scope 값을 붙여 소비자가 scope 표시를 믿을 수 없다고 결론짓는다. 저자 3명이 측정 대상 프로젝트 하나의 메인테이너이며 이를 밝혔다. 한 생성 단계의 결과를 정답으로 삼으면 다른 단계를 겨냥한 도구에 불리할 수 있다는 점을 한계로 적었다.

우리와의 비교: 도구와 입력을 고정하는 방식은 같다. scope 는 다르다. 우리는 test 의존성이 배포물에 없으므로 정답에서 뺀다. scope 표시에 대한 논문의 발견은 우리 `scopeMislabeled` 지표에서 보이는 것과 맞는다(cdxgen 이 배포물에 들어가는 Go 모듈에 `optional` 을 붙인다).

### More than Meets the Eye: On Evaluating SBOM Tools in Java (TOSEM 2026)

Menghan Wu, Yukai Zhao, Xing Hu, Xian Zhan, Shanping Li, Xin Xia. ACM TOSEM 35(7), DOI [10.1145/3766073](https://doi.org/10.1145/3766073). 재현 자료: <https://github.com/RebeWu/TOSEM25>.

이 논문은 본문을 읽지 못했다(출판사 페이지가 접근을 거부했고 공개 사본을 찾지 못했다). 아래는 초록과 재현 자료에 근거한다. Maven 프로젝트 152개로 벤치마크를 만들고, 컴포넌트가 들어오는 방식을 빌드 도구(로컬 jar 포함), 동적 로딩, 소스 복사의 셋으로 나눈다. 재현 자료의 정답 파일에는 test scope 의존성이 들어 있다. 공개된 결과 표를 우리가 합산해 보면 컴포넌트 재현율은 sbom-tool 과 cdxgen 이 가장 높고(약 0.96, 0.87), Trivy, Dependency-Check, Syft 가 가장 낮다(0.36~0.44). 동적 로딩과 소스 복사 프로젝트에서는 모든 도구가 저조하다. 합산 값은 우리 계산이라 논문의 평균과 다를 수 있다.

우리와의 비교: 우리 Maven, Gradle 결과도 빌드를 실행하는 도구(cdxgen, BomLens, ORT 는 대부분의 Maven fixture 에서 재현율 1)와 파일만 읽는 도구(Syft 는 java-maven 에서 0.31, lockfile 없는 Gradle fixture 에서 0)가 같은 방식으로 갈린다. Trivy 는 다르다. 우리 Maven fixture 에서는 재현율 1 이지만 lockfile 없는 Gradle fixture 에서는 0 이다. 논문의 동적 로딩, 소스 복사 범주는 아직 우리 fixture 에 없다.

### SBOM Generation Tools Under Microscope: A Focus on the npm Ecosystem (SAC 2024)

Md Fazle Rabbi, Arifa I. Champa, Costain Nachuma, Minhaz F. Zibran. ACM SAC 2024, 1233~1241쪽, DOI [10.1145/3605098.3635927](https://doi.org/10.1145/3605098.3635927). 저자의 이전 대학 페이지 링크는 지금 다른 곳으로 이동하며, 논문은 저자 사이트 <https://sites.google.com/view/minhaz-zibran> 에 올라 있다.

`package-lock.json` 이 있는 별이 많은 npm 프로젝트 50개에서 생성 도구 4종을 실행하고 `npm list` 결과를 정답으로 쓴다. 컴포넌트 이름 기준으로 cyclonedx-node-module 은 정밀도 99.97%, 재현율 96.32%, cdxgen 은 83.91% 와 97.49%, Syft 는 80.78% 와 85.68%, ORT 는 74.75% 와 76.29% 다. 의존 관계는 훨씬 낮고(cdxgen 정밀도 40.94%), ORT 는 11개 프로젝트에서 빈 결과를 냈다. 같은 SBOM 을 두 번 생성해 재현성을 점검했다.

우리와의 비교: lockfile 이 있으면 우리 npm 결과도 수렴한다(node-lock 에서 모든 생성 도구가 1). 논문은 의존 관계를 채점하지만 우리는 채점하지 않는다.

### SBOM Generation Tools in the Python Ecosystem: an In-Detail Analysis (TrustCom 2024)

Serena Cofano, Giacomo Benedetti, Matteo Dell'Amico. IEEE TrustCom 2024, DOI [10.1109/TrustCom63139.2024.00077](https://doi.org/10.1109/TrustCom63139.2024.00077). 사전 공개본: <https://arxiv.org/abs/2409.01214>.

저자들은 실제 대형 프로젝트로는 믿을 만한 정답을 만들 수 없다고 보고, 프런트엔드 5종과 백엔드 5종을 조합하고 의존성 6개를 넣은 합성 Python 프로젝트 12개를 만들었다. 오류 원인을 생태계 쪽(예: Python 표준 lockfile 부재)과 도구 쪽(예: Syft 와 Trivy 가 버전을 고정하지 않은 의존성을 버림, Syft 가 범위를 정확한 버전으로 바꿈, 대부분 도구가 `pyproject.toml` 을 무시함)으로 나눈다. 스캔 시점에 버전을 해석하는 도구는 나중의 설치 결과와 어긋날 수 있다는 점도 지적한다.

우리와의 비교: 우리 py-range fixture 가 두 번째 점을 보여 준다. 버전 범위는 해석 시점에 따라 전이 의존성 집합이 바뀌므로, 정답을 버전 없이 직접 의존성 4개의 이름으로 한정하고 재현율만 채점한다. 범위를 해석하지 않는 도구(syft, trivy)는 하나도 찾지 못한다. 해석 시점에 대한 지적은 lockfile 없는 우리 fixture 에도 해당하며, 그래서 회차를 시작할 때마다 정답을 다시 도출한다.

### Poking Around in the Dark: Why a Shared Understanding of Components Matters (사전 공개 2026)

Felix Reichmann, Wolfgang Krane, Alena Naiakshina, Martin Johns, Simon Koch. <https://arxiv.org/abs/2606.02442>.

컴포넌트가 애플리케이션에 들어오는 방식(패키지 관리자, 빌드와 링크, 런타임 로딩, 외부 함수 인터페이스, 파일 복사)을 정리하고, 기본 설정의 생성 도구 5종을 6개 언어의 시험 45개에 실행한다. 정답은 시험 프로젝트를 빌드하고 실행한 결과다. 패키지 관리자 의존성은 잘 찾지만 빌드나 런타임에 들어오는 컴포넌트는 대부분 놓치고, 파일 복사 시험을 통과한 도구는 없다. 저자들은 SBOM 에 어떤 컴포넌트를 넣어야 하는지부터 합의가 필요하다고 결론짓는다.

우리와의 비교: 빌드를 기준으로 보는 점은 같다. 포함 방식 범주는 fixture 를 분류하는 데 쓸 만하다. 우리는 패키지 관리자, 빌드, 바이너리를 다루지만 소스 복사와 런타임 로딩 fixture 는 아직 없다([roadmap-fixtures.md](roadmap-fixtures.md)).

### A Ground-Truth Study of SBOM Generation for Container Images (2026)

Chahak Agarwal, Devdeep Sarkar, Preet Chandrakar, B. Thangaraju. 저장소: <https://github.com/Preet018/SBOM-Generators-Comparative-Study>(커밋 93ec309, 2026-12-13 기준으로 읽음). 재현 자료: Zenodo [10.5281/zenodo.24776426](https://doi.org/10.5281/zenodo.24776426). 논문은 투고 중이고 저장소에 원고가 있다.

이미지 sha256 해시로 고정한 Syft 1.57.2, Trivy 0.76.2, cdxgen 13.2.0 으로 대상 45개를 스캔한다. 작은 프로젝트 4개를 세 단계(소스 트리, 빌드 산출물, 여러 기반 이미지 위의 컨테이너 이미지)에서, 널리 쓰는 공개 이미지 8개, OS 기반 이미지 5개, shaded JAR, 복사해 포함한 C 라이브러리, 정적 링크 같은 어려운 사례를 심은 이미지를 대상으로 한다. 정답은 패키지 DB, `pom.properties`(Spring Boot 묶음 안의 JAR 포함), 설치된 `package.json`, `dist-info`, Go 빌드 정보, ELF 헤더, 소스 맵에서 읽고, 각 이미지 안에서 독립 도구와 대조하는 자동 점검 230건과 평가자 2명의 표본 감사로 확인했다. 정답 항목은 필수(primary)와, 내도 맞고 빠뜨려도 감점하지 않는 보조(secondary, 예: shaded 라이브러리의 메타데이터, Debian 바이너리의 소스 패키지)로 나눈다. 이미지에서 합산 재현율은 Syft 0.882, Trivy 0.787, cdxgen 0.821 이고 정밀도는 0.955~0.995 이며, 이미지별 평균으로 바꾸거나 큰 이미지 하나를 빼면 순위가 뒤집힌다. 소스 트리와 빌드 산출물에서 재현율은 0.287, 0.472, 0.711 이다. 어떤 도구도 JavaScript 빌드에 묶인 의존성, 정적 링크했거나 복사해 포함한 C 코드, Python wheel 안에 들어 있는 네이티브 라이브러리를 찾지 못한다. cdxgen 은 이미지에 프로젝트의 Java 툴체인이 없으면 경고 없이 빈 Gradle SBOM 을 내고, Maven Central 이 요청 수를 제한하면 Java 재현율이 경고 없이 떨어진다. 취약점은 DB 를 동결한 Grype 와 Trivy 에 넣어 보면 각 스캐너가 같은 업체 SBOM 에서는 기준 CVE 의 약 99% 를 찾지만 다른 업체 SBOM 에서는 훨씬 적게 찾는다(Trivy SBOM 을 넣은 Grype 43%).

우리와의 비교: 지금까지 찾은 연구 가운데 방법이 우리와 가장 가깝다. 배포물 내용을 정답으로 삼고, 도구와 DB 를 고정하며, 원시 출력을 공개하고, 항목마다 한계를 적는다. 다만 생성 도구 3종을 한 번 잰 결과이고, 라이선스 전용 평가 항목과 도달성 평가 항목이 없으며, 소스 단계 정답은 배포되는 부분이 아니라 빌드 도구의 전체 해석 결과에 scope 를 적은 것이다. 툴체인이 없을 때 경고 없이 빈 결과를 내는 문제는 우리 gradle-toolchain25 fixture 가 재는 내용이고, 네트워크 상태에 따라 재현율이 바뀌는 문제는 우리가 `run-info.json` 에 실행 조건을 남기는 이유와 같다.

### How Dependency-Acquisition Mechanisms Shape SBOM Generation Quality in C/C++ (2026)

Franz Zehetleitner(세미나 논문). 저장소: <https://github.com/FranzZehetleitner/sbom-quality-benchmark>(마지막 커밋 2026-07-06, MIT).

작은 C++ 프로그램 하나가 zlib 를 쓰고, zlib 가 프로젝트에 들어오는 방식을 아홉 가지로 바꾼다. 없음(대조), lockfile 을 쓴 Conan, 시스템 패키지 관리자, git 서브모듈, CMake FetchContent, 소스 전체 복사, 일부 복사(15개 파일 중 6개), 미리 빌드한 공유 라이브러리, 미리 빌드한 정적 라이브러리다. 도구 6종을 0~5 단계(위치, 이름, 버전, 식별자, 루트와의 의존 관계)로 채점한다. Syft 와 Trivy 는 Conan 매니페스트가 있을 때만 높은 단계에 이르고 나머지 변형에서는 0 이나 1 이다. 소스 지문 비교 도구 CENTRIS 는 zlib 소스가 있으면 일부만 복사한 경우에도 이름을 찾고, 바이너리 도구는 이름만 찾으며, 시스템 패키지는 pkg-config 를 읽는 도구만 찾는다. 저자는 대부분의 방식에서 식별 정보가 디스크에 남아 있는데도 도구가 읽지 않는다고 결론짓는다.

우리와의 비교: 우리 cpp-conan fixture 는 첫 번째 방식만 다루고, 복사해 포함한 C 코드는 아직 로드맵 항목이다([roadmap-fixtures.md](roadmap-fixtures.md)). 의존성 하나를 고정하고 들어오는 방식만 바꾸는 설계는 우리가 쓰는 변수 하나 고정 원칙과 같아, 복사한 코드 fixture 를 만들 때 본보기로 삼을 만하다.

### 컨테이너 이미지 SBOM 생성 도구 시범 비교 (2026)

Rahul Raman 외(IIIT Bangalore). 저장소: <https://github.com/Rahul09123/SBOM-Generators-Compared>(마지막 커밋 2026-11-26, 라이선스 파일 없음).

sha256 해시로 고정한 이미지 7개에서 Syft 1.54.1, Trivy 0.75.0, cdxgen 13.0.0 을 한 번씩 실행하고, Debian 과 Alpine 패키지 DB, Python `dist-info`, JAR 안의 Maven 좌표로 만든 목록과 대조한다. 통제한 Python 이미지와 Java 이미지에서는 세 도구 모두 목록의 모든 컴포넌트를 찾았고, 기반 이미지에서 cdxgen 의 정밀도가 낮은 것은 바이너리 패키지 이름 옆에 Debian 소스 패키지 이름을 함께 내기 때문이다. 저자는 시범 측정이며 순위를 뒷받침하지 않는다고 밝힌다. 우리가 purl 정규화와 별칭으로 처리하는 이름 표기 문제를 같은 방식으로 보여 준다.

### C/C++ 바이너리 구성 분석 (IEEE Access 2024)

Yuqiao Ning, Yanan Zhang, Chao Ma, Zhen Guo, Longhai Yu, "Empirical Study of Software Composition Analysis Tools for C/C++ Binary Programs", IEEE Access 12, 2024, DOI [10.1109/ACCESS.2023.3341224](https://doi.org/10.1109/ACCESS.2023.3341224)(공개 접근).

상용 바이너리 분석 제품 3종과 학술 서비스 1종이 Debian, RPM, Conan 패키지에서 가져온 바이너리(라이브러리 1,190개, 파일 16,713개), 여러 라이브러리를 합치거나 소스를 고쳐 컴파일한 바이너리, 자동차 펌웨어에서 추출해 보안 전문가가 이름과 버전을 확인한 라이브러리에서 라이브러리를 식별한다. 이름 검출은 Debian 과 RPM 파일에서 꽤 정확하지만(정밀도 0.51~1.00, 재현율 0.83~1.00) 세 번째 출처(결과 표에는 NetBSD 로 적힘)에서는 크게 떨어지는데, 파일에 이름 정보가 적기 때문이다. 버전 검출은 이보다 낮고, 자동차 펌웨어 집합에서는 정확도가 45% 아래로 떨어진다. 데이터셋은 공개되지 않았다.

우리와의 비교: 바이너리 분석이 남아 있는 문자열과 파일 이름에 기대므로 보조 평가 항목으로 두는 우리 방침을 뒷받침한다. 우리 바이너리 fixture(binary-busybox, binary-go, firmware-busybox, firmware-openwrt)는 수가 적지만 공개되어 있고, binary-go 도 내장 메타데이터(Go 빌드 정보)에 기대는 같은 성질을 보여 준다.

### A Landscape Study of Open Source and Proprietary Tools for SBOM (2024)

Mehdi Mirakhorli, Derek Garcia 외(University of Hawaii at Manoa). <https://arxiv.org/abs/2402.11151>.

도구 84종을 쓰임새와 SBOM 유형으로 조사하고, 합성 Maven 프로젝트 하나에서 세 가지 상황으로 소규모 실험을 한다. 도구 버전은 적혀 있지 않고 사전 공개본에서 결과 그림이 빠져 있다. 정답과 표준 품질 지표가 없다는 점을 주요 공백으로 꼽는다. Maven 이 있을 때 cdxgen, Trivy, ORT 는 전이 의존성을 냈고 Syft 는 `pom.xml` 만 읽어 직접 의존성만 냈다. 이는 우리 java-maven 의 Syft 결과와 맞는다.

## SBOM 품질과 명세에 관한 연구

### A Large Scale Empirical Analysis on the Adherence Gap between Standards and Tools in SBOM (TOSEM 2026)

Chengjie Wang, Jingzheng Wu, Hao Lyu 외(중국과학원 소프트웨어연구소). DOI [10.1145/3788692](https://doi.org/10.1145/3788692). 사전 공개본: <https://arxiv.org/abs/2601.05622>. 공개 자료: <https://github.com/dw763j/SAP>, Zenodo [10.5281/zenodo.14998624](https://doi.org/10.5281/zenodo.14998624).

도구 6종이 저장소 3,287개에 대해 1년 간격의 두 단계(2024년 10월, 2025년 10월)에 걸쳐 SBOM 55,444개를 만들었고, 단계마다 도구 버전을 새로 썼다. 명세와 NTIA 최소 요소 대비 필드 존재, 도구 간 일치도, 같은 도구의 두 버전 간 일치도, 그리고 Python 저장소 100개(패키지 660개)에서의 정확도를 잰다. 이 정확도 정답은 선언된 의존성과 import 를 합친 것이고 저자 2명이 점검했다. 도구 간 패키지 일치도는 평균 약 8~13% 로 낮고, 같은 도구의 두 버전도 패키지의 절반 정도만 일치하며, 라이선스 정확도는 모든 도구가 23% 미만이다. 명세의 필수 필드는 모든 도구가 채운다. 도구는 각 문서가 권장하는 옵션으로 실행했다.

우리와의 비교: 도구 버전 사이의 변화는 회차마다 버전을 고정하는 근거가 되고, 동시에 우리 결과가 `tools.lock` 에 적힌 버전에 대한 것이지 도구의 변하지 않는 성질이 아니라는 뜻이기도 하다. 이 연구의 정답은 빌드에 들어가지 않는 선언 의존성도 포함하며, 우리 정답은 이를 뺀다. 우리 라이선스 평가 항목의 일치율은 훨씬 높은데(리더보드의 라이선스 열 참조), 주로 도구가 찾은 컴포넌트에 한해 라이선스를 채점하고 fixture 의 라이선스 메타데이터를 큐레이션했기 때문이다. 두 수치는 직접 비교할 수 없다.

### Mind the Gap: How SBOM Specification Ambiguities Lead to Divergent SBOMs (사전 공개 2026)

Alan Prado, Olivier Zendra, Olivier Barais, Philippe Boinot. <https://arxiv.org/abs/2609.19920>.

Software Heritage 식별자(SWHID)로 상태를 고정한 JavaScript 프로젝트 2,050개와 Rust 프로젝트 1,276개에서 Syft 1.38.2, Trivy 0.68.2, cdxgen 12.0.0 을 비교한다. 기준은 모든 종류의 의존성을 포함해 새로 만든 lockfile 이고, 각 차이를 표기 차이, 설계상 선택, 도구 오류로 분류한다. cdxgen 은 두 생태계에서 lockfile 항목을 거의 다 담고, Syft 는 JavaScript 에서 약 43%, Rust 에서 100%, Trivy 는 30~33% 와 83~84% 를 담는다. 매니페스트만 있으면 Syft 와 Trivy 는 경고 없이 빈 SBOM 을 낸다. Syft 는 npm 의 개발 의존성은 빼지만 Yarn 과 pnpm 에서는 넣는다. 저자들은 개발, 테스트, 빌드 의존성을 오탐으로 세는 것을 명시적으로 반대하며, 개발용 SBOM 과 배포용 SBOM 은 서로 다른 문서라고 본다.

우리와의 비교: lockfile 이 없을 때의 빈 결과는 우리 npm-nolock 결과와 같다(Syft, Trivy 재현율 0, cdxgen 재현율 1). scope 에서는 우리와 반대 입장이다. 우리는 배포용 SBOM 을 재는 벤치마크이고, 배포되지 않는 의존성에 CycloneDX `scope: excluded` 를 붙인 도구는 감점하지 않는다([methodology.ko.md](methodology.ko.md)). SBOM 파일을 고치지 않고 정규화 단계를 모두 기록하는 방식은 원시 출력을 공개하는 우리 방식과 가깝다.

## 취약점 보고에 관한 연구

### A Comparative Study of Vulnerability Reporting by Software Composition Analysis Tools (ESEM 2021)

Nasif Imtiaz, Seaver Thorn, Laurie Williams. ESEM 2021, DOI [10.1145/3475716.3475769](https://doi.org/10.1145/3475716.3475769). 사전 공개본: <https://arxiv.org/abs/2108.12078>.

SCA 도구 9종으로 애플리케이션 하나(OpenMRS, Maven 과 npm 프로젝트가 든 저장소 44개)를 스캔한다. 상용 도구는 라이선스 조건 때문에 이름을 가렸다. 정답은 없고, 정답에 필요한 것(실제로 쓰이는 의존성, 정확한 취약점 데이터, 악용 가능성)을 저자들이 정리했다. 보고된 취약 의존성 수는 Maven 에서 17~332개, npm 에서 32~239개로 갈리며, OWASP Dependency-Check 가 가장 많이 보고했다. 원인으로 취약점 DB 와 영향 버전 범위의 차이, 하나의 CVE 를 관련 패키지 여럿에 퍼뜨리는 CPE 기반 매칭, 거부되거나 이의가 제기된 CVE, CVE 가 아닌 식별자를 든다. DB 를 비교할 수 있도록 모든 도구를 같은 달에 실행했다. Eclipse Steady 의 도달성 분석으로는 경고 대부분이 실행되지 않는 코드에 관한 것이었다.

우리와의 비교: 모든 취약점 DB 를 같은 날짜로 동결하는 것과 식별자 별칭을 인정하는 것, 두 가지 선택을 이 논문이 뒷받침한다. "완전한" CVE 목록이 쓰는 DB 에 따라 달라진다는 경고도 있는데, 그래서 우리의 완전한 목록은 스냅샷 날짜에 묶여 있고 회차마다 다시 확인한다. 우리 Dependency-Check 결과는 논문과 다르다. CVE 목록이 완전한 fixture 대부분에서 오탐이 없었지만 일부(npm-vuln-transitive, maven-patched-fork)에는 있었고, 재현율은 고르지 않다(예: py-vuln-pinned 와 lockfile 없는 Gradle, npm fixture 에서 0 이며, 이 둘에서는 빌드가 해석하는 컴포넌트도 놓친다). 두 결과 사이에는 5년의 도구와 DB 변화가 있다.

### The Impact of SBOM Generators on Vulnerability Assessment in Python (ACNS 2025)

Giacomo Benedetti, Serena Cofano, Alessandro Brighente, Mauro Conti. ACNS 2025, DOI [10.1007/978-3-031-95764-2_19](https://doi.org/10.1007/978-3-031-95764-2_19). 사전 공개본: <https://arxiv.org/abs/2409.06390>.

PyPI 패키지 1,000개(빌드 백엔드 비율에 맞춰 표본 추출)에 대한 생성 도구 5종의 SBOM 을 Grype 에 넣고, 같은 시점에 전체 설치의 `pip freeze` 를 pip-audit 으로 점검한 정답과 비교한다. 기존 생성 도구는 모두 평균 정밀도와 재현율이 낮고(cdxgen 17% 와 21%, Syft 12% 와 16%, Trivy 12% 와 14%), 주 원인은 SBOM 에 오른 의존성의 평균 75% 가 실제로 설치되지 않는다는 점이다. 저자들이 제안한 pip 확장은 두 지표 모두 약 81% 다. 사전 공개본에는 도구 버전이 없고, 저자들이 자기 제안을 다른 도구와 함께 평가한다.

우리와의 비교: 설치되지 않는 의존성을 오탐으로 보는 원칙은 우리와 같다. 논문은 optional extras 까지 설치하므로 정답이 배포물보다 넓다. 논문은 스캐너 하나를 고정해 생성 도구를 재고, 우리는 취약점 도구를 각각 채점하면서 어떤 도구가 같은 DB 를 쓰는지 기록한다([methodology.ko.md](methodology.ko.md)).

### A Reality Check on SBOM-based Vulnerability Management (CODASPY 2026)

Li Zhou, Marc Dacier, Charalambos Konstantinou. DOI [10.1145/3800506.3803490](https://doi.org/10.1145/3800506.3803490). 사전 공개본: <https://arxiv.org/abs/2511.20313>. 코드: <https://github.com/damaoooo/validation>.

lockfile 이 있는 Python, Rust, Ruby, PHP 저장소 2,414개에서 Syft 와 Trivy 는 lockfile 항목을 모두 담은 같은 컴포넌트 목록(Jaccard 1.0)을 낸다. 이어서 Grype 와 Trivy 가 각각 약 5,600건의 취약점을 보고했다. 저장소 16개를 수작업 검토한 결과 보고된 113건 중 9건만 확인되어 오탐률이 92% 였는데, 여기서 "참"은 취약 함수에 도달할 수 있어야 한다는 뜻이다. 함수 단위 호출 분석으로 오탐의 62% 가 걸러졌다. 논문은 입력에 항상 lockfile 을 써야 하고, lockfile 없이 한 연구는 도구가 아니라 모호한 입력을 재는 것이라고 주장한다. 취약점 DB 는 고정하지 않았다.

우리와의 비교: lockfile 이 있을 때의 수렴은 우리 node-lock, gradle-lock 결과와 같고, 그래서 우리 컴포넌트 fixture 는 lockfile 없는 입력에 집중한다. 그 fixture 의 목적에 대해서는 의견이 다르다. 실제 프로젝트 상당수(Maven, lock 모드를 쓰지 않는 Gradle, 빌드 전의 Go, Python requirements 파일)는 완전한 lockfile 이 없고, 그 경우를 도구가 어떻게 처리하는지가 사용자가 실제로 받는 결과다. 논문의 92% 는 도달할 수 없는 취약점을 거짓으로 센 값이다. 우리 취약점 평가 항목은 배포된 버전에 적용되는 CVE 를 모두 참으로 세고 도달성은 별도 평가 항목으로 다루므로, CVE 목록이 완전한 fixture 의 우리 정밀도(리더보드 참조)는 다른 질문에 대한 답이다.

### Identifying Challenges for OSS Vulnerability Scanners: A Study and Test Suite (IEEE TSE 2021, Achilles)

Andreas Dann, Henrik Plate, Ben Hermann, Serena Elisa Ponta, Eric Bodden. IEEE Transactions on Software Engineering, DOI [10.1109/TSE.2021.3101739](https://doi.org/10.1109/TSE.2021.3101739). 사전 공개본: <https://sse.cs.tu-dortmund.de/storages/sse-cs/r/Publications/Preprints/dphpb21-tse-achilles.pdf>(<https://www.bodden.de/pubs/dph+21identifying.pdf> 의 사본은 같은 게재 승인본이다). 시험 사례: <https://github.com/secure-software-engineering/achilles-benchmark-depscanners>(커밋 78b391f, 2025-07-09 기준으로 읽음, LGPL-3.0).

한 대형 소프트웨어 회사의 Java 프로젝트 7,024개의 의존성 목록에서 출발한다. 가장 많이 쓰는 라이브러리 20개의 관찰된 버전 723개에 대해, 매칭 방식과 DB 가 다른 스캐너 3종(코드를 대조하는 Eclipse Steady, 이름을 NVD 와 대조하는 Dependency-Check, 상용 스캐너 1종)이 (아티팩트, CVE) 보고 2,505건을 냈다. 보고마다 단계별 절차로 판정했다. 수정 커밋을 찾아 취약 바이트코드를 JAR 과 대조하고(SootDiff), 커밋이 없으면 연결된 이슈를 읽고, 그것도 없으면 NVD CPE 를 대조한다. 859건(34%)이 참, 1,646건이 거짓이었다. 이어서 저자들은 수정된 의존성 네 종류를 관찰했다. 버전을 바꿔 다시 컴파일한 포크(patched), 여러 라이브러리를 새 식별자의 JAR 하나로 합친 uber JAR, `pom.xml` 과 매니페스트를 지운 uber JAR, 클래스의 패키지 이름을 바꾼(relocation, 재패키징) uber JAR 이다. Maven Central 에서 추적한 취약 클래스 254개 가운데 87% 가 다른 아티팩트에 다시 묶인 형태로, 56% 가 다시 컴파일된 형태로 있었고, 재패키징된 사본은 클래스 17개에서 찾았다. 아티팩트 7개와 CVE 15개로 수정 유형마다 프로젝트를 하나씩 만들어 스캐너 6종을 채점했다. 수정하지 않은 JAR 에서 F1 은 0.50(Dependency-Check, 정밀도 0.34)부터 1.00(정답 구축에 쓰인 Eclipse Steady)까지이고, GitHub Security Alerts 와 상용 스캐너 2종은 uber JAR 에서 아무것도 찾지 못하며, 재패키징된 클래스에서 무엇이라도 보고한 것은 Dependency-Check 와 상용 스캐너 1종뿐이다. 저자들은 정답을 만드는 데 쓴 스캐너를 평가에도 썼다는 점과, 세 스캐너가 모두 놓친 보고는 정답에 들어갈 수 없다는 점을 밝힌다.

저장소에는 (아티팩트, CVE) 하나에 JSON 파일 하나가 있고, `vulnerable` 판정, 날짜, 알려진 경우 취약 클래스 파일과 수정 커밋이 적혀 있다. JavaFX 생성기는 고른 사례로 Maven 프로젝트와 `truth.json` 을 만들고 수정 방식을 고를 수 있다(식별자 유지, 변경, 무작위. 메타데이터 유지, 제거. JAR 분리, uber JAR 하나. 클래스 원본, 재컴파일, 재패키징. 취약 클래스 제거 선택). 논문의 사례 연구 프로젝트 5개와 그 JAR 도 들어 있다. 현재 커밋 기준으로 라이브러리 70개의 아티팩트 버전 535개에 대한 사례 2,612건, 식별자 301개(16개는 CVE 가 아님)가 있다. 2,486건의 판정 날짜가 2018년이고, 2025년 7월에 사례 52건을 더하고 판정 9건을 고쳤다.

우리와의 비교: Achilles 는 우리 취약점 평가 항목보다 훨씬 크고(판정한 보고 수천 건 대 우리 적용 CVE 수십 개), 우리 fixture 에는 없는 수정 유형을 다룬다. 다른 점은 세 가지다. 판정 단위가 (아티팩트, CVE) 보고라서 한 fixture 의 CVE 목록은 2018년 스캐너 3종 결과의 합집합만큼만 완전하고, 이는 우리 `vulnComplete` 가 아니라 재현율만 보는 fixture 에 해당한다. 참과 거짓을 JAR 에 취약 코드가 있는지로 정하는데, 우리는 동결한 스냅샷에서 권고가 정한 패키지와 버전 범위로 정한다. 둘은 대부분 같지만 권고가 프레임워크 전체를 지목하거나 수정이 여러 모듈에 걸친 경우에 갈린다. 또 생성된 프로젝트가 모든 의존성을 직접 선언하므로 의존성 해석이 아니라 매칭을 잰다. 자세한 검토와 여기서 나온 fixture 제안은 [roadmap-fixtures.md](roadmap-fixtures.md)에 있다.

### Bytecode-centric Detection of Known-to-be-vulnerable Dependencies in Java Projects (사전 공개 2025)

Stefan Schott, Serena Elisa Ponta, Wolfram Fischer, Jonas Klauke, Eric Bodden. <https://arxiv.org/abs/2510.19393>. 도구: <https://github.com/stschott/jaralyzer>.

수정 커밋이 바꾼 파일만 컴파일해 바이트코드를 대조하는 스캐너를 제안하고, Achilles 생성기로 평가한다. 아티팩트 56개를 넣은 Maven 프로젝트 5개(수정 없음과 네 수정 유형)다. 원 사례 연구의 Achilles 정답에서 오류를 찾았기 때문에(영향받지 않는 httpclient 버전에 CVE 하나를 붙였고, spring-webmvc 에 CVE 하나가 빠졌다) 그 정답을 쓰지 않고 도구마다 일대일로 비교한다. 수정하지 않은 프로젝트에서 두 도구가 함께 보고한 CVE 가운데 수정한 프로젝트에서도 계속 보고하는 수를 센다. GitHub Dependabot, OSV-Scanner, 상용 스캐너는 uber JAR 에서 하나도 보고하지 않고, 재패키징된 클래스에서 무엇이라도 보고하는 다른 도구는 Dependency-Check 뿐이다. 저자들의 도구는 앞의 세 유형에서 함께 보고한 CVE 를 모두 유지하고 재패키징에서 최대 6% 를 놓친다. 자기 제안을 평가한 연구다.

우리와의 비교: 두 가지를 가져올 수 있다. 한 번 만들고 다시 도출하지 않은 정답에는 오류가 남으며, 이는 회차마다 재도출하고 독립 검토하는 우리 절차를 뒷받침한다. 또 완전한 CVE 목록이 없을 때는 수정하지 않은 입력에서 낸 보고 가운데 수정한 입력에서도 계속 내는 비율이 완전한 정답 없이도 쓸 수 있는 공정한 견고성 척도다.

### Hidden Dependencies and Component Variants in SBOM-Based Software Composition Analysis (사전 공개 2026)

Shawn Rasheed, Max McPhee, Lisa Patterson, Stephen MacDonell, Jens Dietrich. <https://arxiv.org/abs/2604.21278>. 벤치마크: <https://github.com/ssc-fort/sbom-vex-benchmarks>.

작은 연구 두 개다. 첫째, 애플리케이션 4개가 취약한 log4j-core 에 의존하는 라이브러리에 의존한다. 세 애플리케이션은 log4j 를 선언하지 않고 직접 호출하고(정적 참조, 인터페이스, 리플렉션), 하나는 쓰지 않는다. 라이브러리가 영향받지 않는다는 VEX 문서를 주면 Grype 와 CVE-Bin-Tool 은 이를 적용하지 않고(쓰지 않는 경우도 계속 보고), Trivy 는 모든 애플리케이션에 적용한다(쓰는 세 경우도 지운다). 둘째, 이름을 바꾼 log4j-api 사본을 변형 메타데이터(CycloneDX `pedigree.variants`, SPDX `hasVariant`)가 있는 SBOM 과 없는 SBOM 으로 기술한다. CycloneDX 파일 둘에서는 어떤 도구도 취약점을 보고하지 않고, 세 도구가 변형 메타데이터가 있는 SPDX 파일에서만 보고한다.

우리와의 비교: 우리 도달성 fixture 는 Go 이고 스캐너에 넘긴 VEX 문서가 아니라 빌드 결과와 심볼 표로 판정한다. 사본 사례는 Achilles 의 재패키징 문제를 SBOM 수준에서 본 것이다. 우리 정답은 고친 사본을 원래 식별자로 적지만(app-bookstack 의 Lexical 사본), 도구가 변형 메타데이터를 쓰는지는 재지 않는다.

### Understanding Similarities and Differences between Software Composition Analysis Tools (IEEE S&P 매거진 2024)

Pranet Sharma, Zhenpeng Shi, Şevval Şimşek, David Starobinski, David Sastre Medina. IEEE Security & Privacy, DOI [10.1109/MSEC.2024.3410957](https://doi.org/10.1109/MSEC.2024.3410957). 저자 사본: <https://people.bu.edu/staro/Vulnerability-Scanner-Survey.pdf>.

무료로 쓸 수 있는 SCA 도구 5종(OSV-Scanner, Dependency-Check, GitHub Dependabot, 상용 도구 2종의 무료판, 버전 없음)으로 Maven 프로젝트 5개를 스캔하고 연동 방식, DB, 자동 수정, 보고 형식, 보고 취약점을 비교한다. 정답은 없다. DB 를 공유하는 도구끼리는 결과가 비슷하지만 같지는 않고, test scope 의존성을 분석하는지가 도구마다 다르며(Dependabot 과 OSV-Scanner 는 테스트에서만 쓰는 H2 의 CVE 를 보고한다), 모든 도구가 전이 의존성의 CVE 하나를 놓친다.

우리와의 비교: scope 발견은 우리 maven-vuln-pinned fixture 가 test scope junit 의 CVE 를 오탐 함정으로 두어 재는 내용이다. 논문은 어느 보고가 맞는지 판정하지 않는다.

### A Ground-Truth-Based Evaluation of Vulnerability Detection Across Multiple Ecosystems (사전 공개 2026)

Peter Mandl, Paul Mandl, Martin Häusl, Maximilian Auch. <https://arxiv.org/abs/2604.21111>.

초록만 읽었다. 취약점을 패키지 버전에 대응시킨 OSV 기반 데이터셋으로 취약점 검출 시스템을 비교하고, 현재 OSV 데이터로 데이터셋을 다시 만드는 도구를 공개하며, 권고 범위, 식별자 해석, 버전 범위 해석에서 오는 체계적 차이를 보고한다. DB 에서 도출한 정답을 재구축 도구와 함께 공개하는 방식은 우리 스냅샷 절차와 가깝다.

### 컨테이너 이미지 스캐너

Javed 와 Toor([arXiv 2101.03844](https://arxiv.org/abs/2101.03844))는 Java 컨테이너 이미지 59개에서 Clair, Anchore, Microscanner 를 비교해 애플리케이션 패키지의 취약점을 놓친다는 결과를 냈다. 그 밖에 찾은 컨테이너 스캐너 비교는 검증된 정답 대비 정확도가 아니라 도구 간 일치도를 잰다.

## 공개 벤치마크 저장소

### SBOM-Generator-Benchmark

<https://github.com/noregressions/SBOM-Generator-Benchmark> (커밋 5ec3dc2, 2026-11-24 기준으로 읽음).

적대적 시험 사례 7개(생태계 5개)를 버전을 고정한 무료 생성 도구 14종으로 세 단계(소스, 빌드 산출물, 컨테이너 이미지)에서 스캔한다. 정답은 빌드 산출물에서 손으로 작성하고, 사례마다 무엇이 배포되는지 확인하는 스크립트가 있다. 컴포넌트를 배포됨, 배포되지 않음, 숨겨짐(예: shaded jar, 링크되지 않은 Go 모듈)으로 나눈다. 내용 정확성과 형식 준수(sbomqs 로 측정)를 따로 보고하고, 취약점은 빌드 날짜를 기록한 Grype DB 에서 컴포넌트를 조회한다. 테스트와 개발 컴포넌트는 scope 표시가 없을 때만 감점한다. 작성자는 측정 대상 도구 하나를 개발하며 README 에 이를 밝혔다. 배포 컴포넌트 40개인 Java 사례의 소스 단계에서 Trivy 는 38개, Syft 는 9개를 찾고, Go 사례의 소스 단계에서는 Syft 와 Trivy 가 링크되지 않은 모듈을 낸다.

우리와의 비교: 방법이 우리와 가장 가까운 공개 프로젝트다(빌드 산출물 기준 정답, 도구 고정, 운영자 이해관계 공개). 같은 종류의 입력에서 발견도 일치한다. Maven 소스에서 Syft 의 재현율이 낮고(우리 java-maven 에서 0.31), 링크되지 않는 Go 모듈을 낸다(우리 go-mod 의 Windows 전용 mousetrap 모듈을 Syft, Trivy, osv-scanner, osv-scalibr, ORT 가 낸다). scope 표시도 우리가 `scope: excluded` 를 다루는 방식과 같다. 규모가 작고(사례 7개), 라이선스와 도달성 평가 항목, 저장소 라이선스 파일이 없으며, 갱신 주기를 밝히지 않았다.

### Achilles

Achilles 시험 사례는 위 논문 항목에서 설명했다. 공개 저장소 가운데 SCA 도구용으로 판정한 사례가 가장 많고(2,612건), 관리는 드문드문 이어진다(2025년 7월에 판정을 고치고 사례를 더했고, 자동 의존성 갱신 요청은 열린 채로 남아 있다). 리더보드가 아니라 시험 사례와 생성기이고, 논문의 사례 연구 말고는 도구 결과를 내지 않는다.

### SBOM benchmark corpus(Pirikara)

<https://github.com/Pirikara/sbom-benchmark>(2026-12-01 생성, 마지막 커밋 2026-12-08, MIT).

실행 스크립트, 점수, 순위 없이 사례만 담은 모음이다. 플랫폼과 sha256 해시로 고정한 공개 컨테이너 이미지 7개와 각 이미지의 패키지 관리자로 관찰한 패키지 목록, 그리고 41개 입력 형식(대부분 생태계의 lockfile 과 매니페스트, 아티팩트 메타데이터)에 대해 손으로 쓴 작은 메타데이터 사례 629개가 있다. 사례마다 입력 해시, 이름을 붙인 범위 안의 기대 패키지와 scope, 근거, 적용할 수 있는 지표를 적는다. 이미지 사례는 재현율만, 손으로 쓴 사례만 정밀도를 허용한다. 범위를 정한 모델 15개가 몇 가지 요인의 모든 조합을 열거한다(예: Maven 72개, Go 72개). 관리자는 SBOM 생성 도구를 개발하며 그 출력을 정답으로 쓰지 않는다고 밝힌다.

우리와의 비교: 사례마다 적용할 수 있는 지표를 밝히는 규칙은 우리 `componentsComplete`, `vulnComplete` 표시와 비슷하다. 손으로 쓴 사례는 형식 해석을 따로 재는 것이고, 우리 fixture 는 빌드할 수 있는 프로젝트이며 정답은 배포 결과다. 라이선스와 취약점 평가 항목이 없고 결과도 없다.

### 임베디드와 펌웨어 저장소

- <https://github.com/carloskcheung/embedded-sca-benchmark>(마지막 커밋 2026-10-30, 라이선스 파일 없음): 실제 제품처럼 꾸민 임베디드 저장소 하나(FreeRTOS 펌웨어, Zephyr 펌웨어, Yocto 이미지, C 데몬)에 컴포넌트 21개를 심고, 들어온 방식(전체, 일부, 수정, 이름을 바꾼 복사본, west 매니페스트, Yocto 레시피, 패치가 붙은 레시피, 펌웨어 바이너리)을 적었다. 스크립트는 CycloneDX 나 SPDX 파일에서 찾은 컴포넌트, 버전, 라이선스를 채점하며 재현율만 본다. 상용 스캐너 하나를 시험하려고 만들었고, Yocto 자체 SPDX 출력의 점수(Yocto 컴포넌트 9개와 버전 모두 맞음, 라이선스 4개는 Yocto 표기로 남음)를 함께 둔다.
- <https://github.com/cres-intelligence/firmware-sbom-benchmark>(마지막 커밋 2026-10-14, Apache-2.0): 재현 가능하게 빌드한 펌웨어 사례 5개(Cortex-M3 와 RISC-V 의 FreeRTOS-Plus-TCP, Mbed TLS, GNU ld 와 LLD)이고, 정답은 링크 맵에서 읽은, 링커가 남긴 것이다. 예를 들어 Mbed TLS 아카이브 멤버 86개 가운데 3개만 이미지에 들어간다. 채점기는 여덟 가지 항목을 다루며 정답이 확립되지 않은 항목은 채점하지 않는다. 펌웨어 SBOM 도구를 파는 회사가 관리하고, 다른 도구의 결과는 내지 않는다. 디버그 섹션을 배포 바이트로 셌던 오류를 고친 기록을 남겼다.
- <https://github.com/moonkick64/SCA-Benchmark-Dataset>(마지막 커밋 2026-03-14, 스크립트는 Apache-2.0): C/C++ 라이브러리 30개(각 한 버전)를 소스 묶음에서 컴파일해 ELF 파일 하나에 정적 링크한다. 대상(x86_64, arm64, arm32), 최적화 수준, 디버그 정보 여부를 고를 수 있다. 정답은 `libraries.json` 의 라이브러리 목록이고, 도구 결과와 채점 코드는 없다.

우리와의 비교: 세 저장소 모두 소스 트리가 아니라 링크 결과를 정답으로 본다는 점에서 우리와 같다(펌웨어 모음은 오브젝트 파일 단위로 적용하고, 우리 Go 와 Rust fixture 는 모듈과 크레이트 단위로 적용한다). 우리 펌웨어 fixture 는 Linux 배포판 이미지이고, 마이크로컨트롤러 펌웨어, Yocto 빌드, 여러 라이브러리를 정적 링크한 C 바이너리는 없다.

### 취약점 스캐너 저장소

- <https://github.com/osty-dev/sca-scanner-benchmark>(2026-12-06 생성, Apache-2.0): Trivy 0.77.0, Grype 0.122.1, OSV-Scanner 2.7.1(과 관리자 자신의 도구)로 배포판 이미지 4개를 세 번씩 스캔하고, 모든 보고를 Debian, Ubuntu, Alpine 보안 추적 자료와 대조한다. DB 날짜를 기록하고 원시 출력을 커밋했다. 오픈소스 스캐너 3종에서 백포트 오탐은 없었다고 보고한다. 측정 대상 도구 2종을 개발하는 회사가 관리한다.
- <https://github.com/maksimrin8-design/sca-analyze>(2026-11, 라이선스 파일 없음): 커밋으로 고정한 GitHub 프로젝트 30개에서 OSV-Scanner 와 Grype 를 실행하는 워크플로다. 확인을 마친 정답은 아직 1건이고, 모르는 보고는 오탐으로 세지 않는다.
- <https://github.com/ssc-fort/sbom-vex-benchmarks> 는 위 Rasheed 외의 벤치마크다.

우리와의 비교: 첫 저장소는 이미지 취약점을 배포판 보안 추적 자료와 대조하며, 이는 우리 image-debian-backport 정답을 만든 방식과 같다. 두 저장소 모두 여러 도구의 DB 를 같은 날짜로 동결하지는 않는다.

### 그 밖의 저장소

DSN 2024 논문의 공개 자료(<https://github.com/DeepBitsTechnology/sbom-benchmark>)에는 시험 매니페스트와 소규모 정답이 있지만 리더보드는 없다. 도구 9종을 fixture 36개에서 비교한 보고서([gist](https://gist.github.com/mlieberman85/cb0ed7b600efb211dce0633e2c392626))는 도구 하나를 평가하려고 작성됐고, 정답을 어떻게 도출했는지 설명하지 않는다. <https://github.com/interlynk-io/sbombenchmark.dev>(마지막 커밋 2023-03-28, Apache-2.0)에는 생성한 SBOM 을 문서 품질로 채점한 모음을 설명하는 README 만 있고 정답이 없으며, 웹 주소는 지금 상용 SBOM 준수 점검 서비스로 연결된다. <https://github.com/JamesKlouda/python-ros-sbom-benchmarks>(2025)는 Python 프로젝트 몇 개의 기준 SBOM 을 설치된 메타데이터로 만든다. `ci-jy/sbom-truth-check` 와 `hiroaki-fujinuma-ph/sca-benchmark-for-dependabot` 은 읽지 못했다. 2026-12-14 기준 둘 다 404 를 돌려준다(계정은 있고 저장소는 비공개이거나 삭제됐다).

## SBOM 문서 품질 점검 도구

도구의 정확성이 아니라 SBOM 문서를 채점하는 오픈소스 도구가 여럿 있다. [sbomqs](https://github.com/interlynk-io/sbomqs)(0~10점과 준수 프로필), [sbom-scorecard](https://github.com/eBay/sbom-scorecard), SPDX [ntia-conformance-checker](https://github.com/spdx/ntia-conformance-checker)다. 우리 SBOM 품질 표처럼 이 도구들도 필드가 있는지를 볼 뿐 값이 맞는지는 보지 않는다. Wang 외와 Prado 외가 모두 이 한계를 지적하며, 우리 품질 표를 종합 점수에 넣지 않는 이유도 같다.

## 라이선스 검출

- ScanCode 는 라이선스 검출용 데이터 기반 시험 자료를 대량으로 유지한다(<https://github.com/aboutcode-org/scancode-toolkit/tree/develop/tests/licensedcode/data>). 도구 하나의 회귀 시험이지 도구 간 비교는 아니다.
- Wolter, Barcomb, Riehle, Harutyunyan 의 "Open Source License Inconsistencies on GitHub"(2022, <https://oss.cs.fau.de/wp-content/uploads/2022/10/wolter-2022-open.pdf>)는 저장소 250개와 파일 500개를 수작업(검토자 1명)으로 확인했고, 소스 파일 안의 라이선스에 대해 FOSSology 의 Nomos 스캐너가 정밀도 0.83, 재현율 0.77, ScanCode 가 0.75 와 0.79 라고 보고한다. GPL 의 "only" 와 "or later" 차이를 오류로 세므로 우리의 라이선스 패밀리 일치보다 엄격하다.
- Software Heritage License Dataset([arXiv 2308.11258](https://arxiv.org/abs/2308.11258))은 라이선스 파일 690만 개에 ScanCode 로 표시를 달고 수작업 확인한 부분집합을 포함해, 라이선스 텍스트 정답의 출처로 쓸 수 있다.
- ClearlyDefined(<https://clearlydefined.io>)는 스캐너 출력에 사람이 pull request 로 하는 큐레이션을 더한다. 보조 근거로 쓸 만하지만 데이터 일부가 우리가 재는 도구에서 나온다.

라이선스 스캐너를 공통 정답으로 비교하는, 유지되는 공개 벤치마크는 찾지 못했다.

## 도달성

- Ponta, Plate, Sabetta 는 Java 와 Python 의존성에 대한 코드 수준 검출과 도달성 분석을 설명했고(Empirical Software Engineering 25, 2020, DOI [10.1007/s10664-020-09830-x](https://doi.org/10.1007/s10664-020-09830-x)), [Eclipse Steady](https://github.com/eclipse/steady) 로 구현했다. 수작업으로 큐레이션한 취약점 수정 데이터셋(MSR 2019, <https://arxiv.org/abs/1902.02595>, 데이터 <https://github.com/SAP/project-kb>)은 취약점 624건을 수정 커밋에 대응시키며, 여기서 취약 함수를 도출할 수 있다.
- Mir, Keshani, Proksch(SANER 2023, <https://arxiv.org/abs/2301.07972>)는 Maven 패키지의 호출 그래프를 만들어, 취약 패키지에 전이적으로 의존하는 프로젝트 중 약 1% 만 취약 코드를 호출한다고 보고한다. 도구가 아니라 생태계를 잰 연구다.
- Go 취약점 문서(<https://go.dev/security/vuln>)는 govulncheck 의 호출 분석을 설명하며 과대 근사할 수 있다고 적는다.
- 호출 그래프 건전성 연구는 정적 호출 그래프를 동적 실행 기록으로 검증한다(예: Jelly 분석기, <https://github.com/cs-au-dk/jelly>).

상용 업체들이 자사 도달성 기능을 설명하는 자료는 있지만, 독립적인 정답을 갖춘 다중 도구 도달성 벤치마크는 찾지 못했다. 우리 도달성 평가 항목은 Go 에 한정되며, 빌드 결과(링크된 패키지와 실행 파일 심볼 표)와 OSV 의 함수 목록을 정답으로 쓴다.

## 인접 분야의 벤치마크 규칙

- 정적, 동적 애플리케이션 보안 시험용 [OWASP Benchmark](https://owasp.org/www-project-benchmark/)는 참과 거짓이 알려진 시험 사례를 두고, 범주마다 Youden 지수(참양성률에서 거짓양성률을 뺀 값)로 채점한 뒤 범주를 평균한다. 재현할 수 있는 결과만 인정한다.
- NIST [SATE](https://www.nist.gov/itl/ssd/software-quality-group/static-analysis-tool-exposition-sate)(Static Analysis Tool Exposition)는 가장 좋은 도구를 고르는 것이 목적이 아니라고 밝힌다. 도구별 상세 출력은 공개하지 않았고, 참가자는 이름이 알려지지 않은 채 철회할 수 있었으며, 시험 사례에 취약한 프로그램과 수정된 프로그램의 짝을 넣었다([SATE V 보고서](https://www.nist.gov/publications/sate-v-report-ten-years-static-analysis-tool-expositions)).
- [MLPerf 제출 규칙](https://github.com/mlcommons/policies/blob/master/submission_rules.adoc)은 기준 모델과 설정을 고정한 Closed 부문과 Open 부문을 나누고, 게시 전 정해진 검토 기간에 제출자끼리 서로의 결과를 검토하게 하며, 이의가 받아들여지면 게시 후에도 결과를 옮기거나 지운다.
- [SPEC 공정 사용 규칙](https://www.spec.org/products/fairuse/)은 결과를 비교해 게시할 때 출처와 날짜를 밝히고, 추정치를 표시하며, 벤치마크 주요 버전이 다른 결과끼리 비교하지 않도록 한다.
- van der Kouwe 외의 "SoK: Benchmarking Flaws in Systems Security"(EuroS&P 2019, <https://www.vusec.net/projects/benchmarking-crimes/>)와 [SIGPLAN 실증 평가 점검표](https://www.sigplan.org/Resources/EmpiricalEvaluation/)는 선택적인 벤치마크, 부적절한 비교 기준, 분산 미보고 같은 흔한 결함을 정리한다.
- SWE-bench Verified(<https://openai.com/index/introducing-swe-bench-verified/>)는 표본마다 검토자 3명이 확인하고 검토 결과를 공개했다. LiveCodeBench(<https://livecodebench.github.io>)는 문제마다 공개 날짜를 달아, 모델의 학습 데이터 이후에 공개된 문제로만 채점한다(시간 기준의 비공개 검증).

## 우리 설계가 같은 점과 다른 점

정답. 대부분의 연구는 패키지 관리자나 빌드 도구의 결과(`mvn dependency:tree`, `npm list`, `pip install`, lockfile)를 기준으로 삼고, 여러 연구가 선언했지만 설치되지 않는 의존성은 오탐이라는 원칙을 지지한다(Yu 외, Benedetti 외, Reichmann 외, SBOM-Generator-Benchmark). 우리 정답은 한 단계 더 나아가 빌드 산출물에 실제로 남는 것을 쓴다(예: 실행 파일에 코드가 남는 Go 모듈). Agarwal 외, SBOM-Generator-Benchmark, 펌웨어 모음도 같은 기준을 쓰며, 펌웨어 모음은 링커가 남긴 오브젝트 파일까지 내려간다. Achilles 는 JAR 에 취약 코드가 있는지로 참을 정하는데, 같은 생각을 코드 수준에서 적용한 것이다. scope 는 연구마다 다르다. Balliu 외와 Wu 외는 test 의존성을 넣고, Benedetti 외는 optional extras 를 넣으며, Prado 외는 개발 의존성을 오류로 세는 것을 반대한다. 우리 선택은 배포용 SBOM 을 잰다는 목적에서 나오며, `scope: excluded` 를 명시한 도구는 감점하지 않는다.

lockfile. Zhou 외와 Prado 외는 도구가 수렴하는 lockfile 입력으로 잰다. 우리는 컴포넌트를 고정해야 하는 곳(라이선스, 취약점 평가 항목)에는 lockfile 을 쓰고, 도구가 갈리는 컴포넌트 검출을 잴 때는 lockfile 을 뺀다.

표본 규모. 학술 연구는 저장소 수백~수천 개를 쓰지만 대부분은 검증된 정답이 없고, 검증된 정답을 쓰는 연구는 우리처럼 수십 개 프로젝트나 합성 사례를 쓴다. 해당 분야에서 우리보다 분명히 큰 집합이 둘 있다. Achilles 는 Java 에 대해 판정한 (아티팩트, CVE) 사례 2,612건을 갖고, Agarwal 외는 이미지 34개를 포함한 대상 45개를 감사한 정답으로 채점한다. 실제 애플리케이션 fixture(Caddy, bat, BookStack, Saleor)는 검증된 표본을 키우는 단계이고, 리더보드의 부트스트랩 구간은 지금 fixture 집합으로 어디까지 판가름할 수 있는지를 보여 준다.

버전과 DB. Balliu 외, Wang 외, Prado 외, Agarwal 외, SBOM-Generator-Benchmark 는 도구 버전을 기록하고, Agarwal 외는 취약점 비교에서 Grype 와 Trivy 의 DB 도 동결한다. Imtiaz 외와 Benedetti 외는 DB 를 동결하는 대신 도구를 같은 시점에 실행하고, SBOM-Generator-Benchmark 는 DB 빌드 날짜를 기록한다. 여러 취약점 도구의 DB 를 같은 날 함께 동결하고 스냅샷마다 완전한 CVE 목록을 다시 확인하는 다른 연구는 찾지 못했다.

반복 측정. 같은 도구를 1년 뒤 다시 잰 연구는 Wang 외뿐이었다. 대부분의 연구와 저장소는 한 번 잰 결과다. 우리 회차는 새로 고정한 버전과 새 DB 스냅샷으로 측정을 반복한다.

중립성. 측정 대상과의 관계를 밝힌 자료(Balliu 외, SBOM-Generator-Benchmark), SBOM 업체 소속 저자가 쓴 자료(Yu 외), 자기 제안을 함께 평가한 자료(Benedetti 외)가 있다. 다른 분야의 벤치마크 프로그램은 우리에게 일부만 있는 절차를 둔다. 게시 전 검토 기간과 제출물의 상호 검토(MLPerf), 결과가 구매용 순위가 아니라는 명시(SATE)다. 우리 운영자의 이해관계와 적용 규칙은 [README.ko.md](../README.ko.md)에 있다.

수정된 의존성. Achilles, Schott 외, Rasheed 외, Zehetleitner 는 코드를 다시 묶거나, 재패키징하거나, 다시 컴파일하거나, 복사하거나, 이름을 바꾸면 도구가 컴포넌트와 취약점을 놓친다는 것을 보인다. 우리 fixture 가운데 이런 종류는 app-bookstack 의 복사한 JavaScript 와 R8 로 줄인 android-app 뿐이고, 제안은 [roadmap-fixtures.md](roadmap-fixtures.md)에 있다.

위 자료 가운데, 우리가 아는 한 버전을 매긴 회차로 다시 실행하면서 여러 생태계에 걸쳐 컴포넌트, 라이선스, 취약점 정확도를 리더보드로 게시하는 공개 SCA 벤치마크는 따로 찾지 못했다. 일부가 겹치는 프로젝트는 여럿 있다. Achilles 는 Java 취약점 검출에 대해 우리보다 훨씬 큰 판정 시험 사례지만 반복한 도구 결과를 내지 않고, Agarwal 외는 생성 도구 3종을 신중하게 감사해 한 번 잰 측정이며, SBOM-Generator-Benchmark 는 더 작은 범위에서 비슷한 일을 하고, Pirikara 모음과 펌웨어 모음은 도구 순위 없이 사례만 공개한다. 검색 엔진이나 GitHub 검색에 잡히지 않는 프로젝트는 놓쳤을 수 있다.

## 전문을 읽지 못한 자료

- Wu 외, TOSEM 2026: 출판사 페이지가 접근을 거부해 초록과 재현 자료만 읽었다.
- Mandl 외, 사전 공개 2026: 초록만 읽었다.
- `ci-jy/sbom-truth-check` 와 `hiroaki-fujinuma-ph/sca-benchmark-for-dependabot`: 둘 다 404 를 돌려준다(2026-12-14 에 다시 확인).
- Achilles: 출판사 사이트의 게재본은 열지 않았고, 사전 공개본과 저자 사이트의 게재 승인본을 읽었다. 논문에 도구 버전은 적혀 있지 않다.
- Ning 외, IEEE Access 2024: 전문을 읽었지만 데이터셋이 공개되지 않아 수치를 확인할 수 없다.
- Rabbi 외, SAC 2024: 원래 링크가 다른 곳으로 이동해, 저자 사이트에 올라 있는 사본을 읽었다.
