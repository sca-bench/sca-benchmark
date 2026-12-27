# 채점 방법론 보충: 취약점·대응의 출처와 도구 의존 관계

[English](methodology.md) | 한국어

리더보드의 취약점, 대응 점수를 해석할 때 알아야 할 출처와 도구 간 의존 관계를 기록한다. 전체 방법론(평가 항목, 재현성 등급, 정답 큐레이션)은 저장소 안내(README.ko.md)를 따른다. 기존 연구와 다른 벤치마크에 비해 이 방법이 어떤지는 [related-work.ko.md](related-work.ko.md)를 본다.

## 컴포넌트 정답 기준: 실제 빌드 결과(배포물 구성)

정답은 빌드 타깃의 실제 빌드 결과다 — 실제 링크·설치되는 컴포넌트. SBOM 의 목적(배포물에 실제 무엇이 있나 → 취약점 대응)에서 도출한다. 소스코드+빌드 스캔이 이를 가장 정확히 아는 수단이고, 이미지·바이너리 역분석은 보조다. 그래서:

- 빌드를 해석하는 도구(예: bomlens, 빌드를 함께 하는 cdxgen, dependency-check)는 실제 링크된 것만 낼 수 있고, 이 정답 기준에서 유리하다.
- 매니페스트만 읽어 선언 초집합을 내는 도구(syft·trivy·osv)는 실제 빌드에 없는 것(예: go-mod 의 windows 전용 mousetrap)까지 담아 과포함 → precision 이 낮아진다. 목적 기준의 정당한 평가이지 도구가 틀린 게 아니다(소스를 정확히 반영한 것).
- 플랫폼 조건부 미링크는 컴포넌트 인벤토리에서 뺀다(빌드 결과 정답이라 자연히 빠짐). "링크됐으나 호출 안 됨"(도달성)은 컴포넌트가 아니라 취약점 평가 항목에서 다룬다.

근거는 fixtures.ko.md(목적)와 README.ko.md(방법론 핵심). 이미지/바이너리 fixture 는 소스가 없을 때의 차선(역분석 능력) 측정이다.

스캔 대상 자신은 채점하지 않는다(맞힌 것도 과탐도 아니다). 소스 fixture 의 메인 모듈은 정답의 `rootPurls` 로, 이미지 fixture 의 이미지 자신은 입력(`input.ref`)에 고정한 sha256 해시와 같은 해시를 가진 `pkg:oci` 컴포넌트로 가려 뺀다. 스캔 대상을 SBOM 의 `metadata.component` 에 두든 컴포넌트 목록에 넣든 표기 방식의 차이일 뿐, 그 안에 든 구성요소가 아니기 때문이다(2026-12 회차에 도입).

## 라이선스 일치율과 scope 표시

라이선스 일치율은 도구가 찾은 컴포넌트에 한해 센다. 정답 컴포넌트를 찾지 못한 것은 컴포넌트 평가 항목에서 이미 감점되므로, 라이선스 평가 항목에서 다시 오답으로 세면 같은 미탐을 두 번 벌하게 된다(평가 항목마다 변수 하나만 잰다는 원칙). 찾은 컴포넌트가 하나도 없는 칸은 판정할 대상이 없어 평균에서 빠진다. 파일 단위 라이선스 fixture 는 예외다. 컴포넌트 평가 항목이 없고 라이선스를 찾는 것 자체가 측정 대상이므로, 찾지 못한 라이선스도 오답으로 센다. 적게 찾고 높은 일치율을 받는 경우가 가려지지 않도록 fixture 표에는 대조한 개수와 정답 개수를 함께 적는다.

대조한 컴포넌트의 오답은 두 가지로 나뉜다. 도구가 라이선스를 냈지만 정답과 다른 경우(오답)와 라이선스를 아예 내지 않은 경우(누락)다. 점수에서는 둘 다 오답으로 센다. SBOM 을 받아 라이선스 의무를 판단하는 사람에게는 비어 있는 칸도 틀린 칸과 같이 다시 확인해야 할 대상이기 때문이다. 다만 원인과 대응이 다르므로(누락은 도구가 라이선스 수집을 하지 않는 경우가 많고, 오답은 판정 규칙 문제다) fixture 상세 표의 라이선스 칸에 누락 수를 따로 보인다(채점 지표 `licenseMissing`, 2026-12 회차부터).

라이선스를 맞다고 보는 기준. 라이선스는 SPDX 식별자의 정확 일치가 아니라 패밀리 일치로 대조한다. 도구가 "BSD License", "Apache Software License" 처럼 절 수나 버전을 적지 않은 분류 표기를 내도 같은 패밀리의 정답이면 인정한다. GPL, LGPL, AGPL 은 주 버전을 남기고(GPL-2.0 과 GPL-3.0 은 다르다. "v3" 는 3.0 으로 읽는다), 버전이 없는 값("AGPL", "GNU Affero")은 같은 패밀리의 어느 버전과도 맞는다. AGPL 은 따로 한 패밀리로 둬 AGPL-3.0-only 와 GPL-3.0-only 는 맞지 않는다(2026-12-20 부터). SPDX 식은 구조대로 읽고(`WITH` 가 `AND` 보다, `AND` 가 `OR` 보다 먼저 묶이고 괄호를 따른다), `WITH` 예외는 패밀리를 바꾸지 않는다. 정답과 도구 값을 각각 논리합 표준형(OR 가지마다 `AND` 로 묶인 라이선스 집합. 도구가 한 컴포넌트에 낸 값들은 함께 본다)으로 펼쳐, 도구 식의 모든 가지가 정답 식의 어떤 한 가지를 포함하면 맞음으로 본다. 다만 도구가 한 값 안에서 정답의 서로 다른 `OR` 선택지를 명시적 `AND` 로 이었으면 맞지 않는다. 값을 여러 개로 나눠 낸 것은 명시적 `AND` 로 보지 않는다. 이중 라이선스의 선택지를 항목별로 나열하는 도구가 많기 때문이다. 그래서 단일이나 `AND` 정답에 도구가 `OR` 선택지로 낸 것, 정답에 없는 선택지를 낸 것, 정답 `OR` 에 도구가 `AND` 식으로 낸 것은 인정하지 않는다. SPDX 식으로 읽을 수 없는 값(괄호 불일치, 슬래시, 쉼표, 소문자 `and`, `or`, 연산자와 섞인 일반 단어)은 이전 규칙(항 집합, 연산자 무시)으로 판정해 이전보다 엄격해지지 않게 한다. 이 변경 전에는 연산자를 버렸기 때문에 도구의 `MIT OR Apache-2.0` 이 정답 `MIT AND Apache-2.0` 과 맞았다. 2026-12 결과를 새 규칙으로 재채점했을 때 바뀐 점수는 없다.

다음 회차 검토 대상. 아래 규칙은 정확히 맞지 않은 답도 일부 인정하지만, 바꾸면 점수가 바뀌므로 다음 회차에 검토한다.
- 남는 라이선스는 감점하지 않는다. 정답 라이선스에 다른 라이선스를 더 낸 도구도 맞은 것으로 센다.
- 패밀리가 나머지를 묶는다. `-only` 와 `-or-later`, BSD 절 수, Apache 와 MPL 버전은 구분하지 않는다.
- 전이 컴포넌트는 버전을 무시하고 이름으로 대조한다(컴포넌트 평가 항목).
- 취약점은 CVE 식별자로만 대조하고, 도구가 CVE 를 붙인 패키지는 대조하지 않는다(취약점 평가 항목).

CycloneDX 의 `scope: excluded` 는 도구가 그 컴포넌트를 배포물에 들어가지 않는다(테스트, 빌드 전용)고 명시한 것이다. 정답 기준이 배포물 구성이므로 모든 도구에서 이 항목을 채점에서 뺀다. `scope: optional` 은 도구마다 쓰는 뜻이 달라(cdxgen 은 Android 런타임 의존성에도 붙인다) 그대로 센다. BomLens 는 내부 cdxgen 의 scope 표시(required, optional, excluded)를 써서 결과를 후처리하므로, 같은 엔진을 쓰는 cdxgen 과의 차이 중 일부는 이 후처리에서 나온다.

다만 CycloneDX 명세에서 `optional` 은 런타임에 필요 없는 구성요소라는 뜻이라, 실제로 배포물에 들어가는 구성요소에 이 표시가 붙으면 `optional` 을 거르는 소비자(라이선스 고지, 취약점 게이트)가 실제 의존성을 놓친다. 그래서 검출은 인정하되, 정답에서 찾은 구성요소(TP) 중 도구가 `optional` 로 표시한 수를 컴포넌트 평가 항목의 `scopeMislabeled` 로 따로 센다(해당 건이 있을 때만 점수에 붙고, 없으면 0 으로 읽는다). 정답 밖 구성요소의 `optional` 은 세지 않는다. 실제 구성요소를 `excluded` 로 표시한 경우는 채점에서 빠져 이미 미탐으로 드러나므로 이 지표에 넣지 않는다. 2026-12 회차에는 cdxgen 만 해당 건이 있다(대부분 app-caddy, go-midsize, go-vuln-subpackage, go-mod 의 Go `// indirect` 모듈이고, android-app 과 app-bookstack 에도 있다). 2026-10 회차에는 BomLens 도 android-app, android-flavor 에서 해당 건이 있었다.

## 정의된 음성과 Youden 지수

정밀도는 정답에 없는 보고를 모두 과탐으로 세므로 두 가지 실수가 섞인다. 입력에 아예 없는 것을 내는 실수(이름을 잘못 읽은 경우 등)와, 입력에 선언되거나 해석되지만 배포물에는 들어가지 않는 것을 내는 실수다. 뒤의 것은 미리 목록으로 적을 수 있다. 참과 거짓이 정해진 시험 사례로 시험 범주마다 Youden 지수를 매기는 OWASP Benchmark 를 따라, 일부 fixture 는 이런 컴포넌트를 `negatives` 에 적어 두고(2027 회차부터) 그 fixture 의 컴포넌트 점수에 지표 넷을 덧붙인다.

- `negatives`: 정의된 음성의 수, `negativesReported`: 그중 도구가 낸 수.
- `fpr`(거짓 양성 비율) = `negativesReported` / `negatives`.
- `youden` = 재현율(참 양성 비율) - `fpr`. 배포물을 다 찾고 음성을 하나도 내지 않으면 1, 전부 내거나 아무것도 내지 않는 것과 차이가 없으면 0, 배포물보다 음성을 더 큰 비율로 내면 음수다.

정밀도, 재현율, F1 은 바뀌지 않고, 컴포넌트 순위는 그대로 F1 을 쓰며, Youden 표는 분석 페이지에만 싣는다. 음성은 전이 컴포넌트처럼 버전을 무시하고 이름으로 매칭한다. 도구가 음성에 CycloneDX `scope: excluded` 를 붙였으면 채점 전에 빠지므로 낸 것으로 세지 않는다.

음성 목록은 다음 규칙으로 `fpReasons` 에서 도출하고, 모든 음성에 같은 이름의 `fpReasons` 항목이 있는지 테스트가 확인한다.

1. 컴포넌트 평가 항목 항목(`axis` 가 없거나 `component`)이면서 `id` 가 purl 인 것만 쓴다.
2. 이름(버전 무시)이 정답 컴포넌트나 `rootPurls` 의 이름과 같으면 안 된다. 이름으로 매칭하므로 배포되는 컴포넌트와 이름이 같은 음성은 구별할 수 없다(app-bat 의 hashbrown, dashmap, bitflags 의 다른 버전을 이 이유로 뺐다).
3. 입력에 선언되거나 해석되지만 배포물에는 없는 컴포넌트를 설명하는 항목이어야 한다. test, provided, system, optional scope, 개발 의존성과 개발 그룹, 예제와 테스트용 패키지, 빌드 도구(Gradle wrapper, Conan tool_requires, Rust build-dependencies 와 절차 매크로), BOM import, 다른 플랫폼 전용 모듈, 컴파일되지만 빌드가 코드를 모두 지우는 모듈(R8, Go 링커, LTO), 다른 플레이버 전용 의존성이 여기에 든다. 이름 표기 차이나 세는 관례를 설명하는 항목은 음성이 아니다. 이미지 fixture 의 소스 패키지 이름과 파일 단위 항목(그래서 이미지 fixture 에는 음성이 없다), gradle-wrapper-legacy 의 Kotlin 멀티플랫폼 루트 모듈 이름, go-vuln-subpackage 의 Go 표준 라이브러리가 그렇다.

음성은 내면 안 되는 것 가운데 큐레이션한 표본이지 가능한 오답 전체가 아니다. 그래서 `fpr` 은 이미 알려진 함정을 도구가 어떻게 다루는지를 보여 줄 뿐 정밀도를 대신하지 않는다.

## 정답의 검증 절차

정답은 도구 출력이 아니라 빌드와 설치 결과로 만든다. 2026-12 회차부터 모든 공개 fixture 의 정답이 다음 기록을 갖춘다(`tests/fixture-quality.test.ts` 가 검사한다).

- `purpose`: 이 fixture 가 어떤 도구 차이를 드러내려는지.
- `lockfile`: lockfile 이 있는지(present), 일부러 뺐는지(absent), 해당 없는지(n/a). absent 인 fixture 에 lockfile 이나 설치 산출물이 섞이면 테스트가 실패한다.
- `derivation`: 정답을 도출한 방법, 고정 환경(컨테이너 이미지의 sha256 해시와 도구 버전), 다시 실행할 스크립트(`truth/<fixture>/derive.sh`), 날짜.
- `review`: 누가 어떤 방법으로 검토했는지.

재도출 스크립트는 fixture 를 임시 사본으로 복사해 고정 이미지 안에서 실제로 빌드하거나 설치하고, 배포물에 들어간 컴포넌트 목록을 낸다. `truth-check` 명령이 그 결과를 정답과 대조한다(정답 버전이 비어 있는 전이 컴포넌트는 이름만 비교한다). 회차마다 다시 돌려 정답이 낡지 않았는지 확인할 수 있다.

2026-12 회차에는 사람 대신 정답 작성과 분리된 에이전트가 검토를 맡았다(`review.method` 가 `independent-agent`). 2026-12 회차를 시작할 때 이미 있던 38종은 정답 파일을 보지 않은 에이전트가 fixture 만 보고 재도출 스크립트를 작성했고, 38종 모두 정답과 일치했다. 새 fixture 는 작성 에이전트가 정답을 만들고, 그 정답을 보지 않는 다른 에이전트가 컴포넌트와 취약점을 처음부터 도출해 대조한다. 둘이 다르면 반박 전용 검토 에이전트가 근거를 따져 판정하고, 판정 근거를 정답의 notes 에 남긴다. 사람이 다시 확인하면 `review` 를 고쳐 적는다.

사내망처럼 TLS 를 가로채는 프록시가 있는 환경에서는 `truth/lib/ca.sh` 가 호스트가 신뢰하는 CA 묶음을 컨테이너에 넘긴다. 연결 신뢰만 바꾸고 해석 결과에는 영향이 없다.

## 왜 출처를 따로 적는가

취약점 매칭과 대응(고칠 버전)은 도구가 자체 엔진으로 하기도 하고, 다른 도구를 백엔드로 불러 쓰기도 한다. 출처가 같은 두 도구의 점수가 같다면 그것은 "독립적으로 같은 결론에 도달"한 것이 아니라 "같은 엔진을 두 번 센 것"에 가깝다. 리더보드를 볼 때 이 차이를 알아야 한다.

## 도구별 출처

| 도구 | 컴포넌트·라이선스 | 취약점 | 대응(고칠 버전) |
|---|---|---|---|
| syft | 자체(파싱) | (안 함) | (안 함) |
| cdxgen | 자체(maven 등 빌드) | (안 함) | (안 함) |
| trivy | 자체 | 자체(Trivy DB) | 자체(CycloneDX `recommendation` 문구에서 읽는다, 아래 참조) |
| bomlens | 자체(cdxgen + build-prep) | **Trivy** | **Trivy(FixedVersion)** |
| osv-scanner | 자체(OSV-SCALIBR) | OSV.dev | OSV.dev |
| osv-scalibr | 자체(추출 엔진) | (안 함) | (안 함) |
| grype | **내장 syft**(취약 패키지만) | 자체 취약점 DB | 자체 |
| dependency-check | 자체(제한적) | NVD/CPE | NVD/CPE |
| ORT | 자체(analyzer, 생태계별 빌드 도구로 해석, 선언 라이선스만) | (advisor 실행 안 함) | (advisor 실행 안 함) |
| scancode | 자체(파일 단위 라이선스 검출) | (없음) | (없음) |


osv-scanner 와 osv-scalibr 는 컴포넌트 추출 엔진이 같다(osv-scanner v2 가 OSV-SCALIBR 를 백엔드로 쓴다). osv-scalibr 를 직접 쓰면 바이너리(Go buildinfo 등), 설치본, 컨테이너 이미지까지 추출 범위가 넓지만, 겹치는 소스 매니페스트 fixture 에서 둘의 컴포넌트 점수가 비슷하면 독립 검증이 아니라 같은 엔진을 두 번 센 것에 가깝다. osv-scalibr 는 취약점 매칭을 하지 않아 컴포넌트 평가 항목만 채점한다.

## bomlens 와 trivy 는 취약점 출처가 같다

bomlens 는 `scan-sbom.sh --security` 로 보안 리포트를 만드는데, 이는 생성한 SBOM 에 Trivy 를 돌린 결과다. 어댑터의 `parseSecurity` 가 그 Trivy native json(`Results[].Vulnerabilities[]`)에서 취약점(`VulnerabilityID`)과 고칠 버전(`FixedVersion`)을 뽑는다.

따라서 bomlens 의 취약점, 대응은 Trivy 와 같은 엔진, 같은 DB 에서 온다. 취약점 평가 항목에서 bomlens 와 trivy 가 수렴하는 것은 독립 동의가 아니다. 두 도구를 취약점에서 별개로 취급하지 않는다(컴포넌트, 라이선스는 별개다).

## trivy 의 대응은 어떻게 읽나요?

trivy 어댑터는 trivy 를 `--format cyclonedx` 로 출력받고 `parseCycloneDX` 로 정규화한다. trivy 는 고칠 버전을 각 취약점의 `recommendation` 문구(예: "Upgrade minimist to version 1.2.6, 0.2.4")에 적고, `parseCycloneDX` 는 그 문구의 첫 버전을 대응으로 읽는다. 예전에는 파서가 `affects` 만 읽어, trivy 가 취약점을 찾고도 대응율이 0 으로 나왔다. bomlens 는 Trivy native json 의 `FixedVersion` 을 받으므로, 두 도구는 같은 엔진의 고칠 버전을 서로 다른 형식으로 읽는 셈이다.

## grype 의 컴포넌트는 내장 syft 가 추출한다

grype 는 취약점 매처지만 매칭하려면 패키지를 알아야 하므로, 내장된 syft 엔진으로 디렉토리를 카탈로깅한다. raw 의 `matches[].artifact` 가 그 패키지다. 따라서 grype 의 컴포넌트 출처는 syft 와 같다 — 독립적이지 않다.

단 grype 출력(matches)은 취약점이 있는 패키지만 담는다. 그래서 grype 의 컴포넌트는 전체 인벤토리가 아니라 취약 패키지에 한정되고, 컴포넌트 재현율이 낮게 나온다(예: 컴포넌트 3개 중 취약한 1개). grype 가 컴포넌트 생성 도구가 아니라 매처라서다. 컴포넌트 완전성은 syft 등 생성기로 평가하고, grype 의 컴포넌트 점수는 "취약 패키지 한정"으로 해석한다.

이 때문에 2026-12 재측정(2026-12-16)부터 grype 는 컴포넌트 평가 항목에서 채점하지 않고 취약점 평가 항목(과 도달성)만 채점한다. 컴포넌트 평가 항목의 grype 칸은 측정 대상 아님으로 비워 둔다. 그 전(2026-12-14 까지)에 게시한 결과에는 grype 의 컴포넌트 점수가 들어 있다.

## dependency-check 의 어떤 항목을 컴포넌트로 세는가

dependency-check 는 스캔한 파일마다 항목 하나를 낸다. 그 가운데 Dependency Bundling Analyzer 가 같은 라이브러리 묶음으로 본 파일은 다른 항목의 `relatedDependencies` 안으로 접힌다(예: grpc-api, grpc-context, grpc-util, grpc-netty-shaded 가 grpc-core 아래로, jackson-annotations 가 jackson-core 아래로). 접힌 파일도 `packageIds` 에 자기 식별자를 갖고 있으므로 어댑터는 이를 별도 컴포넌트로 내고, 접힌 파일에 적힌 취약점은 그 파일의 purl 에 붙인다. 주 항목의 취약점을 접힌 파일에 복사하지는 않는다. 이 처리 전에는 접힌 파일을 버려, 도구가 식별한 라이브러리가 미탐으로 채점됐다.

## vulnComplete fixture(취약점 precision)의 큐레이션과 한계

vuln-pinned 는 취약 버전을 고정하고 그 버전의 적용 CVE 를 전수로 담아 취약점 precision(과탐)을 잰다. 운영하며 드러난 점이 셋이다.

- **도구 교차로 누락을 보강한다**: 초기 큐레이션이 3개 CVE 였으나, 도구들(trivy·osv·grype)이 일관 보고한 lodash unset/omit/template 계열을 OSV 로 확인해 정답을 6개로 보강했다(CVE-2025-13465, CVE-2026-2950, CVE-2026-4800). 2026-11 회차에 권고가 수정되어 CVE-2026-2950 을 뺐으므로 지금 정답은 5개다. 사람이 "그 버전의 모든 CVE" 를 처음부터 빠짐없이 담기는 어렵다. 도구 출력을 정답으로 삼지는 않되, 누락 후보를 찾는 단서로 교차 활용한다.
- **DB 스냅샷을 고정해야 precision 이 안정된다**: 도구의 취약점 DB 는 현재 시점이라, 정답 큐레이션 이후 추가된 CVE 를 보고하면 precision 이 가짜로 떨어진다. 이를 막으려면 네 도구의 DB 를 같은 시점에 함께 동결해야 한다. 아래 "취약점 DB 스냅샷" 절의 `vuln-db refresh` 로 동결하면 vulnComplete precision 이 안정된다.
- **비 CVE 식별자는 별칭으로 인정한다**: 도구에 따라 CVE 가 아닌 식별자(GHSA, NSWG-ECO-516 같은 자체 식별자 등)로 취약점을 보고한다. 같은 취약점을 찾았는데 식별자 체계가 다르다는 이유로 미탐과 과탐의 이중 벌점을 주는 것은 목적(취약점 대응) 기준과 어긋나므로, 정답의 각 CVE 에 기록한 별칭(aliases)을 두고 별칭 일치를 TP 로 인정한다(예: npm-vuln-pinned 의 CVE 에 GHSA 별칭을 OSV 교차로 큐레이션했고, GHSA 로만 보고하는 도구도 정당하게 recall 을 얻는다). 별칭이 확인되지 않는 식별자는 여전히 FP 다. 도구가 자체적으로 CVE 별칭을 주는 경우(grype 의 relatedVulnerabilities, osv-scanner 의 aliases)는 어댑터가 그것을 우선 사용한다.

## 취약점 DB 스냅샷

취약점 도구는 각자 취약점 DB 를 들고 있고, 그 DB 는 기본적으로 실행 시점의 최신이다. 같은 fixture 라도 어제와 오늘의 결과가 다를 수 있고, 정답을 큐레이션한 뒤 새 CVE 가 DB 에 추가되면 vulnComplete fixture(예: npm-vuln-pinned)의 precision 이 가짜로 떨어진다.

이를 막으려면 도구들이 같은 시점의 DB 를 써야 한다. 다만 취약점 DB 는 시점별 아카이브를 일반적으로 제공하지 않아 "과거 임의 날짜로 재구성"은 불가능하다. 그래서 설계는 "같은 날 네 도구의 DB 를 함께 동결"이다. `dbSnapshot` 의 의미도 이에 맞춰 "정답 큐레이션 시점"이 아니라 "네 도구 DB 를 함께 동결한 날짜"로 읽는다.

### 동결 방식

환경변수 두 개로 제어한다.

- `SCAB_VULN_DB_DIR`: 동결한 DB 캐시들의 루트. 도구별 하위 디렉토리(`$DIR/grype`, `$DIR/trivy`, `$DIR/osv`, `$DIR/dc`, BomLens 용 `$DIR/go-vulndb`)를 쓴다. 미설정이면 모든 도구가 현행대로 온라인 최신 DB 로 동작한다(후방호환).
- `SCAB_VULN_DB_DATE`: 동결 날짜(YYYY-MM-DD). 결과 표시와 `dbSnapshot` 대조용이다.

`SCAB_VULN_DB_DIR` 이 설정되면 각 어댑터가 자동 업데이트를 끄고 동결 캐시를 쓴다. grype 는 `GRYPE_DB_AUTO_UPDATE=false` 와 `GRYPE_DB_CACHE_DIR`, trivy 는 `--skip-db-update`/`--skip-java-db-update` 와 `TRIVY_CACHE_DIR`, osv-scanner 는 `--offline-vulnerabilities` 와 `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`(전이 의존성 해석의 네트워크는 그대로 허용), dependency-check 는 기존 `--noupdate` 에 더해 데이터 경로를 `$DIR/dc` 로 통일한다.

### 사용법

먼저 네 도구의 DB 를 한 번에 받아 동결한다. 대용량 다운로드라 동결할 때만 실행한다.

```bash
export SCAB_VULN_DB_DIR=/path/to/vuln-db
export SCAB_VULN_DB_DATE=2026-06-29
npx tsx runner/cli.ts vuln-db refresh           # 또는 vuln-db refresh /path/to/vuln-db
```

`refresh` 는 네 도구 캐시를 도구별 디렉토리에 적재하고, `$SCAB_VULN_DB_DIR/snapshot.json` 에 동결 날짜와 각 도구의 적재 결과(가능하면 DB 빌드 시각 메타: grype `db status`, trivy `metadata.json` 등)를 남긴다. 한 도구 적재가 실패해도 나머지는 계속 적재하고, 실패는 개별로 기록한다. DB 파일별 sha256(`tools.<도구>.files`)과, trivy DB 와 Java DB 를 받을 때 쓴 OCI 매니페스트 해시(`tools.trivy.oci`, 해시를 알아내지 못해 기본 저장소에서 받았으면 `null`)도 기록한다.

이후 같은 `SCAB_VULN_DB_DIR` 을 설정한 채 스캔하면 네 도구가 그 스냅샷을 쓴다.

```bash
npx tsx runner/cli.ts run npm-vuln-pinned
```

### 회차의 DB 복원하기

```bash
npx tsx runner/cli.ts vuln-db restore 2026-12 [폴더] [--from <폴더>]
```

`reports/vuln-db-archive.json` 을 읽어 받을 수 있는 것을 받고, 해시를 대조한 뒤 각 도구가 기대하는 위치에 놓는다(기본 `.vuln-db-<동결 날짜>`). `--from` 폴더에 있는 파일은 내려받지 않고 그것을 쓴다. 내용이 다른 DB 가 이미 있으면 덮어쓰지 않는다. 한 DB 가 실패해도 나머지는 복원하고 명령은 실패로 끝난다. 중간에 끊기면 다시 실행한다. grype 와 trivy 의 DB 는 그 도구가 설치돼 있어야 한다. TLS 를 가로채는 프록시에서는 `NODE_EXTRA_CA_CERTS` 를 준다(다른 변수는 [재현 문서](reproduce.ko.md#tls-를-가로채는-망)). 본인만 쓰는 빈 폴더에 복원한다. 공유 폴더에 심어 둔 심볼릭 링크와 동시 실행은 다루지 않는다.

| DB | 쓰는 도구 | 외부에서 같은 데이터를 구할 수 있나(2026-12 회차) | 받는 곳 |
|---|---|---|---|
| Debian 을 뺀 OSV 생태계 파일 | osv-scanner | 동결본의 선별본. 아래의 뺀 항목이 없다 | SCA Bench 보관 묶음 |
| OSV 의 Debian 파일 | osv-scanner | 불가. 배포하지 않는다. 원본 파일을 가진 사람만 해시를 대조해 복원한다 | 배포하지 않음 |
| Go 취약점 DB | BomLens(2027년 회차부터) | 가능. 동결본 그대로 | SCA Bench 보관 묶음 |
| grype DB | grype | Anchore 가 파일을 보존하는 동안 가능. 압축 파일은 sha256 이 일치한다. `grype db import` 가 색인을 새로 만들어 파일 바이트는 다르지만 표 내용은 같다 | Anchore 의 날짜별 주소 |
| trivy DB, Java DB | trivy, BomLens | 레지스트리가 그 판을 보존하는 동안 가능. DB 파일은 바이트까지 같고 `metadata.json` 은 받은 시각만 다르다 | `ghcr.io/aquasecurity`, OCI 해시 |
| dependency-check 데이터 | dependency-check | 불가. 보존한 원시 출력의 재채점만 가능 | 배포하지 않음 |

이 DB 로 다시 측정하려면 다음이 모두 필요하다. 원 배포처가 파일을 보존하고 있어야 하고(Anchore 와 GitHub Container Registry 는 언제까지 제공할지 약속하지 않는다), 같은 판의 도구를 설치해야 하며, OSV 선별본의 차이를 받아들여야 한다. 2026-12 회차의 trivy 해시는 동결할 때 기록하지 않아, 나중에 레지스트리의 버전 목록에서 찾고 파일 해시로 확인한 것이다.

Debian 파일이 없으면 osv-scanner 를 Debian 이미지 fixture 인 `image-debian-backport` 에서 다시 측정할 수 없다. `SCAB_VULN_DB_DIR` 를 준 실행에서는 어댑터가 빈 결과가 아니라 실행 실패로 기록한다. trivy 와 BomLens 는 자기 DB 를 읽으므로 영향이 없다.

보관 묶음에는 재배포 조건을 확인한 자료(GHSA, PyPI, Go, RustSec, OpenSSF Malicious Packages, Alpine)만 담는다. Debian 자료는 원자료의 허락 범위를 확인하지 못해 넣지 않는다. 모든 affected 에 확인한 출처가 적힌 항목만 담는다. Alpine(CC-BY-SA 4.0)은 별도 파일이다. 묶음마다 출처, 라이선스, 표시 문구를 적은 `NOTICE` 가 있고, OpenSSF 자료가 든 묶음에는 Apache-2.0 전문도 있다. Debian 파일 밖에서 그 밖의 출처 972건을 빼고 `EXCLUDED.txt` 에 적는다. Drupal 925, Gradle 32, OSS-Fuzz 13, GSD 1, Erlang Ecosystem Foundation 1 이다. 이 식별자들은 2026-12 회차의 공개 원시 출력과 정답에 하나도 나오지 않는다. 묶음은 `npx tsx scripts/make-vuln-db-bundle.ts <스냅샷> <출력> <회차>` 로 만든다. 스냅샷에 동결 때의 해시(`snapshot.json` 이나 `FILES.sha256`)가 있으면 입력을 대조하며, 같은 입력이면 같은 바이트가 나온다. 내려받는 주소는 목록의 `url` 값이다. 비어 있는 동안에는 그 묶음을 내려받을 수 없으므로 `--from` 폴더에 파일이 있어야 한다. 외부에서 따라 하는 순서는 [공개 결과 재현하기](reproduce.ko.md)에 있다.

### 회차 운영 (스냅샷 갱신 절차)

취약점 DB 는 계속 자라므로 스냅샷을 주기적으로 갱신한다(분기 1회 기본, 필요 시 수시). 갱신은 다음 순서를 지킨다 — 순서를 지키지 않으면 vulnComplete fixture 의 precision 이 가짜로 떨어진다.

1. 새 디렉토리에 동결한다(기존 회차 캐시는 남겨 재채점 재현에 쓴다): `SCAB_VULN_DB_DIR=/path/vuln-db-<날짜>` 로 `vuln-db refresh`.
2. 취약점 정답을 재검증한다: `npx tsx runner/cli.ts truth-check --vulns --db /path/vuln-db-<날짜>` 를 돌린다. 이 명령은 측정 대상 도구의 출력을 쓰지 않고 정답 컴포넌트 전부(purl 과 버전)를 스냅샷의 동결 OSV DB 로 조회해, 조회에만 있는 것(CVE 와 CVE 없는 권고), 정답에만 있는 것, 수정판이 다른 항목을 낸다. 차이마다 근거(OSV 항목의 영향 범위, 배포판 추적기, 빌드에 그 코드가 들어가는지)로 판정해, 실제 적용되는 CVE 는 정답에 보태고 적용되지 않는 것은 `fpReasons` 에 적은 뒤 expected 의 `dbSnapshot` 을 새 날짜로 올린다. 이어서 새 스냅샷으로 취약점 도구가 정답 밖으로 낸 CVE 도 두 번째 단서로 확인한다(아래 "동결 OSV DB 로 취약점 정답 대조하기" 절 참조).
3. 취약점 평가 항목을 재측정한다(취약점 도구들로 해당 fixture 재실행).
4. 회차를 기록한다: 아래 회차 표에 날짜와 특이사항(정답 변경, 생태계 추가 등)을 남긴다. snapshot.json 이 상세 메타를 담는다.

| 회차 | 동결일 | 특이사항 |
|---|---|---|
| 1 | 2026-06-30 | 최초 동결. OSV 는 npm, PyPI, Maven 만 적재(당시 fixture 생태계) |
| 2 | 2026-07-03 | OSV 에 이미지 fixture 생태계(Debian, Alpine) 포함(refresh 개선). dependency-check 는 NVD API 갱신 실패(무키 접근 제한)로 마지막 성공 갱신본(2026-06-28)을 사용. 이 과정에서 2026-06 회차의 dc 동결분이 애초에 불완전했음이 드러나 교정(회차 검증의 가치). 2026-07 회차에 vulnComplete 였던 fixture 3종 재검증 결과 정답 변화 없음. 배포판 식별자 환원(DEBIAN-CVE-*, DSA upstream) 도입. 개선 과제: NVD API 키 확보, refresh 에 동결 직후 표본 검증 추가 |
| 3 | 2026-10-14 | 측정 도구를 tools.lock 고정 버전으로 교체(도구 버전 고정 절 참고). grype DB 빌드 2026-10-13, trivy DB 2026-10-13. dependency-check 는 NVD API 키가 없어 2026-07 회차 데이터(마지막 성공 갱신 2026-06-28)를 `SCAB_VULN_DB_REUSE_DC` 로 재사용. 이 도구만 DB 시점이 약 3.5개월 이르다. 2026-10 회차에 vulnComplete 였던 fixture 3종 재검증: image-debian-backport 에 Debian 보안 추적기로 확인한 CVE 23건 추가(42건에서 65건), npm-vuln-pinned 와 image-log4shell 은 정답 변화 없음 |
| 4 | 2026-11-14 | 도구 버전 규칙을 동결일 기준 최신 정식판으로 바꿨다. grype DB 빌드 2026-11-13, trivy DB 2026-11-14. dependency-check 는 NVD API 키로 같은 날 데이터를 받았다(재사용 없음). 사내 프록시가 osv-scanner 의 DB 다운로드를 끊어 OSV 생태계 파일을 직접 받아 넣었고, dependency-check 의 NPM Audit API 응답도 끊겨 npm-vuln-pinned 의 그 칸은 오류로 남겼다. vulnComplete 재검증: npm-vuln-pinned 에서 CVE-2026-2950 을 뺐고(권고 수정으로 lodash 영향 범위가 4.17.23 이상으로 좁아짐), image-debian-backport 에 4건을 보탰다(65건에서 69건). OpenSSL 3.5 이상 전용 4건은 미적용으로 과탐 사유에 적었다. image-log4shell 은 변화 없음. 새 fixture go-vuln-subpackage 는 이 스냅샷으로 정답을 만들었다 |
| 5 | 2026-12-13 | grype DB 빌드 2026-12-12, trivy DB 2026-12-12. dependency-check 는 NVD API 로 같은 날 전체를 받았다(사내 TLS 가로채기는 사내 CA 를 넣은 Java truststore 로 처리). cve-bin-tool 은 어댑터를 만들었으나 NVD 1.1 JSON 피드 폐기와 NVD 통계 엔드포인트 접근 거부로 DB 를 만들지 못해 측정을 다음 회차로 미뤘다. vulnComplete 재검증: npm-vuln-pinned, image-log4shell, go-vuln-subpackage 는 변화 없음, image-debian-backport 에 glibc 9건과 OpenSSL 4건을 보탰다(69건에서 82건). OpenSSL CVE-2026-121481 은 CVE 레코드의 영향 범위가 4.x 뿐이라 미적용으로 두었으나 Debian 추적기가 bookworm 을 미해결로 두고 있어 다음 회차에 다시 본다. 새 vulnComplete fixture maven-vuln-pinned, py-vuln-pinned, npm-vuln-transitive 는 이 스냅샷으로 정답을 만들었다 |
| 6 | 2026-12-16 | 2026-12 재측정. 표준 GitHub 러너에서 처음 동결했고, 취약점 DB 5종을 모두 같은 날 받았다. 5회차 결과는 2026-12-14 에 리더보드에 게시했지만 외부에 알리기 전이었고, 이 측정으로 대체한다. vulnComplete 재검증(패키지 fixture 는 OSV 와 컴포넌트별 대조, 이미지 fixture 는 도구 보고의 변화 확인): npm-vuln-transitive 에 2026-12-15 에 공개된 CVE-2026-137201(semver)을 보탰고, 나머지는 변화 없다. 2026-12-14 게시 결과는 BomLens 1.15.13 으로 측정했고, 운영자는 거기서 드러난 과탐과 미탐을 고쳤다(v1.15.14). 이번 재측정은 그 개선이 든 BomLens 1.15.16 을 다른 모든 도구의 최신 정식판과 함께 썼다. 모든 도구를 다시 측정했으므로 한 도구만 다시 잰 것은 아니지만, 결과를 보고 고친 개선을 다음 회차에 반영한다는 README 의 규칙은 이 회차에서 지키지 못했다. 2026-12-20 에 이 스냅샷으로 `truth-check --vulns` 를 돌려 vulnComplete 12개를 도구와 무관하게 다시 대조했다. 정답 컴포넌트를 동결 OSV DB 로 조회한 범위에서 빠진 CVE 는 없었고, 조회에만 나온 3건은 이미 미적용으로 적어 둔 것이었다. image-debian-backport 에서 수정판이 없다고 적었던 8건에 bookworm 수정 리비전을 채웠고, 점수는 바뀌지 않았다 |

### 동결 OSV DB 로 취약점 정답 대조하기

`truth-check --vulns` 는 `vuln-db refresh` 가 동결한 OSV 생태계 파일(`<스냅샷>/osv/osv-scalibr/<생태계>/all.zip`)을 읽는다. 루트는 `--db` 나 `SCAB_VULN_DB_DIR` 로 주고, `--json <파일>` 이면 결과 전체를 쓴다. 차이가 하나라도 있거나 조회하지 못한 컴포넌트가 있으면 종료 코드 1 이다. 취약점 정답이 빈 fixture 는 건너뛰고, 건너뛴 fixture 를 출력에 남긴다.

- 판정은 OSV 스키마를 따른다. 생태계와 패키지 이름이 같고, 버전이 `versions` 목록에 있거나 ECOSYSTEM, SEMVER 범위 안이면 적용이다. GIT 범위와 철회된 권고는 쓰지 않는다. 범위마다 이벤트를 버전 순으로 정렬하고, 버전이 든 구간을 닫는 수정판을 낸다. 버전 비교는 생태계별로 한다(npm, Go, crates.io 는 SemVer, Maven 은 maven-artifact 3.5.4 의 ComparableVersion 알고리즘을 옮겨 테스트에서 그 출력과 대조했다, PyPI 는 PEP 440, Debian 은 dpkg. Packagist 는 앞의 v 를 뗀 뒤 Maven 규칙을 써서 근사한다).
- CVE 는 권고의 id, aliases, upstream 에서 모으고 CVE 마다 따로 대조한다. CVE 는 정답이 그 CVE 를 `cve` 나 `aliases` 로 담고 있을 때만 맞으므로, CVE 두 개를 가진 권고에서 정답이 하나만 담으면 나머지는 빠진 것으로 나온다. CVE 가 없는 권고는 GHSA 별칭이나 권고 id 로 대조하고, 정답이 그 id 나 별칭(GHSA, RUSTSEC 등)을 담고 있으면 맞는다. 수정판은 두 경우 모두 비교한다.
- Debian 패키지는 OSV 에 소스 패키지 이름(libc6 이 아니라 glibc)으로 실린다. `truth/vuln-recheck.json` 에 배포판 번호와, 이미지의 dpkg 상태에 적힌 `Source` 필드로 정한 바이너리와 소스 패키지의 대응을 둔다. `Debian:<번호>` 항목만 쓰고 dpkg 버전 순서로 비교한다. 이 항목의 수정판은 배포판 리비전(예: 2.36-9+deb12u15)이라, upstream 버전을 올리지 않은 백포트 수정도 수정된 것으로 판정된다. Debian 패키지에 upstream 버전 범위나 다른 배포판 데이터를 쓰지 않는다. 추적기가 아직 판정하지 않은 항목(urgency 가 "not yet assigned" 이고 수정 리비전이 없음)은 "Debian 미분류" 로 표시한다. 추적기는 판정 전 CVE 를 모든 배포판에 영향 있음으로 두기 때문이다. 이런 항목은 upstream 영향 범위(CVE 레코드, 벤더 공지)로 사람이 판정한다.
- 정답 버전이 빈 컴포넌트와 스냅샷에 생태계가 없는 purl 타입은 조회하지 못한 것으로 따로 낸다.
- 확인하지 못하는 것: 정답 컴포넌트에서 출발하므로 정답에서 빠진 컴포넌트는 여기서 잡히지 않고(이것은 `--vulns` 없는 `truth-check` 가 맡는다), OSV 밖에만 있는 기록(NVD 단독, OSV 에 반영되기 전의 Debian 추적기 단독 등)은 보이지 않는다. 그래서 "빠진 CVE 없음" 은 정답 컴포넌트를 동결 OSV DB 로 조회한 범위에서만 성립한다.

공개 회차의 동결 DB 는 `vuln-db restore` 로 복원한다(위 "회차의 DB 복원하기" 절 참조).

2026-12 회차 안의 채점 규칙 변경(2026-12-20, 재측정 없음. 이 규칙 변경으로 바뀐 점수는 없다): 도구마다 값이 있는 열의 수가 달라 열 평균이 도구 사이에 비교되지 않으므로 카테고리 표의 종합 열을 없앴다. 라이선스 규칙이 `AND` 와 `OR` 를 구분하고 AGPL 을 GPL 과 나눈다("라이선스 일치율과 scope 표시" 절).

### 회차마다 fixture 를 어떻게 점검하나

정답 점검은 한 번의 감사로 끝내지 않고 회차 절차에 넣는다.

- 회차 시작 전: `npx tsx runner/cli.ts truth-check` 로 모든 fixture 의 정답을 다시 도출하고, 결과가 정답과 다른 fixture 는 원인을 밝혀 측정 전에 고친다. lockfile 없는 fixture 는 해석 시점에 따라 결과가 바뀔 수 있으므로 이 단계가 변동을 잡는다.
- 회차 시작 때: `tools.lock` 의 도구 버전을 먼저 확정하고, 그다음에 새 fixture 를 시험 계획과 함께 공개한다. 측정하는 판이 새 fixture 를 보고 고친 것이 아니게 하기 위해서다.
- DB 스냅샷 갱신 시: 위 절차의 2번대로 취약점 정답을 재검증하고 `dbSnapshot` 을 올린다. 테스트가 현재 회차 스냅샷과 다른 `dbSnapshot` 을 실패로 처리한다.
- 새 fixture 를 넣을 때: 정답 검증 절차(정답의 검증 절차 절)대로 작성자와 분리된 검토를 거치고 `review` 를 남긴다.
- 측정 직후, 게시 전: `npx tsx runner/cli.ts gate --baseline-ref <직전 회차 커밋>` 으로 측정 환경 때문에 조용히 빈 결과가 나왔을 수 있는 칸을 찾는다. 직전 회차보다 컴포넌트가 0개로 떨어지거나 절반 아래로 줄어든 칸, 직전 회차에 없던 칸인데 정답이 있는 fixture 에서 0개를 낸 칸, 인증서나 TLS, 네트워크 오류, 재실행 기록이 없는 오류가 대상이다. 직전 회차에서도 0개였던 칸은 도구의 일관된 동작으로 보고 잡지 않는다. 칸마다 원인을 확인해 `results/public/gate-decisions.json` 에 판정을 남기며, 판정은 도구 버전이 바뀌면 다시 내린다. 판정하지 않은 칸이 있거나 점검 뒤 결과가 바뀌면 `site --deploy` 가 멈춘다.
- 회차 도구를 설치한 뒤(2027 회차부터): 결정성 검사 `npx tsx runner/cli.ts determinism [fixture,fixture] [--only tool,tool] [--repeat N]`(기본 2회)을 돌린다. 고른 도구를 같은 fixture 에 N 번 실행해, 정규화한 컴포넌트, 라이선스, 취약점 집합이 매번 첫 실행과 같은지와 차이의 개수, 차이 항목을 최대 20개까지 `results/private/determinism.json`(전체 도구)과 `results/public/determinism.json`(재현 가능 등급만)에 남긴다. 실행할 때마다 바뀌게 돼 있는 값(시각, 일련번호)은 정규화에서 빠지므로 차이로 세지 않는다. 원시 출력은 `results/private/determinism-raw/` 에 쓰고 `scores.json` 은 건드리지 않는다. 실행마다 결과가 다른 도구는 회차 기록에 적는다. 리더보드 점수는 채점한 한 번의 실행 결과이므로, 차이가 있다는 것은 다시 돌리면 점수 자체가 바뀔 수 있다는 뜻이다.
- 회차 종료 후: `npx tsx scripts/audit-fixtures.ts` 로 감사표(`docs/fixture-audit.md`)를 다시 만든다. 이 표는 fixture 마다 수용 기준 충족 여부와 도구 간 점수 분포를 보여 준다. 모든 도구의 점수가 같은 fixture 는 "기준선 확인용"으로 표시하고, 다음 회차에 유지할지 정한다.

### 한계

- 과거 임의 날짜로의 재구성은 불가하다. 동결은 "지금부터 그 캐시를 공유"하는 것이지 "그날의 DB 로 되돌리는 것"이 아니다.
- osv-scanner 의 오프라인 DB 다운로드는 스캔 대상에 등장한 생태계로 한정된다. `refresh` 는 `fixtures/` 전체와 image fixture 참조들을 대상으로 삼아 벤치마크 생태계를 덮지만, 대상에 없는 생태계의 DB 는 받지 않는다.
- 동결 캐시 자체는 도구별 형식이라 저장소에 커밋하지 않는다(`SCAB_VULN_DB_DIR` 은 외부 경로). 공식 측정 워크플로는 이 캐시를 CI artifact 로 보관하며, GitHub 로그인으로 받을 수 있고 90일 뒤 만료된다(`gh run download <실행 ID> -R sca-bench/sca-benchmark -n vuln-db`. 2026-12 회차는 실행 49754780186 의 아티팩트이고, 공개 결과를 만든 실행 49776238302 가 이를 다시 썼다). 그 뒤에는 "회차의 DB 복원하기" 에 적은 것만 다시 구할 수 있다. `refresh` 는 실행한 날의 DB 를 받으므로 나중에 실행해도 회차의 DB 가 되지 않는다. 공개한 원시 출력의 재채점(`npm run score`)은 언제든 가능하다.

## 도구 버전 고정

측정 회차마다 도구 버전을 `tools.lock` 에 고정하고 `scripts/install-tools.sh` 로 전역 설치와 분리된 경로에 설치한다. 실행 기록(`run-info.json` 의 `toolsLock`)에 그 목록을, 각 결과(`outputs.json` 의 `toolVersion`)에 실제로 실행된 버전을 남긴다. 둘이 다르면 고정 경로가 적용되지 않은 것이다. ScanCode Toolkit 은 `sh scripts/install-tools.sh scancode` 로 설치한다. 호스트 도구 판은 실행 기록의 `hostTools` 에 남으며 [회차 측정 재현](tool-settings.ko.md#회차-측정-재현)을 본다.

버전 선정 규칙은 "DB 동결일 기준 최신 정식 릴리스"다(2026-11 회차부터). 2026-10 회차까지는 공급망 사고 직후 버전을 피하려고 "출시 14일이 지난 정식 릴리스 중 최신판"을 썼으나(2026년 3월 trivy 악성 릴리스 사례), 리더보드가 도구의 최신판보다 2~4주 늦어지는 문제가 있어 그만뒀다. 대신 설치할 때 각 판의 보안 권고를 확인하고, 배포처가 체크섬을 함께 내면 검증한다. 2026-10 회차는 14일 규칙의 예외로 2026-10-15 기준 최신 정식판을 썼다.

BomLens 는 이미지 태그(`SCAB_BOMLENS_TAG`)로 본 이미지와 opt-in 이미지(펌웨어, deep-license)를 함께 고정하고, 결과에 태그와 이미지 digest 를 기록한다. 태그를 주지 않으면 `scan-sbom.sh` 기본값(`:latest`)이 돌아, 기록한 버전과 실제 이미지가 어긋날 수 있다. BomLens 는 이미지 안의 Trivy 로 취약점을 매칭한다. `SCAB_VULN_DB_DIR` 를 주면 어댑터가 동결한 Trivy DB(`$DIR/trivy`, trivy 어댑터가 읽는 것과 같은 스냅샷)의 사본을 `TRIVY_SKIP_DB_UPDATE`, `TRIVY_SKIP_JAVA_DB_UPDATE` 와 함께 넘겨, BomLens 와 trivy 가 같은 DB 로 매칭한다. BomLens 는 Go 모듈을 Go 취약점 DB 로도 매칭하는데, 스냅샷에 `$DIR/go-vulndb/vulndb.zip` 이 있으면 그것을 읽고(2027년 회차부터 `vuln-db refresh` 가 함께 동결한다) 없으면 이미지에 든 스냅샷을 쓴다. 2026-12 회차(스냅샷 6, 2026-12-16 동결)의 BomLens 는 trivy 와 같은 Trivy DB 와 1.15.16 이미지에 든 Go DB 를 썼다.

## 결정성

같은 입력에 같은 도구를 여러 번 돌려 같은 결과가 나오는지는 점수와 따로 잰다. 2026-12 에는 fixture 8개와 공개 도구 10개를 3번씩 실행했고, 비교할 수 있었던 55개 조합이 모두 같았다. 연달아 실행한 결과이므로 시간이 지나도 같다는 뜻은 아니다. 조합별 표와 측정 조건은 [결정성 측정](determinism-2026-12.ko.md)에 있다.

## SBOM 품질 (CISA 2026 최소 요소 충족률)

정확도 지표와 별개로, 도구가 낸 CycloneDX 가 CISA "2026 Minimum Elements for a Software Bill of Materials"(문서 버전 2.1, 2026-07-29)의 데이터 필드를 얼마나 채우는지 잰다. 정답과 대조하지 않는 결정적 검사이므로 종합 점수에 넣지 않고 별도 표로 둔다. 보존된 원시 출력에서 계산하므로 도구를 다시 실행하지 않는다(`scab quality`).

| CISA 필드 | CycloneDX 1.6 위치 | 판정 |
|---|---|---|
| Author | `metadata.authors` | 이름이나 이메일이 있는 항목 |
| Author Signature | `signature` | 있음 |
| Data Format Name, Version | `bomFormat`, `specVersion` | 둘 다 있음(한 항목) |
| Generation Context | `metadata.lifecycles` | 하나 이상 |
| Timestamp | `metadata.timestamp` | 있음 |
| Tool Name, Tool Version | `metadata.tools`(1.5 형식과 1.4 배열 형식 모두) | 이름, 이름과 버전 |
| SBOM Version | `version`(정수), `serialNumber` | 둘 다 있음 |
| Producer | `components[].supplier` 또는 `.manufacturer` | 구성요소 중 비율 |
| Hash Value, Algorithm | `components[].hashes[].content`, `.alg` | 구성요소 중 비율(한 항목) |
| Identifiers | `purl`, `cpe`, `swid`, `omniborId`, `swhid` | 구성요소 중 비율 |
| (식별자 문법) | `purl` | purl-spec 기본 문법을 지키는 비율. purl 이 없으면 다른 식별자로 대신 |
| License | `components[].licenses` | 구성요소 중 비율 |
| Name, Version | `components[].name`, `.version` | 구성요소 중 비율 |
| Dependency Relationship | `dependencies[]` | ref 나 dependsOn 으로 등장하는 구성요소 비율 |

CISA 문서에는 형식별 대응표가 없어 위 대응은 우리가 정했다. 루트 구성요소(`metadata.component`)와 파일 항목(`type: file`)은 구성요소에서 뺀다. 종합은 16개 항목의 평균이다. 채웠는지만 보고 값이 맞는지는 보지 않는다(값의 정확도는 컴포넌트, 라이선스 지표가 잰다). CISA 문서의 Coverage 와 미상 정보 표시는 데이터 필드가 아닌 관행 항목이라 이 표에 넣지 않았다.

## 도달성 (VEX 판정)

취약한 버전의 구성요소가 들어 있어도 영향 함수가 호출되지 않거나 그 패키지가 빌드에 링크되지 않으면 실제 위험은 없다. VEX 는 이를 `not_affected`(justification `vulnerable_code_not_in_execute_path` 등)로 표시한다. 이 평가 항목은 도구가 그 판정을 맞게 내는지 잰다.

- 정답: 취약점마다 `reachability` 를 `affected` 나 `not_affected` 로 둔다. 근거는 도구 출력이 아니라 빌드 결과다(`go list -deps` 로 링크 패키지, `go tool nm` 으로 바이너리 심볼 표). 영향 함수 목록은 OSV 레코드의 `ecosystem_specific.imports` 를 쓴다.
- 도구 판정 읽기: 보고했고 `reachable` 이 false 가 아니면 affected, 보고했지만 호출되지 않는다고 표시했거나 보고하지 않았으면 not_affected. 판정 기능이 없는 도구는 보고한 것을 모두 affected 로 본다. 단 not_affected 는 도구가 그 패키지를 찾았을 때만 인정한다(구성요소로 냈거나 그 패키지의 취약점을 보고). 패키지를 못 본 도구가 "보고하지 않음"으로 거름 점수를 받지 않게 하기 위해서다. grype 는 기본 출력에 취약 패키지만 담으므로 이 평가 항목의 fixture 에서는 CycloneDX 출력의 전체 패키지 목록을 함께 받는다.
- 지표: 호출 취약점 유지(affected 정답 중 affected 로 남긴 비율, 100% 미만이면 실제 위험을 숨긴 것)와 미호출 취약점 거름(not_affected 정답 중 거른 비율). 앞의 것을 먼저 읽는다.
- 대상 도구: fixture 마다 `tools` 에 적은 도구. go-reach fixture 4개는 grype, trivy, BomLens 를 적었고, 소스 fixture 2개에는 osv-scanner 도 적었다(fixture 를 추가할 당시 osv-scanner 는 바이너리를 읽지 않았다. 2026-12-16 부터 Go 바이너리를 스캔한다). dependency-check 는 이 목록에 없어, 이 평가 항목에서는 `tools` 목록이 없는 go-vuln-subpackage 에서만 채점된다(목록이 없으면 취약점을 내는 모든 도구가 대상이다). go-reach 목록에서 dependency-check 를 뺀 이유는 fixture 를 추가할 때 기록하지 않았다. 바이너리 fixture 의 osv-scanner 를 포함해 다음 회차에 목록을 다시 검토한다. 정답에 `reachability` 판정이 있으면 `axes` 를 적었는지와 관계없이 이 평가 항목의 fixture 다(go-vuln-subpackage 는 `axes` 가 없다). 러너는 이 기준으로 채점하는 평가 항목을 어댑터에 넘긴다. osv-scanner 는 이 평가 항목의 fixture 에서만 `--call-analysis=go --all-vulns` 로 실행하고 `experimental_analysis.called` 를 판정으로 읽는다. grype 는 바이너리에 링크되지 않은 패키지와 심볼의 취약점을 출력에서 뺀다. 이 평가 항목의 fixture 에서는 grype 를 CycloneDX 출력으로도 실행해 전체 패키지 목록을 매칭 결과와 함께 저장한다. 판정이 없는 것과 패키지를 못 찾은 것을 구별하기 위해서다. BomLens 는 1.13.3 부터 이 평가 항목의 fixture 에서 `--reachability` 로 실행하고, 보안 리포트 finding 의 `bomlens:reachability.state` 를 판정으로 읽는다(not_affected 는 거름, exploitable 은 영향 있음). 옵션을 모르는 이전 판에는 넘기지 않는다.
- 한계: 1차는 Go 하나다(도달성 판정 기능이 있는 도구가 모두 다루는 생태계). cdxgen 의 도달성 근거(occurrences, callstack)는 취약점 판정이 아니라 구성요소 단위 증거라 이 평가 항목에서 재지 않는다. 정답이 그 fixture 의 모든 취약점을 담지 않으므로(Go 표준 라이브러리 등) 이 평가 항목의 fixture 는 취약점 평가 항목을 채점하지 않는다.

## AI 모델 파일 (AIBOM)

G7 "Software Bill of Materials for AI – Minimum Elements"(2026-05)의 모델 클러스터(이름, 형식)와 보안 속성 클러스터에 대응한다. 로컬 모델 파일을 구성요소로 찾고, 형식을 맞히고, 로드할 때 코드가 실행되는 위험 직렬화를 표시하는지 잰다.

- fixture: `aibom-model-files`. `scripts/make-aibom-fixture.py` 가 표준 라이브러리만으로 만든 6개 파일(GGUF, safetensors, ONNX, pickle 2개, PyTorch zip). 정답은 만든 방법에서 나온다. 위험 직렬화 둘은 `builtins.eval` 을 호출하고(출력만 하는 문자열), 안전한 pickle 은 전역 참조가 없다.
- 도구 출력 읽기: CycloneDX `machine-learning-model` 구성요소의 이름, 형식 속성(`cdx:ai:artifactFormat`, `bomlens:modelfile:format`), 위험 표시(`cdx:ai:unsafeDeserialization=true`, `bomlens:localscan:status=unsafe`). 형식 이름은 `pytorch-zip` 을 `pytorch` 로 모으는 식으로 정규화한다.
- 지표: 모델 검출(찾은 비율), 형식 식별(형식까지 맞힌 비율), 위험 직렬화 탐지(위험 정답 중 표시한 비율), 위험 표시 정밀(표시한 것 중 실제 위험한 비율). 형식 자체를 위험으로 보는 도구(pickle 이면 모두 표시)는 안전한 pickle 에서 정밀이 떨어진다. 이 평가 항목은 "로드하면 코드가 실행되는가"를 정답으로 삼기 때문이다.
- 실행: cdxgen 은 AI 유형(`-t ai`), BomLens 는 파일마다 `--model-file`. OWASP AIBOM Generator 는 Hugging Face 모델 ID 만 받아 로컬 파일 fixture 에 적용할 수 없다.
- 한계: Hugging Face 모델 카드와 데이터셋 계보는 네트워크와 시점에 따라 달라져 이번 회차에서 다루지 않는다. Keras Lambda 레이어처럼 형식 안에 코드를 담는 다른 경우도 다음 확장 대상이다.

## 열은 어떻게 집계하고, 왜 종합 점수가 없나

카테고리 표의 평가 항목 열은 그 평가 항목을 재는 fixture 들의 평균이다. 리더보드에는 열을 평균한 종합 점수가 없다(2026-12-20 부터). 그전까지 카테고리 종합은 도구가 값을 가진 평가 항목 평균들을 동일 가중으로 평균한 값이었다. 의존성에서 도구가 값을 가진 열(컴포넌트, 라이선스, 취약점, 대응)은 1~4개다. 생성 도구는 취약점 열이 없고 매칭 도구는 라이선스 열이 없어, 도구마다 다른 평가 항목 묶음을 평균하게 되므로 도구 사이에 비교되지 않았다. 도달성과 AI 모델 파일은 성질이 다른 열을 평균하게 되고, 열이 하나인 카테고리는 종합이 그 열과 같다. 이제 표는 첫 열(의존성은 컴포넌트)로 정렬하고 순위는 열마다 따로 읽는다. SBOM 품질 표의 종합은 정답 대조 점수가 아닌 16개 항목의 평균이라 그대로 둔다. 측정 대상이 아닌 셀(그 fixture 가 그 평가 항목의 정답을 담지 않음)은 분모에서 빠지고, 측정 대상인데 결과가 없는 셀은 0 으로 분모에 포함된다(못 하는 것을 평균에서 숨기지 않는다).

실행 오류도 같은 원칙을 따른다. 입력 미지원이 아닌 오류(네트워크 실패 등)가 나면 러너가 한 번 다시 실행하고, 다시 실행해도 오류면 그 칸을 0 으로 평균에 넣는다. 리더보드는 이런 칸 수를 "실행 오류 N"으로 표시한다. 다시 실행하지 않은 예전 오류 칸만 평균에서 빠지며, 게시 전 점검(gate)이 이런 칸을 막는다. 입력 미지원은 다르게 처리한다. 다시 실행하지 않고 0 으로 평균에 넣으며, 리더보드는 실행 오류가 아니라 '입력 미지원' 목록에 적는다. fixture 의 `tools` 목록에 없는 도구는 그 fixture 의 평균에서 뺀다.

### 마이크로 평균과 95% 구간

개요 표의 평가 항목 열 값은 매크로 평균(macro average)이다. 검증 대상별 점수의 평균이라 검증 대상마다 같은 무게를 갖는다. 의존성 검증 대상은 정답 컴포넌트가 1~3개인 경우가 많아, 컴포넌트 하나가 그 검증 대상의 점수를 크게 바꾼다. 차이가 얼마나 확실한지 판단할 수 있도록 개요 표 아래 별도 표에 두 값을 함께 보인다.

- 마이크로 평균(micro average): 매크로 평균에 들어간 것과 같은 검증 대상들(포함 규칙도 같다. 미지원, 실행 오류, 측정 대상 아님은 빼고, 0 으로 넣은 칸은 정답 전체를 미탐으로 센다)의 검출, 미탐, 과탐 개수를 도구마다 합쳐 지표를 한 번 계산한 값이다. 컴포넌트의 재현율은 포함된 검증 대상 전체로, 정밀도는 컴포넌트 정답이 완전한 검증 대상만으로 계산한다(나머지는 매크로 평균에서처럼 재현율만 채점한다). 마이크로 값은 둘의 F1 이고, 정밀도를 채점하는 검증 대상이 없으면 재현율이다. 취약점은 열과 같게 합산 재현율, 라이선스는 대조한 컴포넌트 합계 중 일치한 수의 비율이다. 정답이 많은 검증 대상일수록 매크로 평균보다 마이크로 평균에서 비중이 크다.
- 95% 구간: 매크로 평균의 부트스트랩 백분위 구간이다. 포함된 검증 대상을 복원 추출로 2,000번 다시 뽑아 매번 매크로 평균을 계산하고, 그 분포의 2.5, 97.5 백분위를 적는다. 시드를 고정해 생성할 때마다 같은 페이지가 나온다.

두 도구의 구간이 겹치면 이 검증 대상 묶음으로는 어느 쪽이 위인지 정해지지 않는다. 차이가 어떤 검증 대상이 표본에 들어 있느냐에서 왔을 수 있다는 뜻이다. 이 구간은 검증 대상 표본의 변동만 반영하며, 정답 데이터의 오류나 도구 실행마다의 차이는 반영하지 않는다.

### 인접 순위 도구의 대응 비교

도구마다 따로 구한 구간이 겹치는지는 두 도구를 비교하기에 보수적이다. 두 도구는 같은 검증 대상에서 함께 높거나 낮은 경우가 많은데, 따로 구한 구간에는 이 공통 변동이 그대로 남기 때문이다. 그래서 구간 표 아래에 대응 부트스트랩(paired bootstrap) 비교를 따로 보인다.

- 지표 열마다 도구를 매크로 평균 순으로 놓고, 순위가 인접한 두 도구를 비교한다.
- 두 도구 모두 개요 표에 숫자가 있는 검증 대상만 쓴다(포함 규칙은 매크로 평균과 같다). 이 공통 검증 대상을 복원 추출로 2,000번 다시 뽑아 매번 두 매크로 평균의 차이를 계산하고, 그 분포의 2.5, 97.5 백분위를 차이의 95% 구간으로 적는다. 시드는 구간 표와 같게 고정한다.
- 차이 구간이 0 을 포함하면 "구분되지 않음"이다. 공통 검증 대상이 하나뿐이면 구간이 한 점으로 줄어 근거가 되지 않으므로 역시 구분되지 않음으로 본다.
- 구분되지 않는 인접 도구는 같은 묶음 번호를 받는다. 묶음은 인접 쌍만 보고 이으므로, 긴 묶음의 처음과 끝 도구는 서로 구분될 수도 있다.

표시한 차이는 공통 검증 대상만으로 구한 값이라 표에 보인 두 평균의 차이와 다를 수 있다. 이 비교는 표시만 더하며 채점 결과(scores.json)와 표의 순서는 바꾸지 않는다.

### 값이 같은 도구의 순서

도구는 그 열의 값으로 놓고, 값이 같은 도구는 이름순으로 놓는다. 이 순서는 순위가 아니다. 요약 카드는 값이 같은 도구에 같은 순위 번호를 주고 4위 안의 동점 도구를 모두 보여, 이름이 앞선 도구만 카드에 남지 않게 한다. 결과 파일(`scores.json`, `outputs.json`)은 fixture, 도구, 평가 항목 순으로 쓰며, 행 순서는 페이지에 영향을 주지 않는다.

## 해석 지침

- 취약점, 대응 점수는 출처를 함께 본다. 출처가 같은 도구(bomlens, trivy)의 일치는 독립 검증이 아니다.
- 대응율이 0 이라고 그 도구가 고칠 버전을 모르는 것은 아니다. 출력 형식, 파서 한계로 수집이 안 됐을 수 있다.
- 퍼센트는 분모와 함께 읽는다. fixture 별 지표 표는 분자/분모를 병기한다 — 3개 중 2개(67%)와 30개 중 20개(67%)는 무게가 다르다. 검출이 0 건인 도구의 정밀도는 정보가 없으므로 N/A(—)로 표시한다.
