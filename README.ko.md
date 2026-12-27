<img src="docs/assets/logo.svg" alt="SCA Bench 로고" width="64" height="64">

# SCA Bench

[English](README.md) | 한국어

SCA Bench 는 다양한 개발 환경에서 SCA(Software Composition Analysis) 도구가 얼마나 정확한지 정답 데이터(ground truth)로 측정하고 공개 리더보드로 게시하는 중립 벤치마크다. 독립 조직 [sca-bench](https://github.com/sca-bench) 가 운영한다. 리더보드는 https://sca-bench.github.io/leaderboard/ 에 있다.

## 내 도구 평가하기

지금 쓰는 SCA 도구를 상용이든 오픈소스든 내 컴퓨터에서 채점해 공개 도구와 비교할 수 있다. 도구가 내는 SBOM(Software Bill of Materials, 소프트웨어에 든 컴포넌트 목록)으로 비교하며, CycloneDX 는 SBOM 표준 형식의 하나다. 벤치마크는 결과를 외부로 보내지 않는다. Node.js 20 이상과 npm 저장소 접속이 필요하다. Docker 는 컨테이너 이미지 입력을 스캔할 때만 필요하고, `scripts/install-tools.sh` 는 필요 없다.

```bash
npm ci
npm run try -- "my-tool scan {src} --format cyclonedx-json -o {out}"   # 명령줄로 실행하는 도구
npm run try                                                            # 웹 화면만 있는 도구: 출력되는 안내를 따른다
```

`my-tool scan ...` 은 자기 도구의 실제 명령으로 바꾼다. `{src}` 는 입력 폴더, `{out}` 은 결과 파일이다. 회사망에서 `npm ci` 이 인증서 오류(`SELF_SIGNED_CERT_IN_CHAIN` 등)로 실패하면 회사 CA 인증서를 Node.js 에 지정한다: `NODE_EXTRA_CA_CERTS=/path/to/ca.pem npm ci`. 그래도 실패하면 npm 의 `cafile` 설정(`npm config set cafile /path/to/ca.pem`)도 시도한다. 다른 도구에 필요한 변수는 [TLS 를 가로채는 망](docs/reproduce.ko.md#tls-를-가로채는-망)에 있다.

결과 파일 형식과 리더보드에 올리는 방법은 https://sca-bench.github.io/ko/docs/evaluate 에 있다. 직접 실행한 도구의 결과를 제출하는 방법(벤더 자체 보고)은 [docs/vendor-submission.ko.md](docs/vendor-submission.ko.md)에 있다.

## 점수 읽기

fixture 는 정답 데이터가 있는 검증 대상 프로젝트다. 평가 항목(axis)은 재는 대상 하나로, 컴포넌트, 라이선스, 취약점 등이다. 회차(round)는 도구 버전과 취약점 DB 를 고정하고 날짜를 정해 도구를 측정한 한 번의 결과다(예: `2026-12`). 등급(grade)은 결과가 어디서 왔는지를 나타낸다(아래 "재현성"). AIBOM 은 AI 모델의 구성 목록이다.

도구 비교의 기준은 F1이다. F1은 정밀도(precision, 보고한 것 중 맞는 비율)와 재현율(recall, 정답 중 찾은 비율)을 합친 값이다. 0에서 1 사이의 값이다. 리더보드의 요약 카드와 생태계별 표는 소수(0.95)로, 전체 지표 표는 백분율(95%)로 보인다. 리더보드에서 일반 점수가 아닌 칸의 뜻은 다음과 같다.

| 리더보드 표시 | 뜻 | 평균 |
|---|---|---|
| 미지원 | 그 검증 대상의 실행 대상이 아니거나 도구가 그 지표를 내지 않음 | 뺀다 |
| `—` | 측정 대상이 아니거나 대조할 대상이 없음 | 뺀다 |
| 0 | 측정 대상인데 찾지 못함 | 0 으로 넣는다 |
| 입력 미지원 n | 도구가 입력을 받지 않는 검증 대상 n개 | 0 으로 넣는다 |
| 부분 실패 | 도구가 스캔 중 실패를 보고해 결과가 일부일 수 있음 | 낸 결과대로 채점 |
| ⚠ | 실행 오류로 점수가 남지 않음 | 뺀다 |
| 실행 오류 n | 다시 실행해도 오류가 난 검증 대상 n개 | 0 으로 넣는다 |

이 수치의 한계는 아래 "측정 범위와 한계"에 있다.

## 왜

SCA, SBOM 도구에 관한 기존 연구는 대부분 한 번 측정한 결과다. 회차마다 갱신하고, 정답 데이터를 쓰며, 컴포넌트, 라이선스, 취약점, 대응, 펌웨어, AIBOM(AI 모델 구성 목록)을 함께 다루는 공개 SCA 리더보드는 찾지 못했다(놓친 것이 있을 수 있다). 이 프로젝트는 그런 리더보드를 목표로 한다. [docs/related-work.ko.md](docs/related-work.ko.md) 참조.

## 방법론 핵심

평가 항목마다 변수를 하나씩 고정한다. lockfile이 있으면 대부분 도구가 같은 컴포넌트 목록을 내 비교가 무의미하므로, 측정하려는 평가 항목에 따라 fixture를 다르게 만든다.
- 컴포넌트 완전성과 과탐: lockfile 없는 소스, 벤더링, 바이너리, 펌웨어에서 측정(도구가 갈리는 입력).
- 라이선스 정확성: 컴포넌트를 고정하고 라이선스로 비교.
- 취약점 정확성과 대응: 취약 버전을 고정하고 DB 스냅샷을 고정해 비교.

정답은 도구 출력이 아니라 실제 빌드, 설치 결과에서 도출한다. 각 정답 파일에 도출 방법과 검토 방법(`derivation`, `review`)을 남긴다. 모든 fixture 는 정답을 보지 않은 독립 재도출로 검증했다. 아직 운영자 밖의 검토자가 확인한 적은 없으며, 근거를 갖춘 이의를 받는다. 취약점 정답이 완전하지 않은 fixture 는 recall 만 채점한다(precision 은 정답이 완전할 때만).

이 선택들이 SCA, SBOM 도구에 관한 기존 연구와 다른 벤치마크에 비해 어떤지는 [docs/related-work.ko.md](docs/related-work.ko.md)에 정리했다.

## 측정 범위와 한계

- 정답: AI 에이전트가 실제 빌드 결과에서 작성하고 분리된 에이전트가 검증했다. 사람이 검토했다고 기록한 정답은 아직 없다.
- ORT: `.ort.yml` 없이 analyzer 와 CycloneDX 리포터만 실행한다. scanner, advisor, evaluator 는 실행하지 않으므로 Go 라이선스처럼 낮은 칸이 있다([docs/tool-settings.ko.md](docs/tool-settings.ko.md)).
- 입력 미지원은 두 가지로 처리한다. 도구가 받지 않는 입력은 0 으로 평균에 넣는다. 정답 파일이 실행 도구 목록(`tools`)을 정한 fixture 에서는 목록에 없는 도구를 그 fixture 의 평균에서 뺀다. 이 목록은 일부 바이너리, 펌웨어, AI 모델 파일, 도달성, 파일 단위 라이선스 fixture 에만 있고. 목록은 운영자가 fixture 마다 정하며, 기록한 근거는 각 정답 파일의 notes 에 있다. 바이너리 fixture 는 문서상 그 입력을 다루는 도구를 넣고(grype 는 컴포넌트를 채점하지 않아 뺀다), 파일 단위 라이선스 fixture 는 파일을 직접 읽는 도구를 넣는다. 도달성 목록은 근거를 기록하지 않아 기준이 정해지지 않았다.
- 종합 점수는 없다(SBOM 품질 표의 종합 행은 예외로, 정답 대조 점수가 아닌 16개 항목의 평균이다). 의존성에서 도구가 값을 가진 열(컴포넌트, 라이선스, 취약점, 대응)이 1~4개로 달라 열 평균이 도구 사이에 비교되지 않기 때문이다. 순위는 열마다 따로 읽는다.
- 일부 채점 규칙은 정확히 맞지 않은 답도 인정한다. 남는 라이선스를 감점하지 않고, 라이선스 패밀리는 `-only` 와 `-or-later`, BSD 절 수, Apache 와 MPL 버전을 구분하지 않으며, 전이 컴포넌트는 버전 없이, CVE 는 패키지 없이 대조한다. 다음 회차에 검토한다([docs/methodology.ko.md](docs/methodology.ko.md)).
- 운영자는 측정 대상 도구 중 하나인 OWASP BomLens 의 메인테이너다(아래 "운영자의 이해관계").

## 구조

```
fixtures/   검증 대상 프로젝트(평가 항목별 전략으로 구성)
expected/   정답 데이터 JSON(fixture별, 실제 빌드 결과에서 도출)
adapters/   도구별 어댑터(공통 출력으로 정규화)
core/       공통 스키마, 식별자 정규화·매칭, 채점 엔진
runner/     실행 오케스트레이션 + 리더보드 생성(CLI)
results/    실행 산출물(원시 출력 + 점수 JSON)
site/       리더보드 정적 사이트(영어 기본, 한국어는 ko/ 아래)
docs/       방법론, 거버넌스, 재현 절차
```

## 실행

공개 결과를 재현하려면 [docs/reproduce.ko.md](docs/reproduce.ko.md)를 따른다. 공개한 원시 출력의 재채점은 Node.js 만 있으면 되고, 다시 측정하려면 그 회차의 취약점 DB 와 도구 버전이 필요하다. 아래 명령은 그날의 최신 DB 로 오픈소스 도구를 돌리므로 재현이 아니라 새 측정이다. Node.js 20 이상, 네트워크, Docker(컨테이너 이미지 fixture 와 BomLens)가 필요하다. `scripts/install-tools.sh` 에는 curl, tar, unzip, Go(osv-scalibr), Java 25(ORT)도 필요하다. fixture 의 정답만 확인하려면 [docs/reviewer-guide.ko.md](docs/reviewer-guide.ko.md)를 본다.

```bash
npm ci
sh scripts/install-tools.sh           # 측정 도구를 tools.lock 의 고정 버전으로 설치(전역 설치와 분리)
sh scripts/install-tools.sh scancode  # ScanCode Toolkit. 파일 단위 라이선스 fixture 에만 필요(Python 필요)
npx tsx runner/cli.ts run [fixture]   # 도구 실행 + 채점 + 리더보드 생성
npx tsx runner/cli.ts site            # results 에서 사이트만 재생성
npx tsx runner/cli.ts site --deploy <dir> --home <url> --home-label <이름>  # 외부 정적 사이트용 묶음(영어 <dir>/, 한국어 <dir>/ko/)
```

도구 버전은 `tools.lock` 이 단일 원천이다. 설치 경로(`~/.local/share/sca-benchmark/tools`, `SCAB_TOOLS_HOME` 으로 변경)가 있으면 러너가 그 `bin` 을 PATH 앞에 두므로, 전역에 다른 버전이 설치돼 있어도 고정 버전으로 측정한다. BomLens 는 `SCAB_BOMLENS_TAG`(예: `1.13.2`)로 이미지 태그를, `SCAB_BOMLENS_SCAN_SH` 로 같은 릴리스의 `scan-sbom.sh` 를 지정한다.

## 재현성

- 재현 가능(Reproducible): 누구나 같은 버전의 도구를 다시 실행할 수 있다(OSS 도구). 같은 판과 같은 회차의 취약점 DB 스냅샷이 있으면 도구가 실시간 데이터를 읽는 경우를 빼고 같은 결과가 나와야 한다. 스냅샷은 CI artifact 라 GitHub 로그인으로 받을 수 있고 90일 뒤 만료된다. 그 뒤에는 `vuln-db restore` 로 일부만 복원할 수 있다([방법론](docs/methodology.ko.md#회차의-db-복원하기)). grype 와 trivy 는 원 배포처가 파일을 보존하는 동안만, OSV 는 Debian 파일을 뺀 선별본만 가능하고 dependency-check 는 불가하다. 같은 판의 도구도 설치해야 하므로 나중에 다시 실행한 결과는 다를 수 있다. 공개한 원시 출력의 재채점(`npm run score`)은 언제든 가능하다. 순서는 [docs/reproduce.ko.md](docs/reproduce.ko.md)에 있다. 공개 리더보드의 순위 표에는 이 등급만 싣는다.
- 벤더 자체 보고(Self-reported): 벤더가 실행해 제출하고, 독립 재현이 안 되면 명시한다. 이 결과(grade 3)는 리더보드의 별도 구간에 두며 재현 가능 결과와 함께 순위를 매기지 않는다.

## 공개 범위

오픈소스로 공개하며 리더보드도 누구나 접근할 수 있게 게시한다. 벤치마크가 직접 측정해 공개하는 결과는 누구나 재현할 수 있는 오픈소스 도구의 것만이다. 라이선스나 계정이 필요한 도구의 결과는 벤더 자체 보고 경로로만 게시하고, 그런 도구의 어댑터와 설정은 비공개 오버레이(gitignore)로 분리한다.

투명성: 점수를 만든 원시 출력(raw)을 `results/public/raw/` 로 공개하고 리더보드의 점수 상세에서 바로 연결한다. 실행 기록(`results/public/run-info.json`: 실행 일자, 취약점 DB 스냅샷, 고정 도구 버전 목록)도 함께 게시한다.

## 운영자의 이해관계

현재 운영자는 측정 대상 도구 중 하나인 OWASP BomLens의 메인테이너다. 측정 결과가 운영자의 도구에 유리하게 기울지 않도록 다음을 지킨다. BomLens 점수를 바꾸는 결정은 외부 검토자의 승인을 받는다([GOVERNANCE.ko.md](GOVERNANCE.ko.md)).

- 평가 항목은 특정 도구의 기능 목록이 아니라 공개 표준(CISA, G7 AI SBOM 최소 요소 등)과 이 저장소의 로드맵에서 고른다. 운영자의 도구가 불리한 평가 항목도 같은 회차에 넣는다.
- 회차 측정은 각 도구의 공개 릴리스를 그대로 쓴다. 측정 결과를 보고 고친 개선분은 다음 회차에 반영하며, 회차 안에서 한 도구만 다시 재지 않는다. 2026-12 회차에는 개선분을 다음 회차에 반영한다는 규칙을 지키지 못했다. 2026-12-16 에 표준 GitHub 러너에서 모든 도구를 다시 측정해 2026-12-14 게시 결과를 대신했고, 이때 쓴 BomLens 1.15.16 에는 게시 결과를 보고 고친 개선이 들어 있다([docs/methodology.ko.md](docs/methodology.ko.md) 의 회차 기록).
- 정답은 도구 출력이 아니라 실제 빌드, 설치 결과로 정하고 각 정답 파일에 도출 절차를 남긴다. 점수를 만든 원시 출력을 모두 공개한다.
- 정답이나 채점에 대한 이의는 이슈 템플릿으로 누구나 제기할 수 있고, 근거가 재현되면 받아들인다(CONTRIBUTING.ko.md).
- 운영자는 공개 fixture 와 공개된 결과를 BomLens 결함을 찾아 고치는 데 쓴다. 예를 들어 BomLens v1.15.14(2026-12)는 2026-12 회차에서 공개 fixture 7개에 처음 드러난 과탐과 미탐을 고쳤다. 다른 메인테이너도 같은 파일과 원시 출력을 쓸 수 있다. 다만 이 때문에 BomLens 가 공개 fixture 에 가장 많이 맞춰진 도구가 되므로, 회차마다 기존 fixture 평균과 그 회차에 새로 넣은 fixture 평균을 나란히 공개한다.

## 기여 (도구 등재, fixture, 정답 이의)

자기 도구를 리더보드에 올리려면 [CONTRIBUTING.ko.md](CONTRIBUTING.ko.md)를 보라. CycloneDX 를 내는 도구는 코드 없이 `adapters/community-tools.json` 한 항목의 PR 로 등재되고, PR 을 열면 CI 가 도구를 실행해 점수를 미리 보여준다. 상용 도구는 벤더가 실행해 제출하는 자체 보고(grade 3) 경로(`docs/vendor-submission.ko.md`)가 있다. fixture 제안과 정답 이의 제기는 이슈 템플릿(도구 등재 요청, fixture 제안, 정답 이의 제기)을 쓴다. 외부 검토자가 하는 일과 시작 방법은 [docs/reviewer-guide.ko.md](docs/reviewer-guide.ko.md)에 있다.

도구별 실행 방식과, 도구 공식 문서가 권장하는 설정을 켜는 선택 프로필(`SCAB_PROFILE=recommended`)은 [docs/tool-settings.ko.md](docs/tool-settings.ko.md)에 있다. 도구 메인테이너가 더 나은 설정을 PR 로 제안하는 것을 환영한다.

## 라이선스

코드는 [Apache License 2.0](LICENSE)(`Apache-2.0`)을 따른다.

`expected/` 의 정답 데이터와 `results/public/` 의 채점 결과(`scores.json`, `outputs.json`, `quality.json`, `run-info.json`)는 [크리에이티브 커먼즈 저작자표시 4.0 국제](https://creativecommons.org/licenses/by/4.0/deed.ko)(`CC-BY-4.0`)를 따른다. 다시 쓰거나 인용할 때는 "SCA Bench (sca-bench)" 와 https://github.com/sca-bench/sca-benchmark 링크, 라이선스 이름을 밝히고, 회차와 도구 버전을 함께 적는다. 자세한 내용은 [expected/README.md](expected/README.md)와 [results/public/README.md](results/public/README.md)에 있다.

다음은 두 라이선스 어느 쪽에도 해당하지 않는다.

- `results/public/raw/` 는 점수를 검증할 수 있도록 각 도구가 낸 출력을 그대로 공개한 것이다. 도구가 데이터 출처에서 옮겨 온 취약점 권고문, 패키지 메타데이터 같은 글이 들어 있어 각 도구와 출처의 조건을 따른다.
- `results/public/submissions/` 는 벤더가 제출한 파일이며 벤더의 조건을 따른다.
- `fixtures/` 안의 제3자 소프트웨어(BusyBox 실행 파일, Go 실행 파일에 들어간 모듈, Gradle Wrapper)는 벤치마크 입력으로만 쓰며 각자 원래 라이선스를 따른다. 목록과 라이선스 원문, BusyBox 대응 소스는 [NOTICE](NOTICE)와 `third_party/` 에 있다.

### 인용 방법

벤치마크 자체를 인용할 때는 [CITATION.cff](CITATION.cff)를 쓴다(GitHub 에서는 "Cite this repository" 로 보인다). 수치를 인용할 때는 "SCA Bench (sca-bench), 회차, 도구와 버전, https://sca-bench.github.io/leaderboard/, CC BY 4.0" 형식으로 적는다. 회차 릴리스 절차는 [docs/release.ko.md](docs/release.ko.md)에 있다.

## 상태

v1 운영 중. 오픈소스 도구 10종을 회차 단위로 측정하고, 결과는 https://sca-bench.github.io/leaderboard/ 에 게시한다. 저장소는 https://github.com/sca-bench/sca-benchmark 다.
