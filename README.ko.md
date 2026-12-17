<img src="docs/assets/logo.svg" alt="SCA Bench 로고" width="64" height="64">

# SCA Bench

[English](README.md) | 한국어

SCA Bench 는 다양한 개발 환경에서 SCA(Software Composition Analysis) 도구가 얼마나 정확한지 정답 데이터(ground truth)로 측정하고 공개 리더보드로 게시하는 중립 벤치마크다. 독립 조직 [sca-bench](https://github.com/sca-bench) 가 운영한다. 리더보드는 https://sca-bench.github.io/leaderboard/ 에 있다.

## 내 도구 평가하기

지금 쓰는 SCA 도구를 상용이든 오픈소스든 내 컴퓨터에서 채점해 공개 도구와 비교할 수 있다. 벤치마크는 결과를 외부로 보내지 않는다. Node.js 20 이상이 필요하다.

```bash
npm install
npm run try -- "my-tool scan {src} --format cyclonedx-json -o {out}"   # 명령줄로 실행하는 도구
npm run try                                                            # 웹 화면만 있는 도구: 출력되는 안내를 따른다
```

결과 파일 형식과 리더보드에 올리는 방법: https://sca-bench.github.io/ko/docs/evaluate

## 왜

SCA, SBOM 도구에 관한 기존 연구는 대부분 한 번 측정한 결과다. 회차마다 갱신하고, 정답 데이터를 쓰며, 컴포넌트, 라이선스, 취약점, 대응, 펌웨어, AIBOM 을 함께 다루는 공개 SCA 리더보드는 찾지 못했다(놓친 것이 있을 수 있다). 이 프로젝트는 그런 리더보드를 목표로 한다. [docs/related-work.ko.md](docs/related-work.ko.md) 참조.

## 방법론 핵심

평가 항목마다 변수를 하나씩 고정한다. lockfile이 있으면 대부분 도구가 같은 컴포넌트 목록을 내 비교가 무의미하므로, 측정하려는 평가 항목에 따라 fixture를 다르게 만든다.
- 컴포넌트 완전성과 과탐: lockfile 없는 소스, 벤더링, 바이너리, 펌웨어에서 측정(도구가 갈리는 입력).
- 라이선스 정확성: 컴포넌트를 고정하고 라이선스로 비교.
- 취약점 정확성과 대응: 취약 버전을 고정하고 DB 스냅샷을 고정해 비교.

정답은 도구 출력이 아니라 실제 빌드, 설치 결과에서 도출한다. 각 정답 파일에 도출 방법과 검토 방법(`derivation`, `review`)을 남긴다. 모든 fixture 는 정답을 보지 않은 독립 재도출로 검증했다. 아직 운영자 밖의 검토자가 확인한 적은 없으며, 근거를 갖춘 이의를 받는다. 취약점 정답이 완전하지 않은 fixture 는 recall 만 채점한다(precision 은 정답이 완전할 때만).

이 선택들이 SCA, SBOM 도구에 관한 기존 연구와 다른 벤치마크에 비해 어떤지는 [docs/related-work.ko.md](docs/related-work.ko.md)에 정리했다.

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

```bash
npm install
sh scripts/install-tools.sh           # 측정 도구를 tools.lock 의 고정 버전으로 설치(전역 설치와 분리)
npx tsx runner/cli.ts run [fixture]   # 도구 실행 + 채점 + 리더보드 생성
npx tsx runner/cli.ts site            # results 에서 사이트만 재생성
npx tsx runner/cli.ts site --deploy <dir> --home <url> --home-label <이름>  # 외부 정적 사이트용 묶음(영어 <dir>/, 한국어 <dir>/ko/)
```

도구 버전은 `tools.lock` 이 단일 원천이다. 설치 경로(`~/.local/share/sca-benchmark/tools`, `SCAB_TOOLS_HOME` 으로 변경)가 있으면 러너가 그 `bin` 을 PATH 앞에 두므로, 전역에 다른 버전이 설치돼 있어도 고정 버전으로 측정한다. BomLens 는 `SCAB_BOMLENS_TAG`(예: `1.13.2`)로 이미지 태그를, `SCAB_BOMLENS_SCAN_SH` 로 같은 릴리스의 `scan-sbom.sh` 를 지정한다.

## 재현성

- 재현 가능(Reproducible): 누구나 같은 버전으로 다시 실행해 같은 결과를 얻는다(OSS 도구). 공개 리더보드는 이 등급만 싣는다.
- 벤더 자체 보고(Self-reported): 벤더가 실행해 제출하고, 독립 재현이 안 되면 명시한다.

## 공개 범위

오픈소스로 공개하며 리더보드도 누구나 접근할 수 있게 게시한다. 공개물에는 누구나 재현할 수 있는 오픈소스 도구의 결과만 싣는다. 라이선스나 계정이 필요한 도구는 벤더 자체 보고 경로로만 게시하고, 그런 도구의 어댑터와 설정은 비공개 오버레이(gitignore)로 분리한다.

투명성: 점수를 만든 원시 출력(raw)을 `results/public/raw/` 로 공개하고 리더보드의 점수 상세에서 바로 연결한다. 실행 기록(`results/public/run-info.json` — 실행 일자, 취약점 DB 스냅샷, 고정 도구 버전 목록)도 함께 게시한다.

## 운영자의 이해관계

현재 운영자는 측정 대상 도구 중 하나인 OWASP BomLens의 메인테이너다. 측정 결과가 운영자의 도구에 유리하게 기울지 않도록 다음을 지킨다. BomLens 점수를 바꾸는 결정은 외부 검토자의 승인을 받는다([GOVERNANCE.ko.md](GOVERNANCE.ko.md)).

- 평가 항목은 특정 도구의 기능 목록이 아니라 공개 표준(CISA, G7 AI SBOM 최소 요소 등)과 이 저장소의 로드맵에서 고른다. 운영자의 도구가 불리한 평가 항목도 같은 회차에 넣는다.
- 회차 측정은 각 도구의 공개 릴리스를 그대로 쓴다. 측정 결과를 보고 고친 개선분은 다음 회차에 반영하며, 회차 안에서 한 도구만 다시 재지 않는다.
- 정답은 도구 출력이 아니라 실제 빌드, 설치 결과로 정하고 각 정답 파일에 도출 절차를 남긴다. 점수를 만든 원시 출력을 모두 공개한다.
- 정답이나 채점에 대한 이의는 이슈 템플릿으로 누구나 제기할 수 있고, 근거가 재현되면 받아들인다(CONTRIBUTING.ko.md).
- 운영자는 공개 fixture 와 공개된 결과를 BomLens 결함을 찾아 고치는 데 쓴다. 예를 들어 BomLens v1.15.14(2026-12)는 2026-12 회차에서 공개 fixture 7개에 처음 드러난 과탐과 미탐을 고쳤다. 다른 메인테이너도 같은 파일과 원시 출력을 쓸 수 있다. 다만 이 때문에 BomLens 가 공개 fixture 에 가장 많이 맞춰진 도구가 되므로, 회차마다 기존 fixture 평균과 그 회차에 새로 넣은 fixture 평균을 나란히 공개한다.

## 기여 (도구 등재, fixture, 정답 이의)

자기 도구를 리더보드에 올리려면 [CONTRIBUTING.ko.md](CONTRIBUTING.ko.md)를 보라 — CycloneDX 를 내는 도구는 코드 없이 `adapters/community-tools.json` 한 항목의 PR 로 등재되고, PR 을 열면 CI 가 도구를 실행해 점수를 미리 보여준다. 상용 도구는 자체 보고(grade 3) 경로(`docs/vendor-submission.ko.md`)가 있다. fixture 제안과 정답 이의 제기는 이슈 템플릿(도구 등재 요청, fixture 제안, 정답 이의 제기)을 쓴다. 외부 검토자가 하는 일과 시작 방법은 [docs/reviewer-guide.ko.md](docs/reviewer-guide.ko.md)에 있다.

도구별 실행 방식과, 도구 공식 문서가 권장하는 설정을 켜는 선택 프로필(`SCAB_PROFILE=recommended`)은 [docs/tool-settings.ko.md](docs/tool-settings.ko.md)에 있다. 도구 메인테이너가 더 나은 설정을 PR 로 제안하는 것을 환영한다.

## 라이선스

코드는 [Apache License 2.0](LICENSE)(`Apache-2.0`)을 따른다.

`expected/` 의 정답 데이터와 `results/public/` 의 채점 결과(`scores.json`, `outputs.json`, `quality.json`, `run-info.json`)는 [크리에이티브 커먼즈 저작자표시 4.0 국제](https://creativecommons.org/licenses/by/4.0/deed.ko)(`CC-BY-4.0`)를 따른다. 다시 쓰거나 인용할 때는 "SCA Bench (sca-bench)" 와 https://github.com/sca-bench/sca-benchmark 링크, 라이선스 이름을 밝히고, 회차와 도구 버전을 함께 적는다. 자세한 내용은 [expected/README.md](expected/README.md)와 [results/public/README.md](results/public/README.md)에 있다.

다음은 두 라이선스 어느 쪽에도 해당하지 않는다.

- `results/public/raw/` 는 점수를 검증할 수 있도록 각 도구가 낸 출력을 그대로 공개한 것이다. 도구가 데이터 출처에서 옮겨 온 취약점 권고문, 패키지 메타데이터 같은 글이 들어 있어 각 도구와 출처의 조건을 따른다.
- `results/public/submissions/` 는 벤더가 제출한 파일이며 벤더의 조건을 따른다.
- `fixtures/` 안의 제3자 소프트웨어(BusyBox 실행 파일, Go 실행 파일에 들어간 모듈, Gradle Wrapper)는 벤치마크 입력으로만 쓰며 각자 원래 라이선스를 따른다. 목록과 라이선스 원문, BusyBox 대응 소스는 [NOTICE](NOTICE)와 `third_party/` 에 있다.

## 상태

v1 운영 중. 오픈소스 도구 10종을 회차 단위로 측정하고, 결과는 https://sca-bench.github.io/leaderboard/ 에 게시한다. 저장소는 https://github.com/sca-bench/sca-benchmark 다.
