# 외부 검토자 안내

[English](reviewer-guide.md) | 한국어

SCA Bench 의 외부 검토자가 하는 일과 첫 검토를 시작하는 방법이다. 역할과 권한은 [GOVERNANCE.ko.md](../GOVERNANCE.ko.md)가 정한다.

## 검토자가 필요한 이유

운영자는 측정 대상 도구인 OWASP BomLens 의 메인테이너다. 정답 데이터는 AI 에이전트가 실제 빌드 결과로 작성하고 다른 에이전트가 따로 확인했으며, 사람이 검토했다고 기록된 정답은 아직 없다. 검토자는 정답이 맞는지, 운영자의 결정이 한 도구에 유리하지 않은지 확인한다.

## 하는 일

| 일 | 내용 |
|---|---|
| 정답 검토 | fixture 를 골라 정답이 실제 빌드 결과와 맞는지 확인한다 |
| 변경 승인 | BomLens 점수나 운영 규칙을 바꾸는 PR 을 읽고 승인하거나 반대한다 |
| 이의 판정 | 정답 이의 제기가 들어오면 근거를 보고 의견을 낸다 |

## 시작하기 전에

1. 측정 대상 도구와 이해관계가 있는지 운영자에게 알린다. 예를 들어 그 도구를 개발하거나 판매하는 일에 참여하고 있으면 외부 검토자가 될 수 없다.
2. 이름, 소속, 임기를 GOVERNANCE 문서에 공개하는 데 동의하는지 알린다. 동의하기 전에는 적지 않는다.
3. 검토 의견을 남길 GitHub 계정을 알린다.

## 첫 정답 검토

작은 fixture 인 `java-maven` 으로 시작하기를 권한다. 정답 컴포넌트가 13개다.

1. [fixtures/java-maven/pom.xml](../fixtures/java-maven/pom.xml)을 읽고 배포물에 들어갈 라이브러리를 생각해 본다.
2. [expected/java-maven.json](../expected/java-maven.json)을 연다. `components` 가 정답 목록이고, `notes` 에 그렇게 정한 이유가, `derivation` 에 만든 방법이 있다.
3. 다음을 확인한다.
   - 배포물에 들어가는데 빠진 컴포넌트나, 들어가지 않는데 적힌 컴포넌트가 있는가
   - 버전과 라이선스가 맞는가
   - 적힌 취약점이 해당 버전에 실제로 적용되는가. `vulnComplete` 가 true 가 아니면 취약점 목록은 일부만 담은 것이므로, 적힌 항목만 확인한다
   - `notes` 의 설명이 이해되고 근거가 충분한가
4. 빌드를 직접 다시 해 보려면 Node.js 와 Docker 가 있는 컴퓨터에서 다음을 실행한다. 정답과 같으면 `✓ java-maven` 이 나온다.

   ```bash
   git clone https://github.com/sca-bench/sca-benchmark.git
   cd sca-benchmark
   npm install
   npx tsx runner/cli.ts truth-check java-maven
   ```

   빌드로 나온 목록만 보려면 `sh truth/java-maven/derive.sh` 를 실행한다. 두 명령은 컴포넌트와 버전만 확인하며, 라이선스와 취약점은 확인하지 않는다. 취약점은 정답 컴포넌트를 회차의 동결 OSV DB 로 조회하는 `npx tsx runner/cli.ts truth-check --vulns java-maven --db <스냅샷>` 으로 확인한다. 이 명령은 정답 컴포넌트와 OSV 안에서만 확인하므로, 정답에서 빠진 컴포넌트나 OSV 밖의 기록은 잡지 못한다. 이 명령에는 그 스냅샷이 있어야 한다(방법론의 "동결 OSV DB 로 취약점 정답 대조하기" 절 참조). Android fixture(`android-app`, `android-flavor`)는 직접 빌드한 SDK 이미지가 필요하고, 이미지가 없으면 명령이 빌드 방법을 안내한다.

## 검토 의견 남기기

문제가 없으면 [새 이슈](https://github.com/sca-bench/sca-benchmark/issues/new)를 열어 아래 내용을 적는다. 운영자가 정답 파일의 `review` 에 사람이 검토했다고 기록한다.

```
정답 검토: java-maven
확인한 커밋: (git rev-parse HEAD 의 값, 또는 GitHub 화면에서 본 커밋)
확인한 항목: 컴포넌트, 버전, 라이선스, 취약점 가운데 확인한 것
확인한 방법: 파일만 읽음, 또는 truth-check 실행
결과: 이상 없음
```

틀린 곳이 있으면 이슈 템플릿 "정답 이의 제기"에 근거와 함께 적는다. 일부만 확인했어도 확인한 범위를 적으면 된다.

## PR 승인하기

BomLens 점수나 운영 규칙에 영향을 주는 변경은 외부 검토자 1명 이상의 승인이 필요하다. 승인은 PR 에 댓글로 남긴다. 찬성하면 "외부 검토자로서 승인합니다"와 확인한 내용을 적고, 반대하면 이유를 적는다.

검토자가 정해지기 전에 병합한 변경은 소급해 승인을 받는다. 2026-12-27 기준으로 다음 PR 이 기다리고 있다.

- [#22](https://github.com/sca-bench/sca-benchmark/pull/22): 메인테이너 개별 통지를 2027년 하반기에 시작한다(이 계획은 2026-12-18 에 철회했다. GOVERNANCE 의 "메인테이너 의견 요청")
- [#26](https://github.com/sca-bench/sca-benchmark/pull/26): 2026-12 회차 결과를 검토 기간 없이 게시한다
- [#27](https://github.com/sca-bench/sca-benchmark/pull/27): 운영자 이해관계 설명에 기존 fixture 와 새 fixture 의 평균 비교를 적는다
- [#29](https://github.com/sca-bench/sca-benchmark/pull/29): 자체 보고 제출의 기간과 자격, 외부 검토자 수를 바꾼다
- [#31](https://github.com/sca-bench/sca-benchmark/pull/31): 2026-12 회차의 실행 오류와 채점 오류 정정. BomLens 의 app-caddy 점수가 바뀐다
- [#34](https://github.com/sca-bench/sca-benchmark/pull/34): BomLens 어댑터 변경(실행 진단 기록)이 들어 있다. 점수 변화는 없다

최신 목록은 [pending external review 검색](https://github.com/sca-bench/sca-benchmark/pulls?q=is%3Apr+%22pending+external+review%22)에서 볼 수 있다.

## 궁금한 점

이슈로 묻는다. 정답을 정하는 기준은 [방법론](methodology.ko.md)에, fixture 별 설명은 [fixture 목록](fixtures.ko.md)에 있다.
