# 도구 추가 기여 가이드

[English](CONTRIBUTING.md) | 한국어

sca-benchmark 리더보드에 SCA 도구를 추가하는 방법이다.

## 모델: 기여로 통합, 비공개 검증 fixture 로 확인

AI 모델 리더보드의 중앙 자동 평가형(Hugging Face Open LLM Leaderboard)과 비공개 문제 검증형(SWE-bench)을 결합한다. SCA 도구는 결정적이고 실행 코드라, 모델 파일 제출이 아니라 어댑터 기여로 통합한다.

## OSS 도구 (grade 1, 공개 리더보드)

도구가 CycloneDX(JSON)를 낸다면 코드 없이 등재된다. `adapters/community-tools.json` 에 한 항목을 추가해 PR 을 보내면 된다(직접 PR 이 어려우면 이슈 템플릿 "도구 등재 요청"에 같은 내용을 적어도 된다).

```json
{
  "tool": "example-sca",
  "kinds": ["source"],
  "produces": ["component", "license"],
  "install": "curl -sSfL https://example.com/install.sh | sh",
  "cmd": "example-sca scan {src} -o {out} --format cyclonedx-json",
  "output": "file"
}
```

| 필드 | 뜻 |
|---|---|
| `tool` | 도구 이름(소문자, `[a-z0-9._-]`) — 리더보드 표기와 raw 파일명에 쓴다 |
| `kinds` | 지원 입력 종류: `source`, `image`, `binary`, `firmware`, `sbom` |
| `produces` | 평가 항목(생략 시 `component`, `license`). 생성 도구는 취약점 평가 항목에서 채점되지 않는다 |
| `install` | 도구 설치 명령 — PR 미리보기 CI 가 ubuntu 러너에 설치할 때만 쓴다 |
| `cmd` | 실행 명령. 첫 토큰이 실행 파일, `{src}` 는 스캔 대상 경로, `{out}` 은 출력 파일 경로 |
| `cmdByKind` | (선택) 입력 종류별 명령. 없으면 `cmd` 를 쓴다 |
| `output` | `stdout`(기본) 또는 `file`(`{out}` 경로에 CycloneDX 를 쓰는 도구) |

흐름: ① manifest 항목 PR → ② CI 가 도구를 설치해 전체 fixture 에 실행하고 점수를 PR 체크의 잡 요약에 표로 보여준다(참고치 — 취약점 평가 항목은 동결 DB 미적용) → ③ 머지 후 운영자가 공식 전체 실행으로 리더보드에 반영한다. CLI 로 누구나 같은 버전으로 재현되면 grade 1(재현 가능)이다.

추가한 항목을 내 컴퓨터에서 시험하려면 `npx tsx runner/cli.ts run --only <도구>` 를 실행한다. 이 명령은 `results/` 와 `site/` 의 파일도 바꾼다. 이 파일들은 커밋하지 않고 `git restore results site && git clean -fd results` 로 되돌린 뒤, 추가한 항목만 PR 로 보낸다.

CycloneDX 를 내지 않거나 특별한 빌드 준비가 필요한 도구만 전용 어댑터를 쓴다: `adapters/<tool>.ts` 에 `Adapter` 를 구현하고(`run` 이 `ToolOutput` 반환, 짧은 예는 `adapters/syft.ts`) `runner/registry.ts` 에 등록해 PR 을 보낸다.

### 비공개 검증 fixture (과적합 방지)

공개 fixture 와 같은 유형의 비공개 fixture(`fixtures/holdout/`, 정답은 `expected/holdout/` — 둘 다 gitignore)를 운영자가 별도로 유지한다. `npx tsx runner/cli.ts run --holdout` 으로 같은 도구들을 실행해 같은 평가 항목을 채점하고, 결과는 `results/private/holdout-scores.json` 에만 남는다(공개 리더보드에 올리지 않음). 비공개 리더보드가 도구별로 공개 fixture 평균과 비공개 검증 평균을 나란히 보여, 공개 평균이 비공개 검증보다 뚜렷이 높으면(0.2 이상) 과적합 신호로 표시한다. 비공개 검증 fixture 의 입력과 정답, 개별 점수는 공개하지 않는다 — 공개하면 과적합 방지 효과가 사라진다.

나중에 내용이 바뀌지 않았음을 확인할 수 있도록, 회차 측정 전에 비공개 검증 fixture 마다 파일 수와 묶음 해시를 `results/public/holdout-hashes.json` 으로 공개하고 `run-info.json` 에 그 파일의 sha256 을 남긴다. 각 fixture 는 2회차 동안 쓴 뒤 공개 fixture 로 전환하며, 이때 `npx tsx runner/cli.ts holdout-hashes verify` 로 처음 공개한 해시와 같은지 확인한다(방법론의 회차마다 fixture 점검 절 참조).

## 상용 도구

라이선스상 결과를 공개·재현하기 어렵다. 두 경로가 있다.

1. **벤더 자체 보고(grade 3, self-reported)**: 표준 fixture 의 원시 출력을 정해진 형식으로 제출하면, 운영진이 벤치마크 채점 코드로 재채점해 "독립 재현 안 됨" 표기와 함께 게시한다. 제출물과 검증, 게시 규칙은 `docs/vendor-submission.ko.md` 에 있다. `runner/cli.ts submission inputs` 와 `submission prepare` 로 회차 입력을 받고, `submission check` 로 제출물을 검사하고 점수를 미리 본 뒤 이슈 템플릿 "도구 등재 요청"을 연다.
2. **라이선스 보유자 비공개 실행**: `adapters/private` 오버레이로 자기 환경에서 실행할 수 있다. 그 결과는 공개 리더보드에 올리지 않는다.

## 정답 이의 제기

정답 데이터(expected)가 틀렸다고 판단되면 이슈 템플릿 "정답 이의 제기"로 근거와 함께 제기한다.

- 판정 기준: 정답 기준은 실제 빌드 결과(배포물 구성)이고 취약점은 dbSnapshot 날짜 시점 기준이다. 판정은 재현 가능한 근거(빌드 재현 로그, 배포판 보안 트래커, NVD/OSV, 파일 헤더 원문)로만 한다. 각 expected 의 notes 에 기록된 정답 도출 절차가 검증의 출발점이다.
- 판정 주체: 벤치마크 운영진(sca-bench 조직의 저장소 메인테이너). 운영자의 이해관계에 걸린 이의는 외부 검토자가 승인한다([GOVERNANCE.ko.md](GOVERNANCE.ko.md)). 벤더도 같은 경로와 기준으로 제기한다.
- 인정 시: expected 수정과 재채점(`score`), 변경 근거를 notes 와 PR 에 기록. 기각 시: 근거와 함께 이슈에 답한다.

## 중립성 원칙

- 유료 순위 없음.
- 정답은 도구 출력이 아니라 실제 빌드, 설치 결과에서 도출한다.
- 벤더 제출은 self-reported 로 명시한다.
- 원시 출력을 공개한다(투명성): 리더보드의 점수 상세마다 그 점수를 만든 raw(`results/public/raw/`)로 연결되고, 실행 기록(`results/public/run-info.json` — 실행 일자, 취약점 DB 스냅샷)을 함께 게시한다. PR 미리보기 CI 의 실행 로그도 공개다.

## 새 fixture 기여

도구 어댑터와 별개로 fixture 기여도 환영한다. `fixtures/<name>/` 에 프로젝트를 두고 `expected/<name>.json` 에 정답을 작성한다(어떤 평가 항목을 재는지에 따라 lockfile 노출 여부를 정한다). 기존 fixture 의 설계는 [docs/fixtures.ko.md](docs/fixtures.ko.md)에 있다.

## 채점 코드·정답 변경 시 점수 재생성

채점 로직(`core/`)이나 정답(`expected/`)을 바꾸는 PR 은 같은 PR 에서 `npm run score` 로 `results/public/{scores,outputs}.json` 을 재생성해 함께 커밋한다. CI 의 골든 재채점 테스트가 "보존된 raw 재채점 == 커밋된 점수"를 검사하므로, 재생성을 빠뜨리면 테스트가 실패한다.
