# 벤더 자체 보고 제출

[English](vendor-submission.md) | 한국어

라이선스나 계정 조건 때문에 우리가 직접 돌리기 어려운 도구가 리더보드에 오르는 경로다. 벤더가 회차의 공개 fixture 에 도구를 직접 돌려 원시 출력을 제출하면, 벤치마크 코드가 채점한다. 개발사나 개발사의 허락을 받은 사람만 제출할 수 있다. 결과는 "벤더 자체 보고, 독립 재현 안 됨" 표기와 함께 별도 등급(grade 3)으로 게시되고, 재현 가능(grade 1) 도구와 함께 순위를 매기지 않는다.

## 시작하기 전에

Git, Node.js 20 이상, 네트워크가 필요하다.

```bash
git clone https://github.com/sca-bench/sca-benchmark.git
cd sca-benchmark
npm install
```

회사망에서 `npm install` 이 인증서 오류로 실패하면 `NODE_EXTRA_CA_CERTS` 에 회사 CA 인증서 파일을 지정해 다시 실행한다. 그래도 실패하면 npm 의 `cafile` 설정(`npm config set cafile /path/to/ca.pem`)도 시도한다. `submission prepare` 는 원격 소스를 내려받으므로 네트워크를 쓰고, 중간 출력 없이 수 분 걸릴 수 있다. 컨테이너 이미지 입력은 `image-ref.txt` 로만 두므로, 스캔하기 전에 Docker 로 그 참조의 이미지를 받는다(`docker pull "$(cat image-ref.txt)"`).

## 어느 회차, 어느 fixture 인가

제출은 측정 회차 하나(예: `2026-12`)를 대상으로 한다. 회차의 fixture 집합은 그 회차에 측정한 공개 fixture 이고, 회차마다 취약점 DB 를 한 날짜로 동결한다(DB 동결일, 리더보드의 취약점 데이터베이스 스냅샷).

- `npx tsx runner/cli.ts submission inputs --out inputs.json` 은 현재 회차의 입력 목록을 낸다. fixture, 입력 종류, 빌드 타깃, 평가 항목, 그리고 입력을 고정한 방법(저장소 경로와 파일 전체의 sha256, 원격 저장소의 커밋과 압축 파일 sha256, 컨테이너 이미지 참조와 sha256 해시)을 담는다.
- `npx tsx runner/cli.ts submission prepare <dir>` 은 모든 입력을 `<dir>/<fixture>/` 에 준비한다. 저장소 안 fixture 는 추적 파일만, 원격 소스는 받아서 sha256 을 대조한 사본, 바이너리와 펌웨어는 파일, 이미지는 `image-ref.txt` 로 둔다. 옆에 `inputs.json` 도 쓴다.
- 제출 기간은 회차 결과를 게시한 날부터 다음 회차 측정을 시작하기 전까지다(측정을 시작하면 `reports/highlights.json` 의 `submissionsClosed` 에 날짜를 적으며, 이 값이 없으면 제출을 받는 중이다). `runDate` 는 DB 동결일과 같거나 그 뒤여야 한다. 마감이 지난 제출은 다음 회차로 넘긴다.

간단한 방법은 `npm run try -- "<명령>" --all` 을 실행한 뒤 `npm run try -- --submit` 을 실행하는 것이다. 매니페스트를 채우고 검사까지 해서 zip 하나를 만든다. 아래는 그 안에 무엇이 들어가는지와 직접 만드는 방법이며, 컨테이너 이미지 결과를 낼 때 필요하다.

## 제출물

`submission.json`(매니페스트)과 fixture 마다 원시 출력 파일 하나를 담은 디렉토리다.

```json
{
  "schema": 1,
  "tool": "example-scanner",
  "version": "4.2.1",
  "round": "2026-12",
  "runDate": "YYYY-MM-DD",
  "environment": "Ubuntu 24.04 x86_64, JDK 21, Node 22",
  "settings": "example-scanner scan <input> --format cyclonedx-json --offline",
  "singleConfiguration": true,
  "axes": ["component", "license", "vulnerability"],
  "inputKinds": ["source", "image"],
  "vulnDbDate": "2026-12-19",
  "contact": "Jane Doe <jane@example.com>",
  "homepage": "https://example.com/scanner",
  "reproduction": "how a license holder reproduces the run",
  "publicationConsent": true,
  "raws": [
    { "fixture": "node-lock", "file": "raw/node-lock.cdx.json", "format": "cyclonedx-json", "sha256": "..." }
  ]
}
```

- 형식은 CycloneDX JSON 또는 SPDX 2.x JSON 이다. SPDX 는 `purl` 외부 참조가 있는 패키지를 컴포넌트로 보고, 라이선스는 `licenseConcluded` 를, 비었거나 NOASSERTION 이면 `licenseDeclared` 를 쓴다. 취약점은 CycloneDX 에서만 읽으므로 `axes` 에 `vulnerability` 가 있으면 모든 fixture 를 CycloneDX 로 낸다(VEX `analysis.state` 가 `not_affected` 면 도달성 판정으로 본다).
- 입력 종류가 같은 fixture 에는 모두 같은 설정을 쓴다. `settings` 에 적고 `singleConfiguration: true` 로 확인한다. 소스 폴더와 JAR 처럼 입력 종류가 다르면 명령이 달라도 된다(우리가 돌리는 도구와 같은 규칙). fixture 마다 설정을 바꾼 결과는 받지 않는다.
- `inputKinds` 에는 도구가 지원하는 입력 종류를 적는다. 적은 종류의 fixture 에 raw 가 없으면 0 점이다(우리가 돌리는 도구와 같은 규칙). 전문 도구용 fixture(파일 단위 라이선스, 도달성, AI 모델 파일)는 raw 를 낸 경우에만 채점한다.
- `runDate` 는 도구를 실행한 날이며 `YYYY-MM-DD` 로 적는다.
- 취약점 평가 항목을 내면 `vulnDbDate` 가 필요하다. 리더보드는 이 날짜와 각 fixture 스냅샷의 차이를 함께 보인다.
- 매니페스트에 raw 마다 sha256 을 적는다. `submission hash <dir>` 이 채운다(매니페스트가 없으면 `raw/<fixture>.<임의>.json` 목록으로 틀을 만든다).

제출 전에 `npx tsx runner/cli.ts submission check <dir>` 를 돌린다. 매니페스트와 raw 를 검사하고, 빠진 fixture 와 읽지 못한 파일을 알리고, 점수 미리보기 표를 낸다. 아무것도 쓰지 않는다. 그다음 "도구 등재 요청" 이슈를 열어 디렉토리를 zip 으로 묶어(또는 링크로) 첨부한다. 같은 검사를 운영진이 다시 돌린다.

## 검증과 게시

1. 운영진이 `submission import <dir>` 로 가져온다. 점수는 벤치마크 코드가 raw 를 다시 채점해 낸다(벤더가 계산한 점수는 받지 않는다). check 오류가 하나라도 있으면 가져오지 않는다.
2. 게시하는 것: 점수, 매니페스트, 원시 출력. 도구 이름, 버전, 회차, 실행일, 설정, 취약점 DB 날짜, "벤더 자체 보고, 독립 재현 안 됨" 배지를 함께 적는다.
3. 점수는 `<tool>@self-reported` 라는 도구 이름으로 저장한다. 그래서 제출이 같은 이름으로 우리가 직접 측정한 행을 덮어쓸 수 없다.
4. 재제출: 한 회차에서는 가장 나중의 유효한 제출이 앞 제출을 대신한다. 앞 제출은 `results/public/submissions/<tool>/<round>/` 에 이력으로 남는다.

## 이의 제기와 중립성

- 정답 데이터에 대한 이의는 "정답 이의 제기" 이슈 템플릿으로, 재현 가능한 근거와 함께 제기한다. 다른 기여자와 같은 경로다.
- 유료 순위는 없다. 제출과 게시는 무료이고 표시 규칙은 다른 도구와 같다.
- 제출 결과가 재현 가능한 도구들과 크게 어긋나면, 운영진이 게시 전에 원인을 확인하고 그 내용을 결과와 함께 적을 수 있다.
