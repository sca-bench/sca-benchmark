# 회차 릴리스

[English](release.md) | 한국어

회차마다 이 저장소의 GitHub 릴리스와 DOI 가 붙은 Zenodo 레코드로 게시한다.

## 태그 이름

회차의 첫 릴리스는 `round-YYYY-MM`, 정정 릴리스는 `round-YYYY-MM.1`, `.2` 순서로 붙인다.

회차 이름은 `reports/highlights.json` 과 리더보드에서 이미 쓰는 것과 같다. 정정 날짜 대신 일련번호를 쓰는 것은 하루에 두 번 정정할 수 있고 사람이 날짜를 적지 않아도 되기 때문이다. 새 회차는 fixture 와 정답이 달라져 이전 회차와 호환되는 갱신이 아니므로 시맨틱 버전은 쓰지 않는다.

## 정정

- 릴리스 뒤에 정답이나 게시 점수가 바뀌면 다음 번호의 새 릴리스를 낸다. 회차 안에서 무엇을 정정할 수 있는지는 [GOVERNANCE.ko.md](../GOVERNANCE.ko.md)를 따른다.
- 게시한 릴리스와 태그, 파일은 지우거나 옮기거나 바꾸지 않는다. Zenodo 레코드도 같고, 정정은 레코드의 새 버전으로 올린다.
- 정정하는 PR 에서 `CITATION.cff` 의 `version` 과 `date-released` 를 새 릴리스에 맞춘다. `version` 이 다르면 릴리스 스크립트가 멈춘다.

## 파일

| 파일 | 내용 |
|---|---|
| `sca-bench-<태그>-data.tar.gz` | `expected/`, `reports/`, `results/public/`(원시 출력 포함), `tools.lock`, 방법론, 도구 설정, 운영 규칙, 라이선스, 인용 파일 |
| `sca-bench-<태그>-source.tar.gz` | 태그 커밋의 저장소 전체. fixture 와 함께 제공해야 하는 제3자 소스를 포함한다 |
| `FILES.sha256` | 데이터 묶음 안 모든 파일의 해시 |
| `SHA256SUMS` | 릴리스 파일의 해시 |
| `RELEASE_NOTES.md` | 릴리스 설명에 쓴다 |
| `zenodo-metadata.json` | Zenodo 업로드 화면에 옮겨 적는 값 |

## 취약점 DB 묶음

릴리스 스크립트는 취약점 DB 를 넣지 않는다. 데이터 압축 파일에 든 `reports/vuln-db-archive.json` 에 회차별로 보관 묶음 두 개의 sha256, grype 와 trivy 의 원 배포처 주소와 해시, 복원할 수 없는 것을 적는다. 외부에서 다시 측정하는 데는 조건이 있다. 원 배포처가 grype 와 trivy 파일을 보존하고 있어야 하고, 같은 판의 도구를 설치해야 하며, OSV 파일은 Debian 을 뺀 선별본이다(osv-scanner 는 `image-debian-backport` 를, dependency-check 는 전체를 다시 측정할 수 없다). [방법론](methodology.ko.md#회차의-db-복원하기)을 본다.

새 회차에는 동결한 뒤 다음을 한다.

1. `npx tsx scripts/make-vuln-db-bundle.ts <스냅샷> <출력> <YYYY-MM>` 로 묶음을 만든다. OSV 와 Go DB 만 담고, 뺀 항목을 알려 준다.
2. 목록에 회차를 더한다. 묶음 sha256, `snapshot.json` 의 grype 주소와 해시(`From:`), trivy 해시(`tools.trivy.oci`)와 파일 해시를 적는다.
3. 각 `NOTICE` 의 라이선스를 확인하고 배포할지 정한다. 배포하면 태그를 만들기 전에 릴리스에서 쓰일 주소(`https://github.com/sca-bench/sca-benchmark/releases/download/<태그>/<파일>`)를 `url` 에 적고, 초안 릴리스에 묶음을 첨부한다. 게시한 릴리스에는 파일을 더할 수 없다. 배포하지 않으면 `url` 을 비워 둔다. 정정 릴리스는 첫 릴리스의 주소를 그대로 쓴다.

## 릴리스 만들기

태그까지 받은 공개 저장소의 전체(얕지 않은) 체크아웃에서 실행한다. 스크립트는 커밋된 내용만 읽고, 태그나 게시, 업로드를 하지 않는다.

```bash
npm ci
npx tsx scripts/make-release.ts --out /tmp/release --commit <커밋>
(cd /tmp/release && shasum -a 256 -c SHA256SUMS)
```

회차, 날짜, 도구 버전, DB 스냅샷, 회차 요약, 정정 이력은 `reports/highlights.json`, `results/public/run-info.json`, `tools.lock`, `expected/`, git 이력에서 읽는다. `tools.lock` 과 실행 기록이 다르거나 게시 전 점검 기록이 `outputs.json` 과 맞지 않으면 멈춘다.

같은 커밋과 태그에서 두 번 실행하면 같은 바이트가 나온다. git 이나 Node.js 버전이 다르면 압축과 묶음 구성이 달라질 수 있으므로, 다시 만든 것이 아니라 게시한 `SHA256SUMS` 를 기준으로 삼는다.

그다음 스크립트가 알려 준 태그로 해당 커밋에 초안 릴리스를 만들고, 파일을 모두 올리고, `RELEASE_NOTES.md` 를 설명에 붙인 뒤 확인하고 게시한다. 첫 릴리스 전에 저장소 설정에서 immutable releases 를 켜면 게시한 태그와 파일을 GitHub 가 바꾸지 못하게 막는다.

릴리스 노트는 영어 뒤에 한국어를 두며 다음 순서다. 회차와 최초 게시일, 커밋. 운영자의 이해관계. DB 스냅샷, 실행 기록 날짜, fixture 와 도구 수. 도구 버전. `reports/highlights.json` 의 회차 요약. 직전 릴리스(없으면 최초 게시) 뒤에 정답, 채점 코드, 어댑터, 점수를 바꾼 커밋과 각각 바뀐 점수 행 수. 파일 목록. 라이선스와 인용 방법.

## Zenodo

GitHub 연동이 아니라 Zenodo 웹 화면에서 직접 올린다.

- `SHA256SUMS` 에 적힌 파일은 GitHub 와 Zenodo 에서 같다. 취약점 DB 묶음은 GitHub 에만 둔다. Zenodo 문서에는 연동이 릴리스 첨부 파일을 보관한다는 설명이 없다.
- 연동은 켠 뒤에 만든 릴리스만 가져오고, 메타데이터는 태그 커밋에서 읽는다.
- 게시 전에 DOI 를 예약할 수 있고, 화면에서 자료 유형과 두 라이선스(`apache-2.0`, `cc-by-4.0`)를 지정할 수 있다.

저장소에 `.zenodo.json` 은 두지 않는다. 나중에 연동을 켜면 Zenodo 가 `CITATION.cff` 대신 그 파일을 쓰게 되어 메타데이터 원본이 두 개가 된다. [Zenodo: describe software](https://help.zenodo.org/docs/vcs/describe-software/)와 [create a new upload](https://help.zenodo.org/docs/deposit/create-new-upload/)를 참고한다.
