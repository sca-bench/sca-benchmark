---
name: Ground truth dispute / 정답 이의 제기
about: The ground truth data looks wrong / 정답 데이터가 틀렸다고 판단될 때
---

Write in English or Korean. 영어나 한국어로 적어 주세요.

**Fixture / fixture 이름**:

**Item / 항목** (component purl, license or CVE / 컴포넌트 purl, 라이선스, CVE):

**What should change / 바뀌어야 하는 내용**:

**Evidence / 근거** (at least one / 하나 이상):

- Build log, for example `go list -deps`, `mvn dependency:list`, `gradlew dependencies` / 빌드 재현 로그
- Distribution security tracker page / 배포판 보안 트래커
- NVD or OSV entry with the affected version range / 적용 버전 범위가 있는 NVD, OSV 항목
- Header text of the file, for file licenses / 파일 라이선스라면 해당 파일의 헤더 원문

The ground truth is what the actual build ships, and vulnerabilities are judged as of the fixture's `dbSnapshot` date. We reproduce the evidence, then correct the file and rescore, or answer here with the reasons. See "Disputing ground truth" in CONTRIBUTING.md.
정답 기준은 실제 빌드 결과이고, 취약점은 fixture 의 `dbSnapshot` 날짜를 기준으로 판단합니다. 근거를 재현해 확인한 뒤 정답을 고쳐 다시 채점하거나, 이유를 이 이슈에 답합니다. 절차는 CONTRIBUTING.ko.md 의 "정답 이의 제기"에 있습니다.
