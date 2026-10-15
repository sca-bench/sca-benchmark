---
name: 정답 이의 제기
about: 정답 데이터(expected)가 틀렸다고 판단될 때
labels: ground-truth-dispute
---

## 대상

- fixture 이름:
- 항목(컴포넌트 purl, 라이선스, CVE 식별자):
- 주장: (예: "이 CVE 는 이 버전에 적용되지 않는다", "이 컴포넌트는 실제 빌드 결과에 포함된다")

## 근거 (필수 — 아래 중 하나 이상)

정답 기준은 "실제 빌드 결과(배포물 구성)"이고, 취약점은 dbSnapshot 날짜 시점 기준입니다. 판정은 재현 가능한 근거로만 합니다.

- [ ] 빌드 재현 로그(예: `go list -deps`, `mvn dependency:list`, `gradlew dependencies`, 격리 환경 설치 목록)
- [ ] 배포판 보안 트래커(예: Debian security tracker 의 해당 CVE 페이지 링크와 수정 리비전)
- [ ] NVD 또는 OSV 항목(적용 버전 범위, 별칭)
- [ ] 파일 라이선스라면 해당 파일의 헤더 원문

## 처리 절차 (운영진)

1. 근거를 검증한다(제출된 절차를 재현). expected 의 notes 에 기록된 정답 도출 절차가 출발점이다.
2. 인정되면 expected 를 고치고 `score` 로 재채점하며, 변경 근거를 notes 와 PR 에 남긴다.
3. 기각되면 근거와 함께 이슈에 답한다. 판정 기준과 주체는 CONTRIBUTING.md 의 "정답 이의 제기" 절 참조.
