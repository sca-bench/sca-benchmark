---
name: fixture 제안
about: 새 검증 대상(fixture)을 제안할 때
labels: fixture-proposal
---

## 제안

- 어떤 입력인가(생태계, lockfile 유무, 이미지/바이너리 등):
- 측정하는 평가 항목(컴포넌트 / 라이선스 / 취약점 / 대응):
- 왜 도구가 갈리는 입력인가(이 fixture 가 무엇을 변별하는가):

## 정답 큐레이션 계획

정답은 도구 출력이 아니라 사람이 만듭니다. 기준은 "실제 빌드 결과(배포물 구성)"입니다.

- 정답 도출 방법(빌드, 설치, 검증 명령):
- 취약점 평가 항목이라면: 적용 CVE 전수를 담을 수 있는가(vulnComplete), dbSnapshot 기준은?

## 참고

- 평가 항목마다 변수를 하나씩 고정합니다(방법론 참조 — lockfile 이 있으면 대부분 도구가 수렴해 변별력이 없습니다).
- `.claude/skills/add-fixture` 절차와 docs/fixtures.md 의 기존 fixture 설계를 참고하세요.
