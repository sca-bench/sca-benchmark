---
name: 도구 등재 요청
about: SCA 도구를 리더보드에 추가하고 싶을 때
labels: tool-request
---

## 도구 정보

- 도구 이름과 저장소(또는 제품 페이지):
- 라이선스(OSS 인지 상용인지):
- 기여 평가 항목(해당하는 것): 컴포넌트 / 라이선스 / 취약점

## 등재 경로 (하나 선택)

- [ ] OSS 어댑터 기여 — 어댑터 PR 을 직접 보냅니다. CONTRIBUTING.md 의 "OSS 도구" 절과 `.claude/skills/add-adapter` 절차를 참고하세요. 이 이슈에는 도구 소개와 계획만 적어도 됩니다.
- [ ] 벤더 자체 보고 - docs/vendor-submission.md 를 따릅니다. "벤더 자체 보고, 독립 재현 안 됨" 표기와 함께 별도 등급으로 게시됩니다.

## 벤더 자체 보고 제출(해당할 때)

- 대상 회차(예: 2026-12):
- 제출 디렉토리(첨부하거나 링크): `submission.json` 과 fixture 별 raw(CycloneDX JSON 또는 SPDX 2.x JSON)
- `npx tsx runner/cli.ts submission check <dir>` 출력(오류 없이 끝나야 합니다):

```
(여기에 붙여 넣기)
```

- [ ] 모든 fixture 에 같은 설정 하나를 썼습니다(`singleConfiguration: true`, 설정은 `settings` 에 적었습니다).
- [ ] 매니페스트와 원시 출력이 점수와 함께 공개되는 데 동의합니다(`publicationConsent: true`).

## 참고

- CLI 로 누구나 같은 버전을 재현할 수 있는 도구만 "재현 가능" 등급으로 공개 리더보드에 오릅니다.
- 유료 순위는 없습니다. 정답 데이터는 실제 빌드 결과에서 도출하며 특정 도구에 맞추지 않습니다.
