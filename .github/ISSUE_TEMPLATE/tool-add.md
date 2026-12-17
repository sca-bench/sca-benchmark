---
name: Tool listing request / 도구 등재 요청
about: Put an SCA tool on the leaderboard / SCA 도구를 리더보드에 올리고 싶을 때
---

Write in English or Korean. 영어나 한국어로 적어 주세요.

**Tool and link / 도구 이름과 링크**:

**Who you are / 도구와의 관계** (maintainer, vendor, user / 메인테이너, 개발사, 사용자):

Choose one and delete the other. 해당하는 것 하나만 남기세요.

### Open source, anyone can run it / 누구나 실행할 수 있는 오픈소스

Install and run commands. We run the tool, so no results are needed. You can also send a PR: see CONTRIBUTING.md.
설치 명령과 실행 명령을 적어 주세요. 측정은 저희가 하므로 결과는 필요 없습니다. PR 로 보내는 방법은 CONTRIBUTING.ko.md 에 있습니다.

```
install:
run:
```

### Needs a license or an account / 라이선스나 계정이 필요한 도구

Only the vendor, or someone the vendor has authorized, can submit results.
결과는 개발사나 개발사의 허락을 받은 사람만 제출할 수 있습니다.

Drag `my-eval/submission.zip` here. `npm run try -- --submit` builds and checks it, so nothing else is needed. The scores and raw outputs are published and labeled as self-reported.
`my-eval/submission.zip` 을 여기에 끌어다 놓으세요. `npm run try -- --submit` 이 만들고 검사한 파일이라 더 적을 것은 없습니다. 점수와 원시 출력은 "벤더 자체 보고"로 표시해 공개합니다.
