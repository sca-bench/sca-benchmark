# app-saleor

실제 애플리케이션 fixture(원격 소스)다. 코드는 이 저장소에 두지 않는다. 러너가 아래 커밋의 GitHub 압축 파일을 받아 sha256 을 대조한 뒤 풀어서 도구에 넘긴다(`expected/app-saleor.json` 의 `input.git`). 이 디렉토리에는 출처를 적은 이 README 만 둔다.

- 프로그램: Saleor 3.23.54(Django 기반 전자상거래 GraphQL 서버), Python 3.12
- 원 저장소: https://github.com/saleor/saleor
- 커밋: 1353a8ef2334c2e62d10fe0396e9147f1e34a8bb (태그 3.23.54)
- 압축 파일: https://codeload.github.com/saleor/saleor/tar.gz/1353a8ef2334c2e62d10fe0396e9147f1e34a8bb
- 압축 파일 sha256: 893979729c8489efea68b3990ecc6f5bb9ede2e1a4c7189a592eefb802659d78
- 라이선스: BSD-3-Clause
- lockfile: 원 저장소 그대로 pyproject.toml 과 uv.lock 이 있다. 화면 쪽 도구용 package.json 과 package-lock.json 도 그대로 있다. 고치거나 뺀 파일은 없다.

입력 경로를 직접 보려면 `npx tsx runner/cli.ts fixture-path app-saleor` 를 실행한다(받은 사본의 경로를 출력한다).
