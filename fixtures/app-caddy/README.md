# app-caddy

실제 애플리케이션 fixture(원격 소스)다. 코드는 이 저장소에 두지 않는다. 러너가 아래 커밋의 GitHub 압축 파일을 받아 sha256 을 대조한 뒤 풀어서 도구에 넘긴다(`expected/app-caddy.json` 의 `input.git`). 이 디렉토리에는 출처를 적은 이 README 만 둔다.

- 프로그램: Caddy v2.11.9(웹 서버), 빌드 대상 `./cmd/caddy`
- 원 저장소: https://github.com/caddyserver/caddy
- 커밋: 0d98caea58f794f88e709b1bef2880996a471bca (태그 v2.11.9)
- 압축 파일: https://codeload.github.com/caddyserver/caddy/tar.gz/0d98caea58f794f88e709b1bef2880996a471bca
- 압축 파일 sha256: 7b8de20699ec38a43c97d70dd5347ed8e19d3db96d0c9d76ded020f018cb6e5e
- 라이선스: Apache-2.0
- lockfile: 원 저장소 그대로 go.mod 와 go.sum 이 있다. 고치거나 뺀 파일은 없다.

입력 경로를 직접 보려면 `npx tsx runner/cli.ts fixture-path app-caddy` 를 실행한다(받은 사본의 경로를 출력한다).
