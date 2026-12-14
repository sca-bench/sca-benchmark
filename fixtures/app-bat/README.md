# app-bat

실제 애플리케이션 fixture(원격 소스)다. 코드는 이 저장소에 두지 않는다. 러너가 아래 커밋의 GitHub 압축 파일을 받아 sha256 을 대조한 뒤 풀어서 도구에 넘긴다(`expected/app-bat.json` 의 `input.git`). 이 디렉토리에는 출처를 적은 이 README 만 둔다.

- 프로그램: bat v0.27.0(cat 대체 명령), 빌드 대상 `cargo build --release --locked`(기본 기능, x86_64-unknown-linux-gnu)
- 원 저장소: https://github.com/sharkdp/bat
- 커밋: a1a7917e6bdceb8ba0563254b339935df914c9db (태그 v0.27.0)
- 압축 파일: https://codeload.github.com/sharkdp/bat/tar.gz/a1a7917e6bdceb8ba0563254b339935df914c9db
- 압축 파일 sha256: 756277d3c7a0f39bc1264010ecab500974e9d4a830377c19ddfbdf4aca0af84d
- 라이선스: MIT OR Apache-2.0
- lockfile: 원 저장소 그대로 Cargo.toml 과 Cargo.lock 이 있다. 고치거나 뺀 파일은 없다. 구문 강조 정의와 테마(assets/syntaxes, assets/themes)는 git 하위 모듈이라 압축 파일에 없지만, 빌드에 쓰는 미리 만든 묶음(assets/*.bin)은 들어 있다.

입력 경로를 직접 보려면 `npx tsx runner/cli.ts fixture-path app-bat` 를 실행한다(받은 사본의 경로를 출력한다).
