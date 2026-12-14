# app-bookstack

실제 애플리케이션 fixture(원격 소스)다. 코드는 이 저장소에 두지 않는다. 러너가 아래 커밋의 GitHub 압축 파일을 받아 sha256 을 대조한 뒤 풀어서 도구에 넘긴다(`expected/app-bookstack.json` 의 `input.git`). 이 디렉토리에는 출처를 적은 이 README 만 둔다.

- 프로그램: BookStack v26.12(문서 관리 웹 애플리케이션, PHP Laravel), 배포 방식은 릴리스 소스 그대로에 `composer install --no-dev`
- 원 저장소: https://github.com/BookStackApp/BookStack
- 커밋: ff375a7a05f8699b97c7d0013b6148bf9a8453ad (태그 v26.12)
- 압축 파일: https://codeload.github.com/BookStackApp/BookStack/tar.gz/ff375a7a05f8699b97c7d0013b6148bf9a8453ad
- 압축 파일 sha256: 924330a3eb1d19b844cebc4855edf1936f20eedf18ca28ec365c1f9c6bfcdfbf
- 라이선스: MIT
- lockfile: 원 저장소 그대로 composer.lock 과 package-lock.json 이 있다. 빌드된 프런트엔드 묶음(public/dist)과 복사해 둔 TinyMCE(public/libs/tinymce)도 원 저장소에 커밋된 그대로다. 고치거나 뺀 파일은 없다.

입력 경로를 직접 보려면 `npx tsx runner/cli.ts fixture-path app-bookstack` 를 실행한다(받은 사본의 경로를 출력한다).
