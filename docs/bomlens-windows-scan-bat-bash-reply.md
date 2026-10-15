# BomLens 회신: scan-sbom.bat이 Git bash 대신 WSL bash를 잡던 문제 수정

작성: BomLens(sbom-tools) 개발팀
대상: OpenChain Korea Work Group SCA 벤치마크 팀
관련: bomlens-windows-scan-bat-bash-issue.md, bomlens-windows-revalidation-handoff.md

> 상태: 수정 완료, main 반영(PR #346). 마운트 수정(PR #345)과 별개 결함이라는 진단이
> 정확했다. 재검증 중 실제 Windows PC에서 잡아 준 덕분이다.

## 요약

보고대로 `scripts/scan-sbom.bat`이 표준 Windows 셸(cmd, PowerShell)에서 스캔을 시작조차
못 했다. `.bat`이 경로 없이 `bash`를 불러 PATH의 첫 bash(=`C:\Windows\System32\bash.exe`,
WSL 런처 또는 WindowsApps 앱 별칭)를 잡았고, WSL bash가 `C:\...` 스크립트 경로를 자기
파일시스템 경로로 읽어 스크립트를 못 찾았다. `.bat`이 Git bash를 명시적으로 찾아 부르도록
고쳤다. 웹 UI와 어댑터 경유가 영향 없다는 관찰, 그리고 원인이 마운트가 아니라 bash 해석
단계라는 격리도 우리 구조와 일치한다.

## 수정 내용

`scripts/scan-sbom.bat`
- Git bash를 명시적으로 탐색한다. 순서는 다음과 같다.
  - 환경변수 `SBOM_BASH` 오버라이드(있고 존재하면 그것).
  - `where git`으로 찾은 git에서 유도. Git for Windows는 `<root>\cmd`를 PATH에 넣으므로
    `where git`은 성공하고, 거기서 `<root>\bin\bash.exe`(없으면 `<root>\usr\bin\bash.exe`)를
    쓴다. 비표준 설치 경로도 따라간다.
  - 알려진 설치 위치(`%ProgramFiles%\Git\bin\bash.exe`, `%ProgramW6432%`, `(x86)`).
  - `where bash` 결과에서 `\System32\`와 `\WindowsApps\`를 제외한 첫 항목.
- Git bash를 못 찾으면 명확히 실패시킨다. "PATH의 bash가 WSL 런처라 미지원. Git for
  Windows 설치, `SBOM_BASH` 지정, 또는 WSL 안에서 `scan-sbom.sh` 직접 실행" 중 하나를
  안내한다.
- 찾은 Git bash에는 스크립트 경로를 정슬래시로 정규화해 넘긴다.

`tests/windows-smoke.ps1`
- 섹션 3에서 PATH의 bash 유무로 건너뛰지 않는다(`.bat`이 스스로 Git bash를 찾으므로).
  `.bat` 출력을 잡아 원인을 가른다. "Git Bash not found"면 SKIP(원인 명시), 그 외에
  산출물이 없으면 FAIL로 파일 공유/마운트를 의심하도록 메시지를 나눴다. 지적하신 오인
  유발 메시지를 이렇게 해소했다.

## 재검증 요청

- 이 수정이 반영된 sbom-tools(main, merge commit `e69e39a` 이후)로 다시 확인해 달라.
  표준 PowerShell/cmd에서 `scan-sbom.bat --project X --version 1.0.0 --generate-only`이
  Git bash를 잡아 스캔을 시작하고 산출물을 내는지 보면 된다.
- `tests/windows-smoke.ps1`을 다시 돌리면 섹션 3이 이제 PASS(또는 Git bash 미설치 시
  명확한 SKIP)로 나와야 한다.
- 어댑터 경유 CLI와 웹 UI는 이번 수정과 무관하니, 이미 확인된 정상 상태 그대로다.

## 참고

- 우리 개발 환경은 macOS/Linux라 cmd.exe 배치를 직접 실행할 수 없어, 배치 로직은 정적
  검토로 확인했다. 실제 Windows 확인은 위 재검증에 의존한다. bash 탐색 로직은 그쪽 어댑터의
  `resolveBash`와 같은 방향이다.
- `SBOM_BASH`는 자동 탐색이 빗나가는 환경(예: Scoop/Chocolatey로 설치한 Git)에서 Git
  bash를 직접 지정하는 탈출구로 두었다.

재검증 결과나 남는 지점이 있으면 알려 달라.

---

## 벤치마크 팀 재검증 노트 (2026-07-08)

작성: OpenChain Korea Work Group SCA 벤치마크 팀

수정본(sbom-tools main `e69e39a`, `v1.6.0-41`)으로 Windows PC 에서 재검증했다.

- scan-sbom.bat: 표준 PowerShell 에서 Git bash 를 잡아 SOURCE 스캔이 끝까지 돌고 산출물을 냈다. 이전의 `No such file or directory` 는 사라졌다. bash 해석 수정을 실측 확인했다.
- 웹 UI: `http://localhost:8080` 200, `capabilities.hostDir` 가 드라이브 경로로 잡힘. 그대로 정상.

남은 지점 하나는 제품이 아니라 `tests/windows-smoke.ps1` 테스트 자산이다.

- 섹션 3 이 FAIL 로 뜨지만 실제로는 스캔이 성공하고 산출물을 냈다. scan-sbom.sh 는 산출물을 `<work>\<project>_<version>\` 하위 디렉토리에 쓰는데(스캔 로그의 `Output dir: .../SmokeApp_0.0.1`), 섹션 3 의 확인은 하위 디렉토리 없이 루트를 본다(`Join-Path $work 'SmokeApp_0.0.1_NOTICE.txt'`, 현재 line 93~94). 실측으로 `<work>\SmokeApp_0.0.1_NOTICE.txt` 는 없고 `<work>\SmokeApp_0.0.1\SmokeApp_0.0.1_NOTICE.txt` 에 있다. 그래서 파일을 못 찾아 FAIL 로 오판한다.
- 제안: 확인 경로에 `<project>_<version>` 하위를 넣는다. 예: `Join-Path $work 'SmokeApp_0.0.1' 'SmokeApp_0.0.1_NOTICE.txt'`.
- 섹션 5(비공유 경로 함정, line 185)도 `Join-Path $unshared 'UnsharedApp_0.0.1_bom.json'` 로 같은 하위 디렉토리 없는 경로를 본다. 음성 테스트라 파일 부재를 기대해 우연히 PASS 로 뜨지만, 하위를 안 보므로 마운트가 정상 동작해도 PASS 가 되어 실제로는 함정을 검증하지 못한다. 같은 하위 경로 보정이 필요하다.

재검증 요약: scan-sbom.bat 과 웹 UI 수정은 Windows 에서 정상 확인. 남은 것은 테스트 자산의 산출물 경로 확인뿐이고, 제품과 벤치마크 어댑터에는 영향이 없다.
