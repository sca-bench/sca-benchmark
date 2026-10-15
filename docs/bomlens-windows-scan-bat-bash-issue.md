# BomLens 이슈 보고: scan-sbom.bat 이 Git bash 대신 WSL bash 를 잡아 CLI 진입점이 깨짐

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀
관련: bomlens-windows-gitbash-mount-issue.md, bomlens-windows-gitbash-mount-reply.md, bomlens-windows-revalidation-handoff.md

> 상태: 신규 보고. docker 마운트 수정(PR #345, main `3a35d27`) 재검증 중 실제 Windows PC 에서 `tests/windows-smoke.ps1` 을 돌리다 발견했다. 마운트 수정과는 별개의 결함이다.

## 요약

Windows 의 정식 CLI 진입점 `scripts/scan-sbom.bat` 이 표준 Windows 셸(cmd, PowerShell)에서 스캔을 시작조차 못 한다. `.bat` 이 `bash "%~dp0scan-sbom.sh" %*` 로 스크립트를 bash 에 위임하는데, cmd/PowerShell 문맥에서 `bash` 는 Git bash 가 아니라 `C:\Windows\System32\bash.exe`(WSL 런처)로 해석된다. WSL bash 는 `C:\...` 형태의 Windows 경로를 자기 파일시스템 경로로 읽어 스크립트를 찾지 못하고 `/bin/bash: C:\...\scan-sbom.sh: No such file or directory` 로 끝난다.

즉 docker 마운트 이슈(별도 보고, 수정됨)를 넘겼더라도, `.bat` 진입점 자체가 그 앞 단계에서 잘못된 bash 를 부른다. 웹 UI 경로(server.py, `docker run MODE=UI`)는 bash 를 거치지 않아 영향이 없다(재검증에서 정상 확인).

## 배경

docker 마운트 수정을 재검증하려고 bomlens 가 제공한 `tests/windows-smoke.ps1` 을 실제 Windows PC 에서 실행했다. 5개 섹션 중 웹 UI 헬스체크(섹션 4)는 통과했으나, CLI 스캔 e2e(섹션 3, `scan-sbom.bat --notice --generate-only`)가 실패했다. 실패 메시지는 파일 공유/명명 파이프 마운트를 의심하라고 안내했지만, 실제 원인은 그 이전 단계인 bash 해석이었다.

참고로 벤치마크 어댑터(`adapters/bomlens.ts`)는 이 문제를 겪지 않는다. `.bat` 을 거치지 않고 `SCAB_BOMLENS_SCAN_SH` 로 받은 `scan-sbom.sh` 를, `resolveBash`(PATH 의 `where bash` 와 Git for Windows 기본 경로에서 Git bash 를 찾음)로 정슬래시 경로로 직접 호출하기 때문이다. 그래서 같은 머신에서 어댑터 경유 SOURCE 스캔(py-pinned)은 정상 통과한다.

## 증상과 재현

`scan-sbom.bat` 을 PowerShell 에서 실행하면 다음으로 끝난다.

```
/bin/bash: C:\projects\sbom-tools\scripts\scan-sbom.sh: No such file or directory
```

스캔이 시작되지 않으므로 산출물(BOM, NOTICE 등)이 하나도 생기지 않는다.

원인 격리:

```powershell
# cmd/PowerShell 문맥에서 bash 는 WSL 런처로 해석된다
PS> (Get-Command bash).Source
C:\Windows\System32\bash.exe        # Git bash 가 아니다
PS> where.exe bash
C:\Windows\System32\bash.exe
C:\Users\<user>\AppData\Local\Microsoft\WindowsApps\bash.exe   # Git bash 는 목록에 없음
```

Git bash 로 직접 부르면 같은 백슬래시 경로도 정상 동작한다(대조).

```sh
# Git bash 실행기로는 백슬래시/정슬래시 모두 스크립트를 찾는다
$ "C:\Program Files\Git\bin\bash.exe" "C:/projects/sbom-tools/scripts/scan-sbom.sh" --help
Usage: .../scan-sbom.sh --project <name> --version <ver> [OPTIONS]   # 정상
```

즉 문제는 스크립트 경로 형식이 아니라, `.bat` 이 부르는 `bash` 가 어느 실행기인지다. 표준 Windows PATH 에는 `C:\Windows\System32\bash.exe`(WSL)와 `WindowsApps\bash.exe`(앱 실행 별칭)만 있고 Git bash(`C:\Program Files\Git\...\bash.exe`)는 없는 경우가 흔하다. Git 설치본은 보통 `C:\Program Files\Git\cmd` 만 시스템 PATH 에 넣고 `bin`/`usr\bin` 은 넣지 않는다.

## 관련 코드 위치 (sbom-tools, main `3a35d27`)

- `scripts/scan-sbom.bat:14` `where bash >nul 2>&1` — bash 존재만 확인하고 종류를 가리지 않는다. WSL bash 만 있어도 통과한다.
- `scripts/scan-sbom.bat:32` `bash "%~dp0scan-sbom.sh" %*` — 경로 없이 `bash` 를 불러 PATH 의 첫 bash(=WSL 런처)를 잡는다. `%~dp0` 는 백슬래시 경로로 전개된다.
- `scripts/sbom-ui.bat`, `scripts/check-setup.bat` 은 bash 를 부르지 않아 영향 없음.

## 제안 수정 (scan-sbom.bat)

`.bat` 이 Git bash 를 명시적으로 찾아 부르게 한다. 방향은 벤치마크 어댑터의 `resolveBash` 와 같다.

1. Git bash 를 우선 탐색한다. 후보를 순서대로 확인한다.
   - 환경변수 오버라이드(예: `SBOM_BASH`)가 있으면 그것.
   - `%ProgramFiles%\Git\bin\bash.exe`, `%ProgramFiles%\Git\usr\bin\bash.exe`, `%ProgramFiles(x86)%\Git\...`.
   - `where bash` 결과에서 `C:\Windows\System32\bash.exe` 와 `...\WindowsApps\bash.exe` 를 제외한 첫 항목.
2. Git bash 를 못 찾으면 명확히 실패시킨다. "PATH 의 bash 가 WSL 런처라 지원되지 않는다. Git for Windows 를 설치하거나 WSL 안에서 `scan-sbom.sh` 를 직접 실행하라"는 안내가 이상적이다. 지금은 `where bash`(line 14)가 WSL bash 를 통과시켜, 사용자는 원인을 알기 어렵다.
3. 스크립트 경로는 찾은 Git bash 에 넘길 때 정슬래시로 정규화하면 안전하다(`%~dp0` 의 백슬래시를 `/` 로). Git bash 는 정슬래시 절대경로를 안정적으로 받는다.

부수적으로, `tests/windows-smoke.ps1` 섹션 3 의 실패 메시지("파일 공유 또는 명명 파이프 마운트를 의심하세요")는 이 경우 오인을 유발한다. bash 미해석으로 스캔이 시작조차 안 된 상황과 마운트 실패를 구분해 안내하면 진단이 쉬워진다.

## 재검증 상태 정리

- 웹 UI 경로(server.py 드라이브 경로 수정): Windows 에서 정상 확인. `http://localhost:8080` 200, `/capabilities` 의 `hostDir` 가 드라이브 경로로 잡힘.
- 어댑터 경유 CLI(scan-sbom.sh 직접 호출): 정상. py-pinned SOURCE 스캔이 stage 1 을 통과하고 컴포넌트 11개로 macOS 측정과 일치.
- `.bat` 경유 CLI(scan-sbom.bat): 위 결함으로 실패. 이 보고의 대상이다.

## 재현 환경

- OS: Windows 11
- 셸: PowerShell 5.1, cmd (Git bash 아님)
- PATH 의 bash: `C:\Windows\System32\bash.exe`(WSL), `WindowsApps\bash.exe`(앱 별칭). Git bash 는 PATH 밖(`C:\Program Files\Git\...`에 설치는 됨).
- Docker: Rancher Desktop(WSL2 백엔드), server 29.1.3
- sbom-tools: main `v1.6.0-39-g3a35d27`
- 실행: `tests/windows-smoke.ps1` 섹션 3, 그리고 `scan-sbom.bat --project SmokeApp --version 0.0.1 --notice --generate-only`
