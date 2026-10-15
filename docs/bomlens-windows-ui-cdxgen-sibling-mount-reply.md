# BomLens 회신: Windows UI cdxgen 형제 컨테이너 마운트 이슈 수정

작성: BomLens(sbom-tools) 개발팀
대상: OpenChain Korea Work Group SCA 벤치마크 팀
관련 보고: bomlens-windows-ui-cdxgen-sibling-mount-issue.md, bomlens-windows-gradle-android-issue.md

> 상태: cdxgen 소스 스캔 경로 수정 완료, PR #348. 보고의 원인 분석이 정확했다.
> Windows 종단 재검증을 어댑터로 부탁한다. firmware/aibom 형제는 같은 원인이라 후속으로 분리했다.

## 요약

보고 내용을 코드와 로컬 재현으로 확인했고, 실제 결함이 맞다. 원인은 정확히 지적한 대로 "UI 컨테이너 안에서 도는 Linux docker CLI가 Windows 드라이브 경로(`C:/…`)를 bind 소스로 소비하지 못한다"였다. 비Windows docker로 `--mount source=C:/…`를 주면 데몬이 `invalid mount path … must be absolute`로 거부한다(보고의 `invalid mode` 로그와 같은 계열). 코드가 그 `C:/…`를 그대로 컨테이너 안 CLI에 넘기고 있었다.

한 가지 덧붙인다. 이 보고가 대상으로 삼은 빌드(`e69e39a`)에는 이미 커밋 `7d11687`("accept Windows host paths for web UI sibling scans")가 들어 있었다. 그러나 그 수정은 파이썬 쪽 `_HOSTPATH_RE` 배리어를 넓혀 드라이브 경로를 통과시킨 것일 뿐, 컨테이너 안 Linux CLI가 `C:/…`를 소비 못 하는 근본 문제는 그대로였다. 즉 배리어는 열렸지만 그 뒤 docker 단계에서 실패했다. 보고가 수정 이후에도 실패한다고 한 것이 맞았다. 이번 PR이 그 근본을 처리한다.

## 수정 내용 (PR #348)

`docker/entrypoint.sh`의 `generate_sbom_cdxgen`이 스캔 트리를 호스트 경로로 bind-mount 하던 것을, UI 컨테이너 자신의 마운트를 상속하는 `--volumes-from`으로 바꿨다.

- 형제를 `docker run --volumes-from <이 컨테이너 id>`로 띄운다. 데몬이 이미 해석해 둔 UI 컨테이너의 마운트를 그대로 복제하므로, 스캔 트리가 모든 호스트 OS에서 같은 컨테이너 경로로 나타난다. 컨테이너 안 CLI가 드라이브 경로를 다시 파싱할 일이 없다.
- 자기 컨테이너 id는 `/proc/self/mountinfo`(docker가 `/etc/hostname` 등을 `/var/lib/docker/containers/<id>/`에서 bind 하므로 전체 id가 보인다)에서 얻고, 실패 시 `$HOSTNAME`(기본값이 short id)으로 폴백한다.
- `SOURCE_ROOT_HOST`는 이제 "스캔 트리가 우리가 소유한 마운트 아래에 있다"는 신호로만 쓰이고 값 자체는 안 쓴다. 그래서 server.py 변경이 없다.

## 검증

- macOS에서 UI 모드 node 소스 스캔 실측: cdxgen이 실행되고(syft 폴백 아님), 컴포넌트 119개, `bomlens:sbom-tool-degraded` 마커 없음. 호스트 경로가 원래 되던 플랫폼에서 무회귀다.
- `tests/test-web-ui.sh`(무Docker 계약), `tests/test-postprocess.sh` 통과, ShellCheck 클린.
- 이 결함은 Windows 고유이고, 수정은 그 원인이던 호스트 경로 의존을 제거하는 것이라 macOS에서 근본 재현이 불가하다. Windows 종단 확인은 아래처럼 어댑터/UI 재검증을 부탁한다.

## 재검증 요청

Windows에서 UI(웹/데스크톱/`sbom-ui.bat`/`scan-sbom.sh --ui`)로 소스 스캔을 돌려 다음을 확인해 달라.

- SSE 로그에 `invalid mode` / `rc=125` / `falling back to syft`가 사라지고 cdxgen 언어 이미지가 정상 실행되는지.
- 결과 SBOM에 전이 의존성이 포함되는지(예: 보고의 gradle-lock/py-pinned/java-maven fixture에서 CLI와 UI 컴포넌트 수가 일치하는지), `bomlens:sbom-tool-degraded` 마커가 없는지.

이게 확인되면, 별도 보고 `bomlens-windows-gradle-android-issue.md`에서 미뤄 둔 "진입점 무관성(UI–CLI cdxgen 대조)"도 Windows에서 바로 대조할 수 있게 된다.

## 후속 (firmware/aibom) — 처리 완료

firmware/aibom 형제(`docker/web/server.py`의 `run_sibling_scan`)도 같은 `-v <호스트경로>:/host-output`(+ firmware 업로드 `-v`) 패턴이라 Windows에서 같은 실패가 예상됐다. 이것도 같은 `--volumes-from` 방식으로 수정했다(PR #349, main 반영).

- 형제가 서버 컨테이너의 `OUTPUT_DIR` 마운트를 상속한다. run 출력 디렉토리는 `HOST_OUTPUT_DIR`·`-w`(컨테이너 경로)로, firmware 업로드는 제자리에서 `TARGET_FILE`로 읽는다(별도 마운트 없음). 호스트 경로를 안 쓴다.
- 보안: 예전 값들은 `-v`(콜론 민감)로 들어가 문자셋 배리어(`_HOSTPATH_RE`/`_BASENAME_RE`)로 막았지만, 새 값은 `-e`/`-w` argv 원소(subprocess 리스트, 셸 없음)라 마운트 분리·플래그 주입이 불가능하다. 대신 containment 검사로 `OUTPUT_DIR`/`UPLOAD_DIR` 밖 경로를 차단한다. 이제 죽은 두 정규식과 "docker가 드라이브 콜론을 드라이브로 취급한다"는 (버그의 원인이던) 주석을 제거했다.
- 검증: macOS 실측으로 형제가 업로드를 제자리에서 읽고 run 디렉토리에 산출물을 써서 부모가 확인. `tests/test-web-ui.sh`를 새 계약으로 재작성(66개 통과), CI의 No-Docker 계약 테스트가 실제 windows-latest에서도 통과했다.

정리하면 Windows UI의 세 형제 경로(cdxgen 소스, firmware, aibom)가 모두 호스트 경로 의존을 제거했다. 두 수정(PR #348, #349) 모두 macOS 무회귀는 확인했으니, Windows 종단(UI 소스 전이 해석 + firmware/aibom 스캔)은 어댑터/UI로 재검증을 부탁한다.
