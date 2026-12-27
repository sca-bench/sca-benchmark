# 공개 결과 재현하기

[English](reproduce.md) | 한국어

재현에는 두 단계가 있다. 재채점은 몇 초면 끝나고 Node.js 만 있으면 된다. 공개한 도구의 원시 출력(raw output, 도구가 낸 파일)으로 점수를 다시 계산한다. 다시 측정하기는 도구를 fixture(검증 대상 프로젝트)에 직접 돌리는 것이라 준비가 더 필요하다. 점수 칸 하나는 (fixture, 도구, 평가 항목) 조합이고, 평가 항목은 컴포넌트, 라이선스, 취약점처럼 재는 대상이다.

## 재채점만 하기

Node.js 20 이상, git, `npm ci` 가 쓸 npm 저장소 접속이 필요하다.

```bash
git clone https://github.com/sca-bench/sca-benchmark.git
cd sca-benchmark
npm ci
npx tsx runner/cli.ts score --compare HEAD
```

마지막 명령은 파일을 쓰지 않는다. 점수를 다시 계산해 커밋된 점수와 대조한다. 출력의 뜻은 [대조하기](#대조하기)에 있다. 일치하면 공개 점수가 공개한 원시 출력, 정답, 채점 코드에서 나온다는 뜻이다. 도구를 다시 돌려도 같은 출력이 나온다는 뜻은 아니다.

## 다시 측정하기

### 준비물

"2026-12 회차" 열에는 그 회차 기록(`results/public/run-info.json`, `outputs.json`)에서 확인한 값만 적는다.

| 항목 | 2026-12 회차 | 필요한 곳 |
|---|---|---|
| 운영체제 | `linux-x64`(측정 워크플로는 `ubuntu-24.04` 를 쓴다) | 다른 플랫폼에서도 대부분의 도구는 돌지만 공개 결과의 조건은 아니다 |
| Node.js | v22.24.0 | 전체 |
| 도구 버전 | `outputs.json` 각 행의 `toolVersion`, `tools.lock` 과 같다 | 전체 |
| Go | go1.26.11. osv-scanner 실행에만 기록이 있다 | Go 소스의 syft, osv-scanner 의 Go 호출 분석, OSV-SCALIBR 설치 |
| JDK | 빌드 기록이 없다. 워크플로는 Temurin 17 과 25 를 요청한다 | 17 은 Maven, Gradle fixture, 25 는 ORT |
| Maven, Gradle 등 호스트 도구 | 기록이 없다 | 일부 도구의 빌드 캐시와 의존성 해석 |
| Docker | 기록이 없다 | BomLens, 컨테이너 이미지 fixture 의 osv-scanner(`docker pull`, `docker save` 를 실행한다) |

디스크: 복원한 취약점 DB 가 약 7.3GB, 보관 묶음이 약 0.3GB 다. syft, grype, trivy, osv-scanner, OSV-SCALIBR, cdxgen, ORT, dependency-check 는 합쳐 약 1GB 다. 빌드 캐시와 컨테이너 이미지는 따로 들며 재지 않았다.

### 도구 설치

```bash
sh scripts/install-tools.sh syft grype trivy osv-scanner   # 다른 도구는 이름을 바꿔 준다
```

`tools.lock` 의 버전을 전역 설치와 분리해 설치한다(`~/.local/share/sca-benchmark/tools`, `SCAB_TOOLS_HOME` 으로 변경). curl 과 tar 가 필요하다(dependency-check 는 unzip 도). `✓` 로 시작하는 줄이 설치된 도구다. 일부 도구는 설치만으로 부족해 빌드 캐시를 채우거나 다른 프로그램을 더 설치해야 한다. 도구별 표는 [회차 측정 재현](tool-settings.ko.md#회차-측정-재현)에 있다. trivy 는 다음이 필요하다.

```bash
sh scripts/warm-build-cache.sh maven   # Maven, JDK, GNU timeout(Linux 에 있다)이 필요하다
```

### 취약점 DB 복원

이 단계를 건너뛰면 도구마다 실행한 날의 DB 를 쓴다. grype 와 trivy 를 먼저 설치한다.

```bash
npx tsx runner/cli.ts vuln-db restore 2026-12 --from /path/to/bundles
```

보관 묶음의 해시와 내려받는 주소(`url`)는 `reports/vuln-db-archive.json` 에 있다. `--from` 폴더에 있는 파일은 그것을 쓰고, 없으면 `url` 에서 받는다. `url` 이 비어 있는 동안에는 내려받을 수 없으므로 `--from` 폴더에 묶음 파일을 두어야 한다. 묶음이 없어도 grype 와 trivy 는 원 배포처에서 복원되고, OSV 와 Go DB 는 실패로 표시되며, osv-scanner 는 회차의 자료로 측정할 수 없다.

DB 마다 아래 표시 중 하나가 나오고, 마지막에 `Result:` 줄이 나온다.

| 출력 | 뜻 |
|---|---|
| `restored` | 복원됨 |
| `not distributed (expected)` | 의도한 제외(OSV 의 Debian 파일, dependency-check 자료). 오류가 아니다 |
| `skipped` | 가져올 도구가 설치돼 있지 않다. 설치하고 다시 실행한다 |
| `failed` | 받지 못했거나 해시가 다르다. 종료 코드 1 |

무엇을 복원할 수 있고 없는지는 [회차의 DB 복원하기](methodology.ko.md#회차의-db-복원하기)에 있다.

### 환경 변수

```bash
export SCAB_VULN_DB_DIR="$PWD/.vuln-db-2026-12-16"   # 복원 명령이 출력한다
export SCAB_VULN_DB_DATE=2026-12-16
```

도구별 변수(`SCAB_ORT_JAVA_HOME`, `SCAB_BOMLENS_TAG` 등)는 [도구별 표](tool-settings.ko.md#회차-측정-재현)에 있다.

### fixture 와 도구를 정해 측정

```bash
npx tsx runner/cli.ts run npm-vuln-pinned --only trivy
npx tsx runner/cli.ts run npm-vuln-pinned --only syft,grype
```

fixture 이름은 `expected/` 의 파일 이름이다. fixture 를 생략하면 고른 도구로 전체를 돈다. 여기에 `--no-merge` 를 붙이지 않는다. 이번 실행분만 남기고 모든 결과를 바꾸는 옵션이며 측정 워크플로용이다. 출력에서 `✓` 는 채점한 칸, `✗` 는 실패한 실행이고, `미설치(건너뜀)`로 끝나는 줄은 도구가 없어 아무것도 재지 않았다는 뜻이다.

실행하면 `results/public` 에서 그 도구, fixture 의 행이 바뀌고, `run-info.json` 의 `partialRuns` 에 이번 실행이 적히며(회차 기록은 그대로 남는다), `site/` 가 다시 만들어진다. 대조한 뒤에는 `git checkout -- results site` 로 공개 파일을 되돌린다.

### 도구끼리 결과에 영향을 주지 않게

Go 소스에서 syft 는 컴퓨터의 Go 모듈 캐시에 모듈을 받고, trivy 는 그 캐시에서 라이선스를 읽는다. `go-mod` 에서 syft 를 돌린 컴퓨터로 trivy 를 이어 돌리면 공개 결과에 없는 `cobra`, `pflag` 의 라이선스가 나온다. 도구마다 새 환경(새 컨테이너나 가상 머신, 측정 워크플로가 하는 방식)을 쓰거나, Go fixture 는 trivy 를 syft 보다 먼저 돌린다. 컴퓨터에 이미 Go 모듈 캐시가 있으면 새 환경만 해결책이다.

## 대조하기

```bash
npx tsx runner/cli.ts score npm-vuln-pinned --only trivy,syft,grype --compare HEAD
```

`--compare` 에는 git ref 나, `scores.json` 이 든 폴더(또는 `results/public` 을 담은 저장소 사본이나 릴리스 data 묶음)를 준다. 디스크의 원시 출력(방금 측정한 것 포함)으로 점수를 다시 계산해 기준과 칸별로 대조하고, 아무것도 쓰지 않는다. 다른 칸과 그 지표를 출력한 뒤 같은 칸과 다른 칸의 수를 낸다. 지표는 정밀도(precision, 보고한 것 중 맞는 비율), 재현율(recall, 정답 중 찾은 비율), F1(둘을 합친 값)이다. 다른 칸이 있거나 대조한 칸이 없으면 종료 코드 1 이다. fixture 와 `--only` 를 생략하면 전체 칸을 대조한다.

"Tool runs measured again in this copy" 줄을 확인한다. 직접 실행한 수보다 적으면 일부 도구가 설치돼 있지 않았거나 실행되지 않은 것이고, 그 칸의 일치는 재채점을 되풀이한 것일 뿐이다.

## 다시 측정해도 달라질 수 있는 것과 재측정할 수 없는 것

- dependency-check: DB 를 배포하지 않고, NVD API 는 지난 날짜의 상태를 주지 않는다. NPM Audit 분석기는 실시간 데이터도 읽는다. 재채점만 가능하다.
- Debian 이미지 fixture `image-debian-backport` 의 osv-scanner: OSV 의 Debian 파일을 배포하지 않는다. 실행이 실패로 표시되어 그 칸이 다르게 나온다.
- 그 밖의 osv-scanner: 복원한 OSV 파일은 선별본이고, 전이 의존성 해석은 실시간 데이터를 읽는다.
- grype 와 trivy: 원 배포처가 파일을 보존하는 동안에만 DB 를 복원할 수 있다.
- 기록하지 않았거나 고정하지 않은 버전(JDK, Maven, Gradle 등 호스트 도구), 그리고 회차 뒤에 저장소에서 바뀌거나 지워진 패키지와 이미지.
- 자체 보고 결과(grade 3)는 벤더가 실행한 것이라 재채점만 가능하다.

결과가 다르면 `--compare` 출력, 플랫폼, 도구 버전을 함께 알려 주면 된다.

## TLS 를 가로채는 망

회사망 중에는 TLS 인증서를 바꿔치기하는 곳이 있다. 그러면 도구가 인증서 오류로 실패하고, 일부는 오류 없이 빈 결과를 낸다. 설치, 복원, 측정 전에 회사 CA 인증서를 각 프로그램에 지정한다.

| 변수나 설정 | 읽는 곳 |
|---|---|
| `NODE_EXTRA_CA_CERTS` | npm, 러너, `vuln-db restore`. `npm ci` 가 계속 실패하면 `npm config set cafile /path/to/ca.pem` 도 설정한다 |
| `SSL_CERT_FILE` | Linux 의 syft, grype, trivy, osv-scanner 등 Go 프로그램. macOS 에서는 시스템 키체인을 쓰므로 거기에 CA 를 등록한다 |
| `CURL_CA_BUNDLE` | `scripts/install-tools.sh` 가 쓰는 curl |
| `GIT_SSL_CAINFO` | git |
| `REQUESTS_CA_BUNDLE` | Python 프로그램 |
| `JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=<파일>` | Maven, Gradle, ORT, dependency-check |

`NODE_EXTRA_CA_CERTS` 는 기본 인증서에 더해지고, `SSL_CERT_FILE` 과 `CURL_CA_BUNDLE` 은 기본 인증서를 대신하므로 공개 인증서와 회사 인증서를 모두 담은 파일을 준다. Docker 의 이미지 받기는 Docker 데몬의 설정을 따른다. cdxgen 컨테이너 이미지는 [도구 설정](tool-settings.ko.md#권장-프로필-설정)을 본다.
