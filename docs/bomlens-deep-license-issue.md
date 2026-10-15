# BomLens 이슈 보고: --deep-license(ScanCode) opt-in 이미지가 빌드·런타임 모두 실패

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀

> 상태: 전달돼 sbom-tools 팀이 수정 완료. 빌드 의존성(build-essential·libicu-dev 등) 추가, 런타임은 시스템 libarchive13 + EXTRACTCODE_LIBARCHIVE_PATH 로 해결(제안한 extractcode-libarchive 는 해당 플랫폼에서 .so 없는 순수 파이썬 스텁이라 무효였음), 추가로 typecode 의 libmagic 도 libmagic1 + TYPECODE_LIBMAGIC_PATH 로 처리, 재발 방지 빌드 게이트 추가. 수정본 이미지로 재측정 결과 파일 라이선스 정상 검출(1.0) 확인. 아래는 원래 리포트다.

## 요약

`--deep-license`(웹 UI 의 "라이선스 스캔(ScanCode)" 토글)로 파일 단위 라이선스를 내려면 `docker build --build-arg SBOM_DEEP_LICENSE=true` 로 opt-in 이미지를 빌드해야 한다. 이 이미지가 **두 곳에서 깨져** 파일 라이선스가 나오지 않는다: (1) 빌드 시 scancode 의존성 빌드 도구 누락, (2) 런타임에 scancode 가 libarchive 심볼을 못 찾음. 결과적으로 opt-in 을 정상 절차대로 빌드해도 `--deep-license` 가 동작하지 않는다.

## 이슈 1 — 빌드 실패: scancode 의존성 빌드 도구 누락

`docker/Dockerfile` 이 `SBOM_DEEP_LICENSE=true` 일 때 `pip3 install scancode-toolkit==32.3.0` 을 실행하는데(현재 line 137~), scancode 의존성(PyICU 등 C 확장)의 wheel 빌드에 필요한 시스템 패키지가 없어 실패한다.

```
× Getting requirements to build wheel did not run successfully.
  ... variable to the version of ICU you have installed ...
```

- apt 설치 목록(현재 line 93)에 `jq curl wget ca-certificates bash tar file git` 만 있고 `build-essential`, `libicu-dev`, `pkg-config`, `python3-dev` 가 없다.
- amd64·arm64 양쪽에서 재현된다(플랫폼 무관).
- 우회: apt 목록에 `build-essential libicu-dev pkg-config python3-dev` 를 추가하면 빌드는 통과한다.

## 이슈 2 — 런타임 실패: scancode 가 libarchive 심볼을 못 찾음

이슈 1 을 우회해 빌드에 성공하고 scancode 도 설치되지만(`/usr/local/bin/scancode`, `scancode --version` 동작), 실제 `--deep-license` 실행 시 scancode 가 즉시 실패한다.

```
[INFO] Running scancode deep license detection...
[WARN] scancode run failed.
```

직접 실행하면 원인이 드러난다:

```
scancode --license --json-pp out.json /src
  File ".../extractcode/libarchive2.py", line 638, in <module>
    archive_reader = libarchive.archive_read_new
AttributeError: /usr/local/bin/python3.12: undefined symbol: archive_read_new
```

- scancode 의 extractcode 가 시스템 libarchive 를 찾는데(경고: "Using libarchive found in a system location. Install instead a extractcode-libarchive plugin"), 그 라이브러리에 `archive_read_new` 심볼이 없어 import 시점에 죽는다.
- `extractcode-libarchive` 플러그인(scancode 번들 libarchive)이 이미지에 없다.
- 우회(추정): `pip3 install extractcode-libarchive` 를 함께 설치하거나 호환 libarchive 를 제공.

## 재현 (요약)

1. `docker build --build-arg SBOM_DEEP_LICENSE=true -t bomlens:deep ./docker` → 이슈 1(빌드 실패).
2. apt 에 `build-essential libicu-dev pkg-config python3-dev` 추가 후 재빌드 → 성공.
3. 소스 디렉토리에 `--deep-license` 로 스캔 → 이슈 2(`scancode run failed`, `undefined symbol: archive_read_new`).
4. 결과: `_scancode.json` 미생성, 파일 라이선스 0.

## 영향

`--deep-license` 파일 단위 라이선스 기능이 문서화된 절차(SBOM_DEEP_LICENSE=true 빌드)만으로는 동작하지 않는다. 소스 코드의 1st-party 라이선스 헤더 검출이 필요한 사용자에게 영향을 준다.

## 제안

`docker/Dockerfile` 의 `SBOM_DEEP_LICENSE=true` 경로에 (1) 빌드 의존성 `build-essential libicu-dev pkg-config python3-dev`, (2) 런타임 의존성 `extractcode-libarchive` 를 함께 설치. 빌드 도구는 설치 후 purge 해 이미지 크기를 줄일 수 있다.
