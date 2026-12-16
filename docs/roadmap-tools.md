# 도구 추가 로드맵

벤치마크에 붙일 SCA 도구의 우선순위와 현황을 기록한다. 공개 리더보드에 오른 도구는 아래 "통합 완료"에 있다.

## 통합 완료

독립 취약점 DB 출처와 파일 단위 라이선스 검출을 보강했다.

- osv-scanner v2 (Google): OSV.dev DB 취약점 + 대응. `brew`. 통합 완료.
- OWASP dependency-check: NVD를 CPE 매칭(purl과 다른 패러다임, 오탐 비교에 유용). `brew`. NVD 데이터 다운로드 필요. 통합 완료(데이터 준비 후 가동).
- ScanCode Toolkit (AboutCode): 파일 단위 라이선스·저작권 검출(독립 테스트 기본 검출 ~100%). OpenChain 커리큘럼이 드는 표준 라이선스 스캐너 중 하나. 소스 라이선스 fixture(src-licenses)에서 가동. 통합 완료.
- OSV-SCALIBR (Google): osv-scanner v2 의 추출 엔진을 독립 도구로. `go install`(scalibr 바이너리). 컴포넌트 추출 전용(생성기, 취약점 미매칭). 이미지(apk/deb) 와 바이너리(Go buildinfo), lockfile 에 강하고 lockfile 없는 소스 매니페스트엔 약하다. 이미지는 원격 조회, 실패 시 docker save 타르볼로 폴백. 통합 완료.
- ORT(OSS Review Toolkit, Linux Foundation): analyze 로 빌드 시스템 의존성을 해석하고 report 로 CycloneDX(컴포넌트 + 선언 라이선스)를 낸다. bomlens 처럼 실제 해석을 하되 Docker 가 아니라 호스트 빌드 도구를 그대로 실행하므로, 각 생태계의 표준 도구가 호스트에 있어야 그 fixture 를 해석한다 — node/npm, mvn, gradle, go, cargo, 그리고 PIP 해석용 python-inspector(pipx 로 설치). lockfile 없는 입력은 allowDynamicVersions 를 켜 전이까지 해석한다(cdxgen/bomlens 와 같은 조건). CycloneDX 리포터의 라이선스 텍스트 조회는 scancode-license-data 를 쓰는데 scancode venv(.tools-venv/bin)에 이미 있어 PATH 로 재사용한다. 12개 소스 fixture 에서 가동. 통합 완료.

## 다음 배치

- bomber (DKFM): 기존 SBOM 을 OSS Index·OSV·GHSA 에 대조하는 매처. 우리 SBOM 을 입력으로 받아 "SBOM 입력으로 취약점 탐지" 평가 항목에 적합. Go.
- cve-bin-tool (Intel): 바이너리에서 알려진 취약점 검출. 바이너리·펌웨어 평가 항목용. `pip`.
- FOSSology: 서버형 라이선스 스캐너. OpenChain 커리큘럼이 ScanCode와 함께 드는 표준 라이선스 스캐너. DB·웹 구성이라 무겁다. 라이선스 평가 항목 권위 보강.

### 2026-10 회차 검토 결과

이번 회차에는 새 도구를 붙이지 않았다. 새 평가 항목(도달성, AIBOM, SBOM 품질)은 기존 도구로 비교 대상이 둘 이상 확보됐고, 후보 도구는 아래 이유로 다음 회차로 넘긴다.

- cve-bin-tool: 취약점 데이터를 NVD 에서 받아야 하는데 NVD API 키가 없어 동결 스냅샷을 만들 수 없다(dependency-check 와 같은 제약). 펌웨어 fixture 확장(OpenWrt)과 함께 amd64 호스트와 키를 갖춘 뒤 붙인다.
- bomber: SBOM 입력 매처라 `sbom-ingest` 평가 항목의 fixture 가 먼저 필요하다. 마지막 릴리스가 2024-09 라 유지 상태도 함께 본다.
- OWASP AIBOM Generator: Hugging Face 모델 ID 만 받는다. 이번 AIBOM fixture 는 로컬 모델 파일이라 적용할 수 없다. Hugging Face 모델 카드와 데이터셋 계보 fixture(네트워크와 시점 의존이라 스냅샷 방식이 필요)를 만들 때 붙인다.
- Kubernetes bom, SafeDep vet: 출력이 SPDX 중심이거나 새 평가 항목에서 변별할 결과가 없어 보류.

### 2026-12 회차 검토 결과

- cve-bin-tool: 어댑터(adapters/cve-bin-tool.ts)는 만들었으나 등록을 미뤘다. NVD 1.1 JSON 피드가 폐기돼 json-mirror 방식은 빈 데이터를 받고, api2 방식은 사내망에서 NVD 통계 엔드포인트가 403 을 돌려줘 DB 를 만들지 못했다. 다음 회차에 사내망 밖(또는 NVD API 키를 쓰는 환경)에서 api2 방식으로 DB 를 만들어 동결하고, 되면 registry 에 등록해 펌웨어, 바이너리 fixture 에 측정한다(tests/registry.test.ts 의 DEFERRED 에서 뺀다). 그래도 안 되면 후보에서 뺀다.

## 생태계 네이티브 (선택)

- pip-audit(PyPA), npm audit, bundler-audit 등. osv-scanner 가 상당 부분 대체.

## 보류 (상용·차기)

- Snyk, Mend, FOSSA, Endor Labs: 상용. 라이선스·계정 확보 후 벤더 자체 보고 등급으로만.
- 도달성(reachability)·VEX 평가 항목: 2026-10 회차에 Go 로 개시(osv-scanner 호출 분석, grype 링크 분석). 다른 생태계는 후속.
