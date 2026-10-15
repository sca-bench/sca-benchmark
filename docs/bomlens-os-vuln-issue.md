# BomLens 이슈 보고: 컨테이너 이미지의 OS 패키지 취약점이 0 건으로 나온다 (해결 확인, 종결)

## 종결 (2026-07-03): 두 수정 모두 반영 확인

- 1차 수정(sbom-tools PR #311, aquasecurity:trivy:Src* 속성 주입)과 2차 수정(PR #325, CycloneDX 1.7 디코드)이 모두 머지된 최신 컨테이너 이미지로 재스캔한 결과, image-debian-backport 에서 bomlens 취약점 42/42(precision 1, recall 1)와 대응 1.0 을 확인했다 — distro 보안 DB 계열(trivy, grype)과 완전히 나란하다.
- 부수 제안(스캔 실패를 '취약점 0 건'으로 위장하지 않고 리포트와 웹 UI 에 실패로 표시)은 PR #326 으로 구현돼 CI 통과, 리뷰 대기라는 회신을 받았다.
- 이 문서는 종결한다. 아래는 경위 기록.

sbom-tools 팀 전달용 보고서. SCA 벤치마크(sca-benchmark)의 새 fixture 측정 중 발견했다. 작성일 2026-07-02.

## 결말 (2026-07-02 회신 반영)

- 원인은 추정 후보 2번이었다: Trivy 는 배포판 보안 권고를 소스 패키지 이름(libssl3 → openssl)으로 조회하는데, 그 이름을 자기 자신이 만든 SBOM 에만 있는 aquasecurity:trivy:SrcName 속성에서만 읽는다. syft 가 purl 에 넣는 upstream 한정자는 무시되고 이름 대체 조회도 없어, syft 계열 SBOM 재스캔은 조용히 0 건이 된다(최신 Trivy 0.72.0 도 동일한 Trivy 쪽 제약).
- 수정: normalize-sbom.sh 가 pkg:deb/apk/rpm 컴포넌트에 aquasecurity:trivy:Src* 속성을 purl 에서 유도해 넣는다(sbom-tools PR #311). 배포 SBOM 자체에 들어가므로 SBOM 을 받아 재스캔하는 사용자도 정상 결과를 얻는다.
- 검증(팀): 벤치마크 fixture 0 → 42(이미지 직접 스캔과 CVE 집합 완전 일치), alpine:3.18.0 은 6 → 49(alpine 경로도 깨져 있었음이 함께 드러남), rpm 경로는 원래 정상. 회귀 테스트 20건 추가.
- 후보 1(DB 부재)은 기각. 후보 3(arch=arm64 오기재)은 벤치마크 쪽 착오로 판명 — fixture 해시가 실제로 arm64 단일 이미지였고 SBOM 은 정확했다. 벤치마크는 amd64 전용 해시(32e0952b)로 fixture 를 정정했다.
- 남은 절차: PR #311 머지 후 벤치마크에서 bomlens 를 재스캔해 반영한다(이미지 fixture 전체 — image-debian-backport, container-image, image-log4shell).

## 후속 보고 (2026-07-03, PR #311 머지 후 재스캔 결과): 두 번째 결함

PR #311 머지 후 최신 컨테이너 이미지(2026-07-03 빌드)로 재스캔했다. 속성 수정은 정상 반영됐지만(BOM 에 aquasecurity:trivy:SrcName 등 15개 확인) 취약점은 여전히 0 건이다. 로그를 확인하니 보안 단계가 다른 이유로 실패한다:

```
[security] WARN: Trivy scan failed:
FATAL ... SBOM decode error: ... CycloneDX decode error: invalid specification version
```

- 원인: 파이프라인이 생성·정규화하는 BOM 이 CycloneDX **1.7**(specVersion 1.7, bom-1.7.schema.json)인데, 내부 Trivy(0.70/0.72)는 1.6 까지만 디코드한다. 속성이 있어도 디코드 자체가 실패해 0 건이 된다.
- 팀 검증(42건)과의 차이: 검증에 쓴 SBOM 이 1.6 이었을 가능성이 크다. 라이브 파이프라인의 생성기(cdxgen v12 계열)가 1.7 을 내는 환경에서 재현된다.
- 재현: 이 문서의 기존 재현 절차 그대로 실행하고 run 로그의 [security] 단계를 보면 된다(정확한 오류가 로그에 남는다 — 다만 WARN 으로 삼켜져 산출물은 빈 Results 가 된다).
- 제안: (1) 보안 스캔에 넘기는 사본을 1.6 으로 낮춰 변환하거나, (2) BOM 생성 스펙 버전을 Trivy 지원 범위로 고정하거나, (3) Trivy 의 1.7 지원을 기다려 버전을 올린다. 부수 제안: Trivy 실패가 WARN 으로 삼켜져 "취약점 0 건"과 "스캔 실패"가 산출물에서 구분되지 않는다 — 실패 시 security.json 에 오류 표시를 남기면 소비자가 오독하지 않는다.
- 벤치마크 조치: 점수는 실측 그대로(취약점 recall 0) 유지, 분석 노트를 후속 결함 상태로 갱신. 디스크 공간 부족으로 같은 증상이 재현될 수 있음도 확인했으니(Trivy DB 다운로드 실패도 WARN 으로 삼켜짐) 위 부수 제안과 함께 전달한다.

## 요약

BomLens 의 보안 리포트(--security, 내부 Trivy)가 Debian 컨테이너 이미지에서 OS 패키지와 배포판(debian 12)을 정확히 인식하고도 취약점을 0 건 반환한다. 같은 이미지를 독립 실행 Trivy 로 스캔하면 42건이 나온다. 앱 계층(jar 등)의 취약점은 정상 검출되므로, OS 패키지 취약점 경로에 한정된 문제로 보인다.

## 환경

- BomLens: v1.5.5-30-gc74f8d2 (scan-sbom.sh)
- 내부 Trivy: 0.70.0 (보안 리포트의 `Trivy.Version`)
- 호스트: macOS(arm64), colima docker 런타임
- 대상 이미지: `gcr.io/distroless/base-debian12@sha256:dd8572ad515e1aece556a22b4a16d68f9fcbea148b1e3dfad052cca77642438e` (linux/amd64 전용 이미지, 2025-12-23 자. dpkg 패키지 6종: base-files 12.4+deb12u12, libc6 2.36-9+deb12u13, libssl3 3.0.17-1~deb12u3, media-types, netbase, tzdata)

## 재현 절차

```bash
IMG=gcr.io/distroless/base-debian12@sha256:dd8572ad515e1aece556a22b4a16d68f9fcbea148b1e3dfad052cca77642438e
docker pull --platform linux/amd64 $IMG

# 1) BomLens
scan-sbom.sh --target $IMG --project repro --version 1.0.0 --generate-only --security --output-dir ./out
# → out 의 보안 리포트(Trivy json)에서 Results[0].Vulnerabilities 확인

# 2) 대조: 독립 실행 Trivy
trivy image -f json $IMG | jq '[.Results[].Vulnerabilities[]?] | length'
```

## 관찰 결과

BomLens 보안 리포트(발췌):

```json
{
  "SchemaVersion": 2,
  "Trivy": { "Version": "0.70.0" },
  "ArtifactName": "image-debian-backport_1.0.0_bom.json",
  "ArtifactType": "cyclonedx",
  "Metadata": { "OS": { "Family": "debian", "Name": "12" } },
  "Results": [
    { "Target": "... (debian 12)", "Class": "os-pkgs", "Type": "debian",
      "Packages": [ ...6종, 버전 포함... ],
      "Vulnerabilities": 없음 }
  ]
}
```

배포판 인식(debian 12), 패키지 인식(6종, 버전 포함)까지 전부 정상인데 취약점만 0 건이다.

독립 실행 Trivy(2026-06-30 자 DB)는 같은 이미지에서 42건을 낸다. 예: libssl3 에 CVE-2026-9076(3.0.20-1~deb12u2 에서 수정, DSA-6335-1), libc6 에 CVE-2026-4046(2.36-9+deb12u14 에서 수정) 등 수정판이 나온 CVE 29건과 unfixed 13건. 최신 DB 라면 42건 이상이어야 한다.

## 왜 지금까지 드러나지 않았나

- 앱 계층 취약점은 정상이다: log4j jar 를 담은 이미지(image-log4shell)에서 BomLens 는 CVE 7건을 정확히 냈다(java 경로 정상).
- alpine 3.18 최신 이미지(container-image)는 패치가 다 되어 독립 Trivy 도 0 건이라, OS 패키지 경로의 0 건이 정상값과 구분되지 않았다.
- 이번 fixture 가 처음으로 "OS 패키지에 적용 CVE 가 있는" 이미지여서 경로 이상이 드러났다.

## 추정 원인 후보 (확인 요청)

1. BomLens 컨테이너 안의 Trivy 취약점 DB 부재 또는 미갱신 — java-db 는 있는데(앱 계층 정상) OS 패키지용 vuln DB 가 없거나 다운로드가 실패해도 조용히 0 건이 되는 경로.
2. CycloneDX BOM 을 입력으로 재스캔하는 구조에서 OS 패키지 취약점 매칭이 비활성이거나, BOM 의 purl 정보가 매칭 요건을 못 채우는 경우.
3. 부수 관찰: 생성된 BOM 의 purl 에 `arch=arm64` 가 붙는다. 대상은 amd64 전용 이미지이므로 호스트 아키텍처를 잘못 기재한 것으로 보인다(예: `pkg:deb/debian/libc6@2.36-9+deb12u13?arch=arm64`). 취약점 0 건과 별개로도 SBOM 정확성 문제이고, 만약 매칭이 arch 를 참조한다면 원인 후보이기도 하다.

## 영향

컨테이너 이미지를 BomLens 로 스캔하는 사용자는 OS 패키지 계층의 취약점을 전부 놓친다. 이미지 스캔에서 이 계층이 취약점의 대부분을 차지하는 경우가 많아 영향이 크다.

## 벤치마크 측 조치

- 채점은 실측 그대로 둔다(취약점 recall 0). 리더보드 분석 노트(bomlens-os-vuln-zero)로 원인 추정을 함께 표시한다.
- 해소되면 재스캔해 반영하고 이 문서에 결과를 기록한다. (BomLens 의 deep-license, JVM scope 사례와 같은 절차 — 내부 엔진이 같아도 실제 도구로 측정하는 원칙이 드러낸 통합 이상이다.)
