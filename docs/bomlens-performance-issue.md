# BomLens 관찰 보고: 실행 시간이 다른 도구보다 크게 김

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀

## 요약

BomLens 는 검증 대상당 평균 실행 시간이 32.7초로, 다음으로 느린 도구(ORT 14.5초)의 두 배가 넘고 가장 빠른 도구(trivy 0.3초)의 100배 수준이다. 설치와 빌드를 실제로 해석하는 방식이라 근본적으로 느린 것은 정확도와 맞바꾼 비용이지만, 지속적 통합(CI)이나 대량 스캔에서는 실용성의 장벽이 된다. 결함 보고가 아니라 개선 우선순위 판단을 돕는 관찰 자료다.

## 측정

20개 검증 대상 전체를 각 도구로 스캔한 평균 실행 시간이다(같은 호스트, 순차 실행).

| 도구 | 평균 실행 시간 |
|---|---|
| trivy | 0.3s |
| osv-scalibr | 1.1s |
| syft | 2.1s |
| grype | 2.2s |
| osv-scanner | 3.1s |
| dependency-check | 4.2s |
| cdxgen | 9.8s |
| scancode | 12.3s |
| ort | 14.5s |
| bomlens | 32.7s |

- BomLens 가 가장 느리다. 컨테이너 이미지, 펌웨어처럼 도커 안에서 언어별 빌드 이미지를 띄우는 대상에서 특히 크다.
- 정확도 면에서는 대부분의 축에서 최고이거나 동률이므로, 느린 것은 그 정확도의 대가다. 다만 그 대가가 큰 편이라 완화 여지를 검토할 가치가 있다.

## 내부 cdxgen 과의 비교: 검출이 같은데 느린 경우

BomLens 는 소스 스캔에서 언어별 cdxgen 도커 이미지 안에서 build-prep 으로 빌드를 보강한 뒤 cdxgen 을 돌린다. 그래서 컴포넌트 검출력은 cdxgen 에 build-prep 기여를 더한 값이다. 문제는 build-prep 이 검출을 개선하지 못하는 입력에서도 컨테이너 기동과 빌드 보강 시간이 그대로 든다는 점이다.

같은 입력을 cdxgen 단독(도커, 언어 이미지)과 BomLens 로 각각 돌려 컴포넌트 F1 과 실행 시간을 비교했다.

| 검증 대상 | cdxgen F1 | BomLens F1 | 검출 | cdxgen 시간 | BomLens 시간 | 배율 |
|---|---|---|---|---|---|---|
| py-range | 100% | 100% | 동일 | 1.9s | 38.8s | 20.0x |
| rust-cargo | 100% | 100% | 동일 | 1.9s | 37.9s | 19.5x |
| node-lock | 100% | 100% | 동일 | 2.0s | 20.3s | 10.2x |
| npm-vuln-pinned | 100% | 100% | 동일 | 1.9s | 18.6s | 9.7x |
| npm-nolock | 100% | 100% | 동일 | 2.3s | 20.9s | 9.1x |
| go-mod | 100% | 100% | 동일 | 5.9s | 23.7s | 4.0x |
| gradle-nolock | 86% | 86% | 동일 | 10.1s | 35.3s | 3.5x |
| gradle-lock | 86% | 86% | 동일 | 14.8s | 47.9s | 3.2x |
| py-pinned | 53% | 100% | 개선 | 2.7s | 34.0s | 12.6x |
| java-maven | 74% | 100% | 개선 | 9.5s | 31.8s | 3.3x |
| android-app | 41% | 79% | 개선 | 38.1s | 86.6s | 2.3x |
| android-flavor | 9% | 62% | 개선 | 25.5s | 83.0s | 3.3x |

- 검출 동일 8건: py-range, rust-cargo, node-lock, npm-vuln-pinned, npm-nolock, go-mod, gradle-nolock, gradle-lock 은 cdxgen 단독과 BomLens 의 컴포넌트 F1 이 완전히 같다. 그런데 BomLens 가 3~20배 느리다. 특히 py-range, rust-cargo 는 검출이 똑같이 100% 인데 20배 느리다(1.9초 대 38초). 이 입력들에서는 도커 기동과 build-prep 이 검출에 아무것도 더하지 못하고 시간만 쓴다.
- 검출 개선 4건: py-pinned, java-maven, android-app, android-flavor 는 build-prep 이 실제로 F1 을 크게 올린다. 여기서는 느린 대가가 값을 한다.

즉 build-prep 빌드 해석은 일부 입력에서만 검출을 개선하고, 나머지에서는 순수 오버헤드다. 개선 여부를 미리 가를 수 있으면 후자에서 시간을 크게 줄일 수 있다.

## 완화 아이디어

정확도를 유지하면서 시간을 줄일 여지로 다음을 제안한다.

- 무조건 도커 이미지 안에서 돌리지 않는다. cdxgen 단독으로 충분한 입력은 도커 언어 이미지 기동과 build-prep 을 건너뛰고 호스트에서 cdxgen 을 직접 돌리는(또는 lockfile 파싱으로 대체하는) 빠른 경로를 둔다. 위 표의 검출 동일 8건이 이 경로의 후보다.
- 빠른 경로를 적용할 입력을 판별하는 기준을 둔다. 전이까지 고정된 lockfile 이 있거나(node-lock, gradle-lock, npm-vuln-pinned), cdxgen 이 그 생태계의 전이를 스스로 푸는 경우(py-range, rust-cargo, go-mod, npm-nolock, gradle-nolock)가 그렇다. build-prep 이 값을 하는 것은 매니페스트만으로 전이가 안 풀리는 일부(java-maven 의 mvn 해석, Android 의 release scope)에 한정된다.
- 컨테이너를 쓰더라도 언어별 빌드 이미지의 워밍업, 레이어 캐시 재사용으로 기동 비용을 줄인다.
- 여러 대상, 여러 생태계를 병렬로 처리한다.

## 재현

sca-benchmark 저장소의 검증 대상 전체를 러너로 실행하면 대상별 durationMs 가 결과에 기록된다. 위치만 안내하며, 접근 권한이 필요하면 별도 요청한다.

측정 버전: BomLens v1.8.3-36-gc2712b2. 환경: macOS arm64, colima 도커.
