# BomLens 이슈 보고: Go 모듈 pflag 라이선스가 custom 으로 분류됨

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀

## 요약

BomLens 가 go-mod 검증 대상에서 `github.com/spf13/pflag@v1.0.5` 의 라이선스를 SPDX 식별자가 아닌 `custom` 으로 낸다. 이 모듈의 LICENSE 파일은 표준 BSD-3-Clause 문구이므로 `BSD-3-Clause` 로 식별돼야 한다. 같은 대상의 `github.com/spf13/cobra@v1.8.0` 은 `Apache-2.0` 로 정확히 식별한다.

BomLens 는 라이선스 축에서 13개 검증 대상 중 이 한 건을 뺀 전부에서 100% 를 낸다. 즉 라이선스 검출은 전반적으로 강하고, 이 건이 유일한 예외다.

## 증상

go-mod 라이선스 축(정답 2건: cobra Apache-2.0, pflag BSD-3-Clause) 실측이다.

| 도구 | 라이선스 일치 | pflag 결과 |
|---|---|---|
| bomlens | 1/2 (50%) | custom (오분류) |
| trivy | 2/2 (100%) | BSD-3-Clause |

- BomLens 출력: `pflag@v1.0.5` 의 라이선스가 `custom`. 채점은 SPDX 계열 일치를 보므로 custom 은 BSD-3-Clause 정답과 매칭되지 않아 미탐으로 잡힌다.
- cobra 는 `Apache-2.0` 로 정확 — Go 모듈 라이선스 검출 자체는 동작한다.

## 원인 추정

pflag 의 LICENSE 파일은 BSD-3-Clause 표준 문구다.

```
Copyright (c) 2012 Alex Ogier. All rights reserved.
Copyright (c) 2012 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
   * Redistributions of source code must retain the above copyright ...
   * Redistributions in binary form must reproduce the above ...
   * Neither the name of Google Inc. nor the names of its
     contributors may be used to endorse or promote products ...
```

저작권 표기가 두 줄(Alex Ogier, The Go Authors)이라는 점 외에는 BSD-3-Clause 전문과 일치한다. 라이선스 검출기가 저작권자 2인 변형을 표준 템플릿과 정확히 매칭하지 못하고 custom 으로 떨어뜨리는 것으로 보인다. Go 표준 라이브러리 계열 프로젝트에 흔한 문구라, pflag 하나의 문제가 아니라 같은 패턴의 다른 모듈에서도 재현될 수 있다.

## 제안

- BSD-3-Clause 검출에서 저작권 표기 줄 수, 저작권자 이름에 무관하게 조항 본문(Redistribution ... three conditions ... Neither the name)으로 판별하도록 정규화를 보강한다.
- 표준 라이선스로 판별 가능한데 custom 으로 떨어지는 경우를 회귀 테스트로 고정하면, Go 계열의 다른 변형에서도 재발을 막을 수 있다.

## 재현용 검증 대상

sca-benchmark 저장소의 go-mod 검증 대상으로 재현할 수 있다(spf13/cobra 를 직접 의존, pflag 는 전이). 위치만 안내하며, 접근 권한이 필요하면 별도 요청한다.

측정 버전: BomLens v1.8.3-36-gc2712b2.
