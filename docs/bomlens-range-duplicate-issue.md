# BomLens 이슈 보고: 범위 의존성에서 하한 버전과 설치 버전을 이중으로 냄

작성: OpenChain Korea Work Group SCA 벤치마크 팀
대상: BomLens(sbom-tools) 개발팀

## 요약

BomLens 가 requirements.txt 의 범위 의존성(예: `flask>=2.0`)에서 범위 하한 버전과 실제 설치 버전을 병합하지 않고 둘 다 컴포넌트로 낸다. 하한 버전은 실제로 설치되지 않았는데(제약일 뿐) 컴포넌트로 잡혀, 그 구버전에 취약점이 매겨져 과탐이 발생한다.

## 증상

fixture(requirements.txt 에 `flask>=2.0`, `requests>=2.25`, `urllib3>=1.26`, `jinja2>=3.0`)를 스캔하면:

- 컴포넌트가 16개(같은 입력에 cdxgen 단독 4개). 직접 의존성 4개가 각각 하한과 설치, 두 버전으로 나온다:
  - Flask@2.0 + Flask@3.1.3
  - Jinja2@3.0 + Jinja2@3.1.6
  - requests@2.25 + requests@2.34.2
  - urllib3@1.26 + urllib3@2.7.0
- 취약점 21건이 전부 하한 구버전(Flask@2.0, Jinja2@3.0, requests@2.25, urllib3@1.26)을 대상으로 한다. 실제 설치된 최신 버전(3.1.3 등)에는 해당 취약점이 없다.

## BOM evidence

BOM 컴포넌트의 properties 를 보면 두 버전 모두 requirements.txt 출처로 표기된다:

```
Flask@2.0    properties.SrcFile = requirements.txt   (범위 하한)
Flask@3.1.3  properties.SrcFile = requirements.txt   (설치 버전)
```

## cdxgen 단독과 대조

BomLens 없이 cdxgen 을 단독 실행하면 하한(flask@2.0)만 낸다(설치 환경이 없어 매니페스트의 범위 하한만 파싱). BomLens 는 build-prep 으로 pip install 한 실제 버전(3.1.3)을 추가하는데, 매니페스트 하한(2.0)을 지우지 않아 이중이 된다.

## 원인 추정

build-prep(pip install)으로 실제 설치 버전을 확정한 뒤에도, requirements.txt 매니페스트 파싱으로 나온 범위 하한 버전을 별도 컴포넌트로 유지해 병합하지 않는 것으로 보인다.

## 영향

- 컴포넌트 과탐: 같은 패키지가 두 버전(하한+설치)으로 중복된다.
- 취약점 과탐: 실제 설치되지 않은 하한 구버전에 취약점이 매겨진다(이 fixture 에서 21건).

## 이상적 동작 / 제안

build-prep 으로 실제 설치 버전을 확정했으면, 매니페스트의 범위 하한은 그 실제 버전으로 통합한다(같은 패키지를 두 버전으로 내지 않음). 범위 하한은 설치된 컴포넌트가 아니라 제약(constraint)이므로 컴포넌트로 내지 않아야 한다. 그러면 컴포넌트 중복과 하한 구버전 취약점 과탐이 함께 해소된다.

## 재현용 fixture

github.com/haksungjang/sca-benchmark 의 `fixtures/py-range`(requirements.txt 에 범위로 직접 의존성 4개)로 재현할 수 있다. 정답은 `expected/py-range.json`. 위치만 안내하며 접근 권한이 필요하면 별도 요청.
