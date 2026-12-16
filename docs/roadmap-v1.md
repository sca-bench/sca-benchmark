# v1 완성도 로드맵 — 공개 전에 채울 것

공개 준비(GitHub Pages, 공개 조직 이전)는 서두르지 않는다. 공개는 정답 데이터와 운영 체계에 대한 신뢰를 외부에 요구하는 일이므로, 그 신뢰의 근거를 먼저 완성한다. 이 문서는 공개 전 완성도 격차와 순서를 정리한다.

## 현재 상태 (2026-07-02)

fixture 18종(컴포넌트, 라이선스, 취약점, 바이너리, 펌웨어, 이미지, 백포트 변별), 공개 어댑터 10종. 채점 전수 감사 완료(전 셀 분류, 버그 수정, 방침 확정 — 감사 보고서는 비공개). 취약점 별칭과 루트 제외, 과탐/미탐 근거 체계. DB 스냅샷 동결(2026-06-30) 가동. 리더보드 가독성 로드맵 1, 2단계 완료.

## 1. 비공개 검증 체계 실현 (최우선)

CONTRIBUTING 과 방법론이 "비공개 비공개 검증 정답으로 과적합을 걸러낸다"고 선언하지만, 실제로는 디렉토리도 러너 지원도 없다. 선언만 있는 안전장치는 등재 절차의 신뢰를 깎는다.

- 러너에 비공개 검증 재채점 경로: `expected/holdout/<fixture>.json`(gitignore)이 있으면 보존된 raw 로 같은 평가 항목을 재채점하고, 결과를 공개 점수와 분리해 기록한다(공개 사이트에는 "비공개 검증 통과 여부" 수준만).
- 비공개 검증 fixture(holdout) 최소 2종을 비공개로 큐레이션한다(컴포넌트 평가 항목 1, 취약점 평가 항목 1 — 공개 fixture 와 같은 유형이되 다른 입력).
- 공개 점수와 비공개 검증 점수의 괴리가 크면 과적합 신호로 표기하는 규칙을 정한다.

## 2. 초기 fixture 정답 재검증 — 완료 (2026-07-03)

방법론(정답 = 실제 빌드 결과, 배포물 구성)이 확립되기 전에 큐레이션된 초기 fixture(node-lock, npm-nolock, py-pinned, py-range, java-maven, gradle 계열)를 현행 기준으로 재점검한다. 채점 전수 감사는 채점의 정당성을 봤고, 정답 자체의 빌드 재현 검증은 표본에 그쳤다.

- 재검증 결과: 9개 fixture(node-lock, npm-nolock, py-pinned, py-range, java-maven, gradle-lock, gradle-nolock, src-licenses, license-mix) 전부 실제 설치, 빌드 결과와 정답이 일치했다. 어긋남 0건.
- 각 expected 의 notes 에 정답 도출 절차(격리 사본에서의 설치, 빌드 명령과 확인 방법)를 기록해 제3자가 재현할 수 있게 했다.
- 부수 확인: py-range 는 시점에 따라 전이 집합 자체가 변함을 실측(blinker, charset-normalizer 추가) — 직접 4종 recall 전용 설계가 시간 표류에 안전함을 검증. gradle 의 jackson-bom 이 constraint 로만 나타남을 트리에서 확인 — 과탐 판정 근거 강화.

## 3. DB 스냅샷 2회차 동결과 회차 절차 정립

- `vuln-db refresh` 개선: OSV 오프라인 캐시에 Debian 과 Alpine 생태계를 포함한다(image-debian-backport 에서 osv-scanner 0 의 원인 해소).
- 새 동결(2회차)을 수행하고, 회차 절차를 문서화한다: 동결 → vulnComplete fixture 정답 재검증(스냅샷 이후 추가된 CVE 반영 — npm-vuln-pinned, image-log4shell, image-debian-backport) → 재측정 → 회차 기록.
- 이 회차 기록 구조가 결과 이력 관리(리더보드 3단계 "회차 간 변화 표시"의 선행 조건)의 실물이 된다. 주기는 분기 1회를 기본으로 검토.

## 4. 운영 문서 정립 (등재와 이의 제기) — 완료 (2026-07-03)

- 벤더 자체 보고 제출 형식: docs/vendor-submission.md — 제출물(실행 정보, 원시 출력, 재현 절차), 검증(운영진이 벤치마크 코드로 재채점 — 벤더가 점수를 계산하지 않는다), 게시 표기, 비공개 검증 미적용 표기, 중립성 규칙.
- 이슈 템플릿 3종(.github/ISSUE_TEMPLATE/): 도구 등재 요청, 정답 이의 제기(재현 가능한 근거 요구), fixture 제안.
- 이의 제기 판정 기준과 주체: CONTRIBUTING.md 의 "정답 이의 제기" 절 — 기준(빌드 결과와 dbSnapshot 시점, 재현 가능한 근거만), 주체(sca-bench 저장소 메인테이너), 인정/기각 절차.

## 5. 측정 범위 확장 (1~4 와 병행 가능)

- lockfile-less 컴포넌트 fixture 확충: PHP composer 또는 Ruby bundler 의 lockfile 없는 변형 1~2종(도구 지원 편차가 커 변별 기대).
- 도달성/VEX 계층 설계: vulnerable_code_not_in_execute_path 를 정답으로 담는 fixture(취약 함수를 호출하지 않는 앱)와 채점 설계. 설계 문서를 먼저 쓰고 fixture 는 그다음.

## 6. 대기 중인 후속

- bomlens OS 패키지 취약점 이슈(전달 완료) — 답변 오면 재스캔해 반영(docs/bomlens-os-vuln-issue.md).

## 공개 준비 진입 조건

1(holdout), 2(정답 재검증), 3(스냅샷 회차), 4(운영 문서)가 되면 공개 준비(GitHub Pages 배포, README 정비, sca-bench 조직 이전)로 넘어간다. 5는 공개 후에도 계속되는 확장 평가 항목이다.
