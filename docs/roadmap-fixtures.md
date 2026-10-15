# fixture 추가 로드맵

상세한 현황·설계 원칙은 `docs/fixtures.md` 를 참조한다. 이 문서는 방침과 다음 후보만 요약한다.

방침: 벤치마크 차이 도출을 위해 가급적 lockfile-less 로 두되, 현실에서 흔한 경우를 참고한다. 축마다 변수를 하나씩 고정한다.

## 완료 (14종)

node-lock, npm-nolock, py-pinned, py-range, java-maven, gradle-nolock, gradle-lock, npm-vuln-pinned, src-licenses, license-mix, container-image, image-log4shell, binary-busybox, binary-go.

이전 로드맵의 Gradle lockfile 대조쌍(→gradle-lock), 라이선스 전용(→license-mix), Python 범위(→py-range), 컨테이너 이미지(→container-image·image-log4shell)를 모두 반영했다.

## 다음 후보 (우선순위)

1. **Go, Rust** — 생태계 다양화. Go 는 go.sum 이 결정적이라 우선순위가 낮고, Rust 는 라이브러리 관례상 lockfile-less 가 흔하다.
2. **펌웨어 확장** — 평 ELF 바이너리(binary-busybox, binary-go)는 열었다(syft classifier, buildinfo). .bin/.img/.squashfs 펌웨어(unblob, cve-bin-tool)로 확장한다.
3. **복사해 포함한 의존성 코드** — 소스에 직접 복사돼 들어온 외부 코드 검출 축. scanoss(무료 key 제약) 같은 스니펫 매칭 도구와 한 세트. 공개 OSS 생태계가 얇아 후순위.
4. (완료) 취약 이미지 확장 → **image-debian-backport** — OS 패키지 백포트 변별. 이후 리비전에서 고쳐진 CVE 와 수정판 없는 CVE 를 정답으로 채점하고, 대응은 Debian 백포트 리비전으로 잰다.
