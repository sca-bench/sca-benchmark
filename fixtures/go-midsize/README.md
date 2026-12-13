# go-midsize

실제 오픈소스 Go 프로그램 glow 의 정식 릴리스 소스다. 링크되는 모듈이 68개인 중간 규모 입력으로, 규모가 있을 때 도구의 재현율과 정밀도를 잰다.

- 원 저장소: https://github.com/charmbracelet/glow
- 태그: v3.1.0
- 커밋: 6ede681f674bf55802295860dd53cd43cdbfb50e
- 모듈 경로: charm.land/glow/v3
- 라이선스: MIT(원 LICENSE 를 그대로 보존)

## 무엇을 넣고 무엇을 뺐는가

빌드에 필요한 go.mod, go.sum, .go 소스(windows, darwin 전용 파일 포함)와 LICENSE 를 원본 그대로 넣었다. 내용은 고치지 않았다.

뺀 파일은 테스트 소스(`*_test.go` 6개), 문서와 이미지(README.md, example.png), CI 와 배포 설정(.github/, .goreleaser.yml, .golangci.yml, Taskfile.yaml, Dockerfile, .editorconfig, .gitignore)이다. 모두 `go build` 에 쓰이지 않는다.

이 README.md 는 원 저장소의 것이 아니라 출처 기록용으로 새로 작성한 것이다.
