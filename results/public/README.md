# Public results

English | 한국어 below

| Path | What it is | License |
|---|---|---|
| `scores.json`, `outputs.json`, `quality.json`, `run-info.json` | Scores and run records computed by the benchmark code | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) (`CC-BY-4.0`) |
| `raw/` | Each tool's original output, published as produced so that scores can be checked | Not covered. Keeps the terms of the tool and its data sources |
| `submissions/` | Files submitted by vendors (self-reported, grade 3) | Not covered. Keeps the vendor's terms |

The raw outputs contain text that the tools copy from their data sources, such as vulnerability advisories and package descriptions. Those sources have their own terms, and the benchmark has no right to relicense them, so `raw/` is excluded from CC BY 4.0.

When citing a result, give the round, the tool and its version, and credit it as follows. Do not compare numbers across rounds directly, because fixtures, ground truth and tools change between rounds.

```
SCA Bench (sca-bench), round <YYYY-MM>, <tool> <version>, https://sca-bench.github.io/leaderboard/, CC BY 4.0
```

## 공개 결과

`scores.json`, `outputs.json`, `quality.json`, `run-info.json` 은 벤치마크 코드가 계산한 점수와 실행 기록이며 [크리에이티브 커먼즈 저작자표시 4.0 국제](https://creativecommons.org/licenses/by/4.0/deed.ko)(`CC-BY-4.0`)를 따른다.

`raw/` 는 점수를 검증할 수 있도록 각 도구의 출력을 그대로 공개한 것이고, `submissions/` 는 벤더가 제출한 파일이다. 둘 다 CC BY 4.0 대상이 아니다. 원시 출력에는 도구가 데이터 출처에서 옮겨 온 취약점 권고문, 패키지 설명 같은 글이 들어 있고, 그 글은 출처마다 조건이 따로 있어 이 벤치마크가 다른 라이선스를 붙일 수 없다.

결과를 인용할 때는 회차, 도구와 버전을 밝히고 위의 출처 표시를 넣는다. 회차가 바뀌면 fixture, 정답, 도구가 달라지므로 회차 간 수치를 직접 비교하지 않는다.
