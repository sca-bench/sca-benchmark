// 정답 재도출 보조: Go 모듈 디렉토리의 라이선스 파일 본문을 github.com/google/licensecheck 로 판정한다.
// 입력(stdin) 한 줄: "<purl>\t<모듈 디렉토리>". 출력 한 줄: "<purl>\t<판정 SPDX 식별자, 쉼표 구분>\t<파일:식별자(덮은 비율%)...>".
// 판정은 정답 작성의 근거 자료다. 여러 식별자가 나오거나 덮은 비율이 낮은 모듈은 사람이 파일을 읽고 정한다.
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/licensecheck"
)

func isLicenseFile(name string) bool {
	u := strings.ToUpper(name)
	for _, p := range []string{"LICENSE", "LICENCE", "COPYING", "UNLICENSE", "COPYRIGHT"} {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	return false
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.SplitN(in.Text(), "\t", 2)
		if len(f) != 2 {
			continue
		}
		purl, dir := f[0], f[1]
		ents, _ := os.ReadDir(dir)
		ids := map[string]bool{}
		var detail []string
		for _, e := range ents {
			if e.IsDir() || !isLicenseFile(e.Name()) {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			cov := licensecheck.Scan(data)
			var got []string
			for _, m := range cov.Match {
				ids[m.ID] = true
				got = append(got, m.ID)
			}
			detail = append(detail, fmt.Sprintf("%s:%s(%.0f%%)", e.Name(), strings.Join(got, "+"), cov.Percent))
		}
		var list []string
		for id := range ids {
			list = append(list, id)
		}
		sort.Strings(list)
		fmt.Printf("%s\t%s\t%s\n", purl, strings.Join(list, ","), strings.Join(detail, " "))
	}
}
