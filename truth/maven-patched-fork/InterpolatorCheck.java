// CVE-2022-42889 동작 확인. 클래스패스의 Apache Commons Text 로 기본 보간기의 조회 목록과 실제 치환 결과를 낸다.
//   java -cp <commons-text 를 담은 JAR>[:<commons-lang3 를 담은 JAR>] InterpolatorCheck.java
// 출력(한 줄씩):
//   defaults <StringLookupFactory.addDefaultStringLookups 가 넣는 조회 이름, 정렬, 쉼표 구분>
//   <조회> <interpolated|not-interpolated|attempted> <설명>
// 조회마다 StringSubstitutor.createInterpolator().replace 에 넣어 본다.
//   dns    ${dns:address|localhost}            주소로 바뀌면 interpolated
//   url    ${url:UTF-8:file:<임시 파일>}        파일 내용으로 바뀌면 interpolated
//   script ${script:javascript:1+1}            JDK 15 이후에는 JavaScript 엔진이 없어 조회가 예외를 낸다.
//                                              조회를 시도해 엔진을 찾다 실패하면 attempted(기본 보간기에 script 가 있다)
// 치환되지 않고 입력 그대로 남으면 not-interpolated 다. 네트워크는 쓰지 않는다(localhost 와 로컬 파일만).
// truth/maven-patched-fork/derive.sh 가 백포트판(입력 JAR)과 Maven Central 원본 1.9 를 비교하는 데 쓴다.
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeSet;
import org.apache.commons.text.StringSubstitutor;
import org.apache.commons.text.lookup.StringLookup;
import org.apache.commons.text.lookup.StringLookupFactory;

public class InterpolatorCheck {
    public static void main(String[] args) throws Exception {
        Map<String, StringLookup> m = new HashMap<>();
        StringLookupFactory.INSTANCE.addDefaultStringLookups(m);
        System.out.println("defaults " + String.join(",", new TreeSet<>(m.keySet())));

        Path f = Files.createTempFile("scab-url", ".txt");
        Files.writeString(f, "scab-url-content", StandardCharsets.UTF_8);
        check("dns", "${dns:address|localhost}");
        check("url", "${url:UTF-8:" + f.toUri() + "}");
        check("script", "${script:javascript:1+1}");
        Files.delete(f);
    }

    static void check(String name, String in) {
        try {
            String out = StringSubstitutor.createInterpolator().replace(in);
            if (out.equals(in)) System.out.println(name + " not-interpolated " + out);
            else System.out.println(name + " interpolated " + out.replace('\n', ' '));
        } catch (RuntimeException e) {
            Throwable t = e;
            while (t.getCause() != null) t = t.getCause();
            String msg = (e.getMessage() + " / " + t.getMessage()).replace('\n', ' ');
            System.out.println(name + (msg.contains("script") || msg.contains("Script") ? " attempted " : " error ") + msg);
        }
    }
}
