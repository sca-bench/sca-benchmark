// JAR 안 클래스 파일의 javap -c -p 출력을 정규화해 SHA-1 목록을 낸다. JDK 11 이상에서 소스 파일 그대로 실행한다.
//   java JarJavapSha1.java [--strip <접두사>] [--dump <디렉토리>] <JAR>...
// 출력: 한 줄에 "<JAR 파일 이름> <SHA-1> <항목 이름>"(공백 구분). 디렉토리 항목과 .class 가 아닌 항목은 뺀다.
// relocation 한 클래스는 상수 풀이 다시 쓰여 클래스 파일 바이트로는 원본과 대조할 수 없다. 그래서 바이트 대신
// 디스어셈블 결과(필드, 메서드 시그니처와 바이트코드 명령)를 비교한다. 정규화는 다음과 같다.
//   - --strip 을 주면 항목 이름과 javap 출력에서 접두사(예: scab/shaded/)를 지운다. 슬래시 형태와 점 형태
//     (scab.shaded.)를 모두 지운다. 이렇게 relocation 을 되돌린다.
//   - 상수 풀 번호(#12, #3:#4)를 지운다. 상수 풀을 다시 만들면 번호가 바뀌지만 가리키는 값은 주석으로 남는다.
//     번호 자릿수에 따라 달라지는 줄 맞춤 공백도 하나로 줄인다.
//   - ldc_w 를 ldc 로 바꾼다. 상수 풀 순서가 바뀌면 같은 상수를 넣는 명령의 형태만 달라질 수 있다.
//   - 바이트코드 위치(명령 앞, 분기와 switch 대상, 예외 표)를 메서드 안 명령 순번으로 바꾼다. ldc 가 ldc_w 로
//     바뀌면 명령 길이가 달라져 뒤따르는 위치가 모두 밀리기 때문이다. 명령 순서와 분기 구조는 그대로 비교된다.
// --dump 를 주면 정규화한 출력을 <디렉토리>/<JAR 파일 이름>/<항목 이름>.javap 에도 써서 diff 로 비교할 수 있게 한다.
// truth/maven-shade-relocated/derive.sh 가 relocation 한 JAR 의 클래스를 Maven Central 원본 JAR 과 대조하는 데 쓴다.
// truth/maven-patched-fork/derive.sh 는 다시 빌드한 클래스를 대조판, Central 원본과 비교하고 --dump 로 차이를 남긴다.
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.spi.ToolProvider;
import java.util.zip.ZipEntry;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipFile;

public class JarJavapSha1 {
    public static void main(String[] args) throws Exception {
        String strip = null;
        Path dump = null;
        List<String> jars = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--strip")) strip = args[++i];
            else if (args[i].equals("--dump")) dump = Path.of(args[++i]);
            else jars.add(args[i]);
        }
        ToolProvider javap = ToolProvider.findFirst("javap").orElseThrow();
        Path tmp = Files.createTempDirectory("javap");
        for (String a : jars) {
            String name = Path.of(a).getFileName().toString();
            try (ZipFile z = new ZipFile(a)) {
                for (ZipEntry e : java.util.Collections.list(z.entries())) {
                    if (e.isDirectory() || !e.getName().endsWith(".class")) continue;
                    Path f = tmp.resolve("C.class");
                    try (InputStream in = z.getInputStream(e)) {
                        Files.write(f, in.readAllBytes());
                    }
                    StringWriter out = new StringWriter();
                    StringWriter err = new StringWriter();
                    int rc = javap.run(new PrintWriter(out), new PrintWriter(err), "-c", "-p", f.toString());
                    if (rc != 0) throw new IllegalStateException("javap 실패: " + name + " " + e.getName() + " " + err);
                    List<String> lines = new ArrayList<>();
                    for (String line : out.toString().split("\n")) {
                        if (line.startsWith("Compiled from")) continue;
                        String l = line.replaceAll("#\\d+(:#\\d+)?", "#").replaceAll("\\bldc_w\\b", "ldc").replaceAll(" +", " ");
                        if (strip != null) l = l.replace(strip, "").replace(strip.replace('/', '.'), "");
                        lines.add(l);
                    }
                    String norm = renumber(lines);
                    MessageDigest md = MessageDigest.getInstance("SHA-1");
                    String entry = strip != null ? e.getName().replace(strip, "") : e.getName();
                    if (dump != null) {
                        Path d = dump.resolve(name).resolve(entry + ".javap");
                        Files.createDirectories(d.getParent());
                        Files.writeString(d, norm, StandardCharsets.UTF_8);
                    }
                    System.out.println(name + " " + HexFormat.of().formatHex(md.digest(norm.getBytes(StandardCharsets.UTF_8))) + " " + entry);
                }
            }
        }
    }

    // DOTALL: 문자열 상수에 U+2028 같은 줄 구분 문자가 있어도 한 줄로 맞춘다.
    private static final Pattern INSN = Pattern.compile("^( *)(\\d+): ([a-z][a-z_0-9]*)(.*)$", Pattern.DOTALL);
    private static final Pattern CASE = Pattern.compile("^( *)(-?\\d+|default): (\\d+)$");
    private static final Pattern EXC = Pattern.compile("^( *)(\\d+) (\\d+) (\\d+) (\\S.*)$", Pattern.DOTALL);

    // 메서드마다(javap 는 메서드 사이를 빈 줄로 나눈다) 바이트코드 위치를 명령 순번으로 바꾼다.
    // 명령 앞 위치, 분기 명령의 대상, switch 의 대상, 예외 표의 from, to, target 이 대상이다.
    static String renumber(List<String> lines) {
        StringBuilder sb = new StringBuilder();
        int i = 0;
        while (i < lines.size()) {
            int j = i;
            while (j < lines.size() && !lines.get(j).isBlank()) j++;
            List<String> block = lines.subList(i, j);
            Map<Integer, Integer> ord = new HashMap<>();
            int last = -1;
            for (String l : block) {
                Matcher m = INSN.matcher(l);
                if (m.matches()) { int off = Integer.parseInt(m.group(2)); ord.put(off, ord.size()); last = Math.max(last, off); }
            }
            final int lastOff = last;
            final int count = ord.size();
            java.util.function.IntUnaryOperator map = off -> ord.containsKey(off) ? ord.get(off) : (off > lastOff ? count : -1000000 - off);
            for (String l : block) {
                Matcher m;
                if (!ord.isEmpty() && (m = INSN.matcher(l)).matches()) {
                    String op = m.group(3);
                    String rest = m.group(4);
                    if ((op.startsWith("if") || op.startsWith("goto") || op.startsWith("jsr")) && rest.matches(" \\d+")) {
                        rest = " " + map.applyAsInt(Integer.parseInt(rest.trim()));
                    }
                    l = m.group(1) + map.applyAsInt(Integer.parseInt(m.group(2))) + ": " + op + rest;
                } else if (!ord.isEmpty() && (m = CASE.matcher(l)).matches()) {
                    l = m.group(1) + m.group(2) + ": " + map.applyAsInt(Integer.parseInt(m.group(3)));
                } else if (!ord.isEmpty() && (m = EXC.matcher(l)).matches()) {
                    l = m.group(1) + map.applyAsInt(Integer.parseInt(m.group(2))) + " " + map.applyAsInt(Integer.parseInt(m.group(3)))
                        + " " + map.applyAsInt(Integer.parseInt(m.group(4))) + " " + m.group(5);
                }
                sb.append(l).append('\n');
            }
            for (; j < lines.size() && lines.get(j).isBlank(); j++) sb.append('\n');
            i = j;
        }
        return sb.toString();
    }
}
