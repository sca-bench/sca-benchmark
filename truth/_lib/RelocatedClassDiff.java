// relocation 으로 내장한 클래스를 원본 JAR 의 클래스와 대조한다. JDK 11 이상에서 소스 파일 그대로 실행한다.
//   java RelocatedClassDiff.java <내장 JAR> <원래 접두사>=<바뀐 접두사>[,...] <원본 JAR>...
// 접두사는 슬래시 형식이다(예: io/netty/=io/grpc/netty/shaded/io/netty/). 클래스 이름과 문자열 상수에는
// 점 형식도 함께 바꾼다. relocation 은 상수 풀을 다시 쓰므로 바이트나 해시는 같을 수 없다. 그래서 두 클래스를
// javap -c -p 로 풀어, 바뀐 접두사를 원래 접두사로 되돌리고, 상수 풀 번호(#n)를 지우고, 명령 위치(offset)와
// 분기 대상을 메서드 안 명령 순번으로 바꾸고, ldc_w 를 ldc 로 맞춘 뒤 문자열로 비교한다(상수 풀 순서가 바뀌어
// ldc 와 ldc_w 가 갈리고 offset 이 밀리는 경우를 흡수한다). 그 밖의 차이(명령, 피연산자, 참조 대상, 상수 값,
// 메서드와 필드 선언)는 모두 불일치로 센다.
// 출력(stdout, 공백 구분):
//   JAR <원본 JAR 파일 이름> <원본 클래스 수> <내장 JAR 에 있는 수> <내용까지 같은 수>
//   MISSING <원본 JAR 파일 이름> <클래스>      (내장 JAR 에 없는 원본 클래스)
//   DIFF <원본 JAR 파일 이름> <클래스>         (있지만 내용이 다른 클래스)
//   UNMATCHED <내장 JAR 클래스>               (바뀐 접두사 아래 있는데 어느 원본에도 없는 클래스)
//   SHADED <바뀐 접두사 아래 클래스 수> <내장 JAR 의 전체 클래스 수>
// module-info.class 와 META-INF/versions/ 아래 클래스는 셈에서 뺀다(relocation 대상이 아니다).
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.spi.ToolProvider;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class RelocatedClassDiff {
    static final ToolProvider JAVAP = ToolProvider.findFirst("javap").orElseThrow();
    static final Pattern INSN = Pattern.compile("^(\\s*)(\\d+): ([a-z][a-z0-9_]*)(.*)$");
    static final Pattern CPREF = Pattern.compile("#\\d+(:#\\d+)?");
    static final Pattern SWITCH_CASE = Pattern.compile("^(\\s*)(\\S+): (\\d+)$");
    static final Pattern EXC = Pattern.compile("^(\\s*)(\\d+)\\s+(\\d+)\\s+(\\d+)\\s+(.*)$");
    static final Set<String> BRANCH = Set.of("ifeq", "ifne", "iflt", "ifge", "ifgt", "ifle", "if_icmpeq", "if_icmpne",
            "if_icmplt", "if_icmpge", "if_icmpgt", "if_icmple", "if_acmpeq", "if_acmpne", "goto", "goto_w", "jsr", "jsr_w",
            "ifnull", "ifnonnull");

    public static void main(String[] args) throws Exception {
        String[][] rules = Arrays.stream(args[1].split(",")).map(r -> r.split("=", 2)).toArray(String[][]::new);
        Path tmp = Files.createTempDirectory("reloc");
        try (ZipFile shaded = new ZipFile(args[0])) {
            Set<String> shadedClasses = new TreeSet<>();
            int allClasses = 0;
            for (ZipEntry e : Collections.list(shaded.entries())) {
                String n = e.getName();
                if (!n.endsWith(".class") || !counted(n)) continue;
                allClasses++;
                for (String[] r : rules) if (n.startsWith(r[1])) shadedClasses.add(n);
            }
            System.out.println("SHADED " + shadedClasses.size() + " " + allClasses);
            Set<String> accounted = new HashSet<>();
            for (int i = 2; i < args.length; i++) {
                String jarName = Path.of(args[i]).getFileName().toString();
                int total = 0, present = 0, same = 0;
                List<String> report = new ArrayList<>();
                try (ZipFile orig = new ZipFile(args[i])) {
                    for (ZipEntry e : Collections.list(orig.entries())) {
                        String n = e.getName();
                        if (!n.endsWith(".class") || !counted(n)) continue;
                        total++;
                        String moved = relocate(n, rules);
                        ZipEntry s = shaded.getEntry(moved);
                        if (s == null) { report.add("MISSING " + jarName + " " + n); continue; }
                        present++;
                        accounted.add(moved);
                        String a = normalize(javap(tmp, "o", read(orig, e)), rules);
                        String b = normalize(javap(tmp, "s", read(shaded, s)), rules);
                        if (a.equals(b)) same++; else report.add("DIFF " + jarName + " " + n);
                    }
                }
                System.out.println("JAR " + jarName + " " + total + " " + present + " " + same);
                report.forEach(System.out::println);
            }
            for (String n : shadedClasses) if (!accounted.contains(n)) System.out.println("UNMATCHED " + n);
        }
    }

    static boolean counted(String n) {
        return !n.endsWith("module-info.class") && !n.startsWith("META-INF/");
    }

    static String relocate(String n, String[][] rules) {
        for (String[] r : rules) if (n.startsWith(r[0])) return r[1] + n.substring(r[0].length());
        return n;
    }

    static byte[] read(ZipFile z, ZipEntry e) throws Exception {
        try (InputStream in = z.getInputStream(e)) { return in.readAllBytes(); }
    }

    static String javap(Path tmp, String tag, byte[] b) throws Exception {
        Path f = tmp.resolve(tag + ".class");
        Files.write(f, b);
        StringWriter out = new StringWriter();
        PrintWriter pw = new PrintWriter(out);
        int rc = JAVAP.run(pw, pw, "-c", "-p", f.toString());
        pw.flush();
        if (rc != 0) throw new IllegalStateException("javap 실패: " + out);
        return out.toString();
    }

    // 바뀐 접두사를 원래 접두사로 되돌리고(슬래시, 점 형식), 상수 풀 번호와 offset 차이를 지운다.
    static String normalize(String text, String[][] rules) {
        for (String[] r : rules) {
            text = text.replace(r[1], r[0]);
            text = text.replace(r[1].replace('/', '.'), r[0].replace('/', '.'));
        }
        String[] lines = text.split("\n");
        StringBuilder out = new StringBuilder();
        // 메서드마다 offset 을 명령 순번으로 바꾼다. "Code:" 블록을 먼저 훑어 표를 만든다.
        Map<String, Integer> ord = new HashMap<>();
        int idx = 0;
        boolean inCode = false;
        List<String> buf = new ArrayList<>();
        for (String raw : lines) {
            if (raw.startsWith("Compiled from")) continue; // 임시 파일 이름이 아니라 소스 이름이지만 javap 판본 차이를 피한다
            String l = raw.replace("ldc_w ", "ldc ").stripTrailing();
            if (l.trim().equals("Code:")) { flush(buf, ord, out); ord = new HashMap<>(); idx = 0; inCode = true; buf.add(l.trim()); continue; }
            if (inCode) {
                Matcher m = INSN.matcher(l);
                if (m.matches()) ord.put(m.group(2), idx++);
            }
            buf.add(l);
        }
        flush(buf, ord, out);
        return out.toString();
    }

    static void flush(List<String> buf, Map<String, Integer> ord, StringBuilder out) {
        for (String l : buf) {
            Matcher m = INSN.matcher(l);
            if (m.matches() && ord.containsKey(m.group(2))) {
                String op = m.group(3);
                String rest = CPREF.matcher(m.group(4)).replaceAll("#").replaceAll("\\s+", " ").trim();
                if (BRANCH.contains(op)) rest = String.valueOf(ord.getOrDefault(rest, -1));
                out.append("I ").append(op).append(' ').append(rest).append('\n');
                continue;
            }
            Matcher c = SWITCH_CASE.matcher(l);
            if (c.matches() && ord.containsKey(c.group(3))) { out.append("C ").append(c.group(2)).append(' ').append(ord.get(c.group(3))).append('\n'); continue; }
            Matcher x = EXC.matcher(l);
            if (x.matches() && ord.containsKey(x.group(2)) && ord.containsKey(x.group(4))) {
                Integer to = ord.get(x.group(3));
                out.append("E ").append(ord.get(x.group(2))).append(' ').append(to == null ? "end" : to).append(' ')
                        .append(ord.get(x.group(4))).append(' ').append(x.group(5).trim()).append('\n');
                continue;
            }
            out.append(CPREF.matcher(l).replaceAll("#").replaceAll("\\s+", " ").trim()).append('\n');
        }
        buf.clear();
    }
}
