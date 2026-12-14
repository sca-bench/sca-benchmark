// JAR 안 클래스 파일의 SHA-1 목록을 낸다. JDK 11 이상에서 소스 파일 그대로 실행한다(java JarClassSha1.java ...).
// 출력: 한 줄에 "<JAR 파일 이름> <SHA-1> <항목 이름>"(공백 구분). 디렉토리 항목과 .class 가 아닌 항목은 뺀다.
// truth/maven-uber-jar-bare/derive.sh 가 uber JAR 의 클래스를 Maven Central 원본 JAR 의 클래스와 대조하는 데 쓴다.
import java.io.InputStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class JarClassSha1 {
    public static void main(String[] args) throws Exception {
        for (String a : args) {
            String name = Path.of(a).getFileName().toString();
            try (ZipFile z = new ZipFile(a)) {
                for (ZipEntry e : java.util.Collections.list(z.entries())) {
                    if (e.isDirectory() || !e.getName().endsWith(".class")) continue;
                    MessageDigest md = MessageDigest.getInstance("SHA-1");
                    try (InputStream in = z.getInputStream(e)) {
                        byte[] buf = new byte[8192];
                        for (int n; (n = in.read(buf)) > 0; ) md.update(buf, 0, n);
                    }
                    System.out.println(name + " " + HexFormat.of().formatHex(md.digest()) + " " + e.getName());
                }
            }
        }
    }
}
