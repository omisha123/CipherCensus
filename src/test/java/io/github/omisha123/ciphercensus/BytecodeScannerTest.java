package io.github.omisha123.ciphercensus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Compiles the sample .java files, then checks the scanner finds crypto in the .class files. */
class BytecodeScannerTest {

    @TempDir
    static Path tmp;

    static Path classesDir;

    @BeforeAll
    static void compileSamples() throws Exception {
        classesDir = tmp.resolve("classes");
        Files.createDirectories(classesDir);
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        int result = javac.run(null, null, null,
                "-d", classesDir.toString(),
                "src/test/resources/samples/BadCrypto.java",
                "src/test/resources/samples/DynamicCrypto.java");
        assertEquals(0, result, "sample files should compile");
    }

    private static Finding at(List<Finding> findings, String classFile, int line) {
        return findings.stream()
                .filter(f -> f.location().endsWith(classFile) && f.line() == line)
                .findFirst()
                .orElseThrow(() -> new AssertionError("No finding in " + classFile + " line " + line));
    }

    @Test
    void findsTheSameSixUsagesAsTheSourceScanner() throws Exception {
        List<Finding> all = new BytecodeScanner().scan(classesDir);
        List<Finding> bad = all.stream().filter(f -> f.location().endsWith("BadCrypto.class")).toList();

        assertEquals(6, bad.size());
        assertEquals("MD5", at(all, "BadCrypto.class", 11).algorithm());
        assertEquals("SHA-1", at(all, "BadCrypto.class", 16).algorithm());
        assertEquals("DES/ECB/PKCS5Padding", at(all, "BadCrypto.class", 21).algorithm());
        assertEquals("AES/GCM/NoPadding", at(all, "BadCrypto.class", 30).algorithm());
    }

    @Test
    void findsRsaKeySize() throws Exception {
        List<Finding> all = new BytecodeScanner().scan(classesDir);
        Finding size = at(all, "BadCrypto.class", 26);
        assertEquals("RSA", size.algorithm());
        assertEquals(1024, size.keySize());
        assertEquals(Finding.Origin.BYTECODE, size.origin());
    }

    @Test
    void resolvesConstantsThatSourceScanningCannot() throws Exception {
        List<Finding> all = new BytecodeScanner().scan(classesDir);
        // Source says getInstance(ALGO); the compiler inlined the value "SHA-1".
        assertEquals("SHA-1", at(all, "DynamicCrypto.class", 10).algorithm());
        // A method parameter cannot be known without data-flow analysis.
        assertEquals("<dynamic>", at(all, "DynamicCrypto.class", 14).algorithm());
    }

    @Test
    void scansInsideJars() throws Exception {
        Path jar = tmp.resolve("lib.jar");
        try (OutputStream out = Files.newOutputStream(jar);
             JarOutputStream jos = new JarOutputStream(out);
             Stream<Path> files = Files.walk(classesDir)) {
            for (Path f : files.filter(Files::isRegularFile).toList()) {
                jos.putNextEntry(new JarEntry(classesDir.relativize(f).toString().replace('\\', '/')));
                jos.write(Files.readAllBytes(f));
                jos.closeEntry();
            }
        }

        Path onlyJar = Files.createDirectories(tmp.resolve("only-jar"));
        Files.copy(jar, onlyJar.resolve("lib.jar"));

        List<Finding> findings = new BytecodeScanner().scan(onlyJar);
        assertEquals(8, findings.size()); // 6 in BadCrypto + 2 in DynamicCrypto
        assertTrue(findings.stream().allMatch(f -> f.location().contains("lib.jar!/")));
    }
}
