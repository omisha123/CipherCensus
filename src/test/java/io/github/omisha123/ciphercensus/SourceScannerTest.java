package io.github.omisha123.ciphercensus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class SourceScannerTest {

    private static List<Finding> findings;

    @BeforeAll
    static void scanSample() throws Exception {
        Path sample = Path.of("src/test/resources/samples/BadCrypto.java");
        findings = new SourceScanner().scanFile(sample);
    }

    private static Finding at(int line) {
        return findings.stream()
                .filter(f -> f.line() == line)
                .findFirst()
                .orElseThrow(() -> new AssertionError("No finding on line " + line));
    }

    @Test
    void findsAllSixUsages() {
        assertEquals(6, findings.size());
    }

    @Test
    void findsMd5() {
        assertEquals("MessageDigest", at(11).api());
        assertEquals("MD5", at(11).algorithm());
    }

    @Test
    void findsSha1InsideChainedCall() {
        assertEquals("SHA-1", at(16).algorithm());
    }

    @Test
    void findsDes() {
        assertEquals("Cipher", at(21).api());
        assertTrue(at(21).algorithm().startsWith("DES"));
    }

    @Test
    void findsRsaAndItsKeySize() {
        assertEquals("RSA", at(25).algorithm());
        assertEquals("RSA", at(26).algorithm());
        assertEquals(1024, at(26).keySize());
    }

    @Test
    void findsAesToo() {
        assertEquals("AES/GCM/NoPadding", at(30).algorithm());
    }
}
