package io.github.omisha123.ciphercensus;

import io.github.omisha123.ciphercensus.Finding.Origin;
import io.github.omisha123.ciphercensus.RiskClassifier.ClassifiedFinding;
import io.github.omisha123.ciphercensus.RiskClassifier.Status;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RiskClassifierTest {

    private final RiskClassifier classifier = new RiskClassifier();

    @Test
    void classifiesMd5AsBroken() {
        Finding f = new Finding(Origin.SOURCE, "src/App.java", 10, "MessageDigest", "MD5", null);
        ClassifiedFinding cf = classifier.classify(f);
        assertEquals(Status.BROKEN, cf.status());
        assertTrue(cf.priorityScore() > 0);
    }

    @Test
    void classifiesRsa1024AsWeakAndRsa2048AsQuantumVulnerable() {
        Finding rsa1024 = new Finding(Origin.SOURCE, "src/App.java", 12, "KeyPairGenerator", "RSA", 1024);
        Finding rsa2048 = new Finding(Origin.SOURCE, "src/App.java", 15, "KeyPairGenerator", "RSA", 2048);

        assertEquals(Status.WEAK, classifier.classify(rsa1024).status());
        assertEquals(Status.QUANTUM_VULNERABLE, classifier.classify(rsa2048).status());
    }

    @Test
    void classifiesAesGcmAsOk() {
        Finding aesGcm = new Finding(Origin.SOURCE, "src/App.java", 20, "Cipher", "AES/GCM/NoPadding", null);
        ClassifiedFinding cf = classifier.classify(aesGcm);
        assertEquals(Status.OK, cf.status());
        assertEquals(0, cf.priorityScore());
    }

    @Test
    void normalizesSha1Aliases() {
        Finding sha1 = new Finding(Origin.SOURCE, "src/App.java", 25, "MessageDigest", "SHA1", null);
        assertEquals(Status.BROKEN, classifier.classify(sha1).status());
    }

    @Test
    void sortsByPriorityDescending() {
        Finding ok = new Finding(Origin.SOURCE, "src/App.java", 1, "Cipher", "AES/GCM/NoPadding", null);
        Finding weak = new Finding(Origin.SOURCE, "src/App.java", 2, "Cipher", "AES/ECB/PKCS5Padding", null);
        Finding broken = new Finding(Origin.SOURCE, "src/App.java", 3, "MessageDigest", "MD5", null);

        List<ClassifiedFinding> sorted = classifier.classifyAll(List.of(ok, weak, broken));
        assertEquals(Status.BROKEN, sorted.get(0).status());
        assertEquals(Status.WEAK, sorted.get(1).status());
        assertEquals(Status.OK, sorted.get(2).status());
    }

    @Test
    void deduplicatesSourceAndBytecodeFindings() {
        Finding src = new Finding(Origin.SOURCE, "src/main/java/App.java", 10, "MessageDigest", "MD5", null);
        Finding cls = new Finding(Origin.BYTECODE, "target/classes/App.class", 10, "MessageDigest", "MD5", null);

        List<Finding> deduped = new Deduplicator().deduplicate(List.of(cls, src));
        assertEquals(1, deduped.size());
        assertEquals(Origin.SOURCE, deduped.get(0).origin());
    }
}
