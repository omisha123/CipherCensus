package io.github.omisha123.ciphercensus;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

class ConfigScannerTest {

    @Test
    void findsProtocolsAndIgnoresCommentsAndDisabledLists() throws Exception {
        List<Finding> findings = new ConfigScanner()
                .scanFile(Path.of("src/test/resources/samples/app.properties"));

        assertEquals(3, findings.size());
        assertEquals("TLSv1", findings.get(0).algorithm());
        assertEquals(2, findings.get(0).line());
        assertEquals("TLSv1.2", findings.get(1).algorithm());
        assertEquals("SSLv3", findings.get(2).algorithm());
        assertEquals(3, findings.get(2).line());
    }
}
