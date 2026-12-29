package io.github.omisha123.ciphercensus;

import io.github.omisha123.ciphercensus.Finding.Origin;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Deduplicates findings when the same call site is discovered in both
 * {@link Origin#SOURCE} and {@link Origin#BYTECODE}.
 */
public class Deduplicator {

    public List<Finding> deduplicate(List<Finding> findings) {
        Map<String, Finding> unique = new LinkedHashMap<>();
        for (Finding f : findings) {
            String key = buildKey(f);
            Finding existing = unique.get(key);
            if (existing == null) {
                unique.put(key, f);
            } else {
                unique.put(key, merge(existing, f));
            }
        }
        return new ArrayList<>(unique.values());
    }

    private static String buildKey(Finding f) {
        String baseName = extractBaseName(f.location());
        String alg = AlgorithmNormalizer.normalize(f.algorithm()).algorithm();
        return baseName + "|" + f.line() + "|" + f.api() + "|" + alg;
    }

    private static Finding merge(Finding a, Finding b) {
        Finding preferred = a.origin() == Origin.SOURCE ? a
                : b.origin() == Origin.SOURCE ? b
                : a;
        Integer keySize = preferred.keySize() != null ? preferred.keySize()
                : (a.keySize() != null ? a.keySize() : b.keySize());
        return new Finding(
                preferred.origin(),
                preferred.location(),
                preferred.line(),
                preferred.api(),
                preferred.algorithm(),
                keySize);
    }

    /** Extracts the simple class/file stem so Foo.java and Foo.class match. */
    private static String extractBaseName(String location) {
        if (location == null) return "";
        String normalized = location.replace('\\', '/');
        int slash = normalized.lastIndexOf('/');
        String file = slash >= 0 ? normalized.substring(slash + 1) : normalized;
        if (file.endsWith(".java")) return file.substring(0, file.length() - 5);
        if (file.endsWith(".class")) return file.substring(0, file.length() - 6);
        return file;
    }
}
