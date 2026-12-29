package io.github.omisha123.ciphercensus;

import java.util.Locale;
import java.util.Map;

/**
 * Splits transformation strings like {@code AES/GCM/NoPadding} into
 * {@code (algorithm, mode, padding)} and applies configured algorithm aliases.
 */
public final class AlgorithmNormalizer {

    public record Normalized(String algorithm, String mode, String padding) {
    }

    private AlgorithmNormalizer() {
    }

    public static Normalized normalize(String raw) {
        return normalize(raw, Map.of());
    }

    public static Normalized normalize(String raw, Map<String, String> aliases) {
        if (raw == null || raw.isBlank()) {
            return new Normalized("", "", "");
        }
        String upper = raw.trim().toUpperCase(Locale.ROOT);
        String[] parts = upper.split("/");
        String alg = parts[0].trim();
        if (aliases != null && !aliases.isEmpty()) {
            alg = aliases.getOrDefault(alg, alg);
        }
        String mode = parts.length > 1 ? parts[1].trim() : "";
        String padding = parts.length > 2 ? parts[2].trim() : "";
        return new Normalized(alg, mode, padding);
    }
}
