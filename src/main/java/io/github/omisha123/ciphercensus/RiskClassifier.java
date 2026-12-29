package io.github.omisha123.ciphercensus;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import io.github.omisha123.ciphercensus.AlgorithmNormalizer.Normalized;
import io.github.omisha123.ciphercensus.Finding.Origin;

import java.io.IOException;
import java.io.InputStream;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Loads {@code rules.yaml} via Jackson and classifies {@link Finding}s into
 * risk levels with reasons, replacements, and priority scores.
 */
public class RiskClassifier {

    public enum Status {
        BROKEN(100),
        WEAK(70),
        QUANTUM_VULNERABLE(40),
        UNKNOWN(20),
        OK(0);

        final int weight;

        Status(int weight) {
            this.weight = weight;
        }
    }

    public record Rule(
            String algorithm,
            String mode,
            Integer maxKeySize,
            Status status,
            String reason,
            String replacement) {
    }

    public record ScoringConfig(
            Map<Origin, Integer> originWeights,
            int thirdPartyJarWeight,
            List<String> contextKeywords,
            int contextBonus) {
    }

    private record RulesFile(
            Map<String, String> aliases,
            ScoringConfig scoring,
            List<Rule> rules) {
    }

    public record ClassifiedFinding(
            Finding finding,
            Status status,
            String reason,
            String replacement,
            int priorityScore) {
    }

    private final Map<String, String> aliases;
    private final ScoringConfig scoring;
    private final List<Rule> rules;

    public RiskClassifier() {
        this(loadDefaultConfig());
    }

    private RiskClassifier(RulesFile config) {
        this.aliases = config.aliases() != null ? Map.copyOf(config.aliases()) : Map.of();
        this.scoring = config.scoring() != null
                ? config.scoring()
                : new ScoringConfig(Map.of(), 0, List.of(), 0);
        this.rules = config.rules() != null ? List.copyOf(config.rules()) : List.of();
    }

    private static RulesFile loadDefaultConfig() {
        ObjectMapper mapper = new ObjectMapper(new YAMLFactory());
        try (InputStream in = RiskClassifier.class.getResourceAsStream("/rules.yaml")) {
            if (in == null) {
                throw new IllegalStateException("rules.yaml not found on classpath");
            }
            return mapper.readValue(in, RulesFile.class);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load rules.yaml", e);
        }
    }

    public List<ClassifiedFinding> classifyAll(List<Finding> findings) {
        return findings.stream()
                .map(this::classify)
                .sorted(Comparator.comparingInt(ClassifiedFinding::priorityScore).reversed())
                .toList();
    }

    public ClassifiedFinding classify(Finding finding) {
        Normalized norm = AlgorithmNormalizer.normalize(finding.algorithm(), aliases);

        for (Rule rule : rules) {
            if (matches(rule, norm, finding.keySize())) {
                return scored(finding, rule.status(), rule.reason(), rule.replacement());
            }
        }

        return scored(finding, Status.UNKNOWN,
                "No rule matched for '" + finding.algorithm() + "'.",
                "Review against organizational crypto policy.");
    }

    private static boolean matches(Rule rule, Normalized norm, Integer keySize) {
        if (rule.algorithm() == null || !rule.algorithm().equalsIgnoreCase(norm.algorithm())) {
            return false;
        }
        if (rule.mode() != null && !rule.mode().isBlank() && !rule.mode().equalsIgnoreCase(norm.mode())) {
            return false;
        }
        if (rule.maxKeySize() != null) {
            return keySize != null && keySize <= rule.maxKeySize();
        }
        return true;
    }

    private ClassifiedFinding scored(Finding finding, Status status, String reason, String replacement) {
        if (status == Status.OK) {
            return new ClassifiedFinding(finding, status, reason, replacement, 0);
        }
        int originWeight = (finding.origin() == Origin.BYTECODE && finding.location().contains(".jar!"))
                ? scoring.thirdPartyJarWeight()
                : scoring.originWeights().getOrDefault(finding.origin(), 0);

        String locLower = finding.location().toLowerCase(Locale.ROOT);
        boolean hasContext = scoring.contextKeywords() != null
                && scoring.contextKeywords().stream().anyMatch(kw -> locLower.contains(kw.toLowerCase(Locale.ROOT)));
        int contextBonus = hasContext ? scoring.contextBonus() : 0;

        int score = status.weight + originWeight + contextBonus;
        return new ClassifiedFinding(finding, status, reason, replacement, score);
    }
}
