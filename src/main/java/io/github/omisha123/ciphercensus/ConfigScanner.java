package io.github.omisha123.ciphercensus;

import io.github.omisha123.ciphercensus.Finding.Origin;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Week 2: finds SSL/TLS protocol versions mentioned in config files
 * (.properties, .conf, .yml, .xml, java.security, ...).
 *
 * Comment lines are ignored. Lines that belong to a "...disabledAlgorithms"
 * setting are also ignored, because those list protocols that are switched OFF,
 * which is a good thing and not a finding.
 */
public class ConfigScanner {

    private static final Pattern PROTOCOL = Pattern.compile(
            "\\b(SSLv2Hello|SSLv2|SSLv3|TLSv1\\.3|TLSv1\\.2|TLSv1\\.1|TLSv1)\\b");

    private static final Set<String> EXTENSIONS = Set.of(
            ".properties", ".security", ".conf", ".cfg", ".ini", ".yml", ".yaml", ".xml");

    private static final long MAX_FILE_BYTES = 2_000_000;

    public List<Finding> scan(Path root) throws IOException {
        List<Finding> all = new ArrayList<>();
        try (Stream<Path> paths = Files.walk(root)) {
            List<Path> files = paths
                    .filter(Files::isRegularFile)
                    .filter(ConfigScanner::isConfigFile)
                    .filter(p -> !hasPartNamed(p, ".git"))
                    .sorted()
                    .toList();
            for (Path file : files) {
                try {
                    if (Files.size(file) <= MAX_FILE_BYTES) {
                        all.addAll(scanFile(file));
                    }
                } catch (IOException e) {
                    System.err.println("Skipping (could not read): " + file);
                }
            }
        }
        return all;
    }

    List<Finding> scanFile(Path file) throws IOException {
        List<Finding> findings = new ArrayList<>();
        List<String> lines = Files.readAllLines(file, StandardCharsets.ISO_8859_1);
        for (int i = 0; i < lines.size(); i++) {
            String text = lines.get(i).trim();
            if (text.startsWith("#") || text.startsWith("!") || text.startsWith("//")) continue;
            if (text.toLowerCase().contains("disabledalgorithms")) continue;

            Matcher m = PROTOCOL.matcher(text);
            while (m.find()) {
                findings.add(new Finding(Origin.CONFIG, file.toString(), i + 1,
                        "TLS config", m.group(1), null));
            }
        }
        return findings;
    }

    private static boolean isConfigFile(Path p) {
        String name = p.getFileName().toString().toLowerCase();
        if (name.equals("java.security")) return true;
        return EXTENSIONS.stream().anyMatch(name::endsWith);
    }

    private static boolean hasPartNamed(Path path, String name) {
        for (Path part : path) {
            if (part.toString().equals(name)) return true;
        }
        return false;
    }
}
