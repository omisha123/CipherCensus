package io.github.omisha123.ciphercensus;

import io.github.omisha123.ciphercensus.RiskClassifier.ClassifiedFinding;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class Main {

    public static void main(String[] args) throws Exception {
        if (args.length < 1 || args.length > 3) {
            System.err.println("Usage: ciphercensus <path-to-java-project> [-o report.html]");
            System.exit(2);
        }

        Path root = Path.of(args[0]);
        Path reportPath = Path.of("report.html");
        if (args.length == 3 && (args[1].equals("-o") || args[1].equals("--output"))) {
            reportPath = Path.of(args[2]);
        }

        if (!Files.exists(root)) {
            System.err.println("Path not found: " + root);
            System.exit(2);
        }

        List<Finding> all = new ArrayList<>();
        all.addAll(new SourceScanner().scan(root));
        all.addAll(new BytecodeScanner().scan(root));
        all.addAll(new ConfigScanner().scan(root));

        List<Finding> deduped = new Deduplicator().deduplicate(all);
        List<ClassifiedFinding> classified = new RiskClassifier().classifyAll(deduped);
        new HtmlReportGenerator().write(reportPath, root.toString(), classified);

        System.out.println("Found " + classified.size() + " crypto usage(s).");
        System.out.println("HTML report written to: " + reportPath.toAbsolutePath());
    }
}
