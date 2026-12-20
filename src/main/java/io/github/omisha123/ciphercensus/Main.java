package io.github.omisha123.ciphercensus;

import io.github.omisha123.ciphercensus.Finding.Origin;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class Main {

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: ciphercensus <path-to-java-project>");
            System.exit(2);
        }

        Path root = Path.of(args[0]);
        if (!Files.exists(root)) {
            System.err.println("Path not found: " + root);
            System.exit(2);
        }

        List<Finding> source = new SourceScanner().scan(root);
        List<Finding> bytecode = new BytecodeScanner().scan(root);
        List<Finding> config = new ConfigScanner().scan(root);

        int total = source.size() + bytecode.size() + config.size();
        if (total == 0) {
            System.out.println("No cryptography usage found.");
            return;
        }

        System.out.println("Found " + total + " crypto usage(s).");
        print("Source code (.java)", source);
        print("Compiled code (.class / .jar)", bytecode);
        print("Config files", config);
    }

    private static void print(String title, List<Finding> findings) {
        System.out.println("\n" + title + ": " + findings.size());
        findings.forEach(f -> System.out.println("  " + f));
    }
}
