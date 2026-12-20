package io.github.omisha123.ciphercensus;

import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.IntegerLiteralExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.body.VariableDeclarator;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Week 1: finds cryptography usage in .java source files.
 *
 * It looks for two things:
 *  1. Factory calls like MessageDigest.getInstance("MD5").
 *  2. Key size calls like keyGen.initialize(1024) on a variable that was
 *     created by one of those factory calls.
 */
public class SourceScanner {

    /** Java classes whose getInstance(...) call picks a crypto algorithm. */
    private static final Set<String> CRYPTO_CLASSES = Set.copyOf(CryptoApis.BY_INTERNAL_NAME.values());

    /** Methods that set a key size, e.g. keyGen.initialize(2048). */
    private static final Set<String> KEY_SIZE_METHODS = Set.of("initialize", "init");

    /** Scans a single file or every .java file under a folder. */
    public List<Finding> scan(Path root) throws IOException {
        List<Finding> all = new ArrayList<>();
        try (Stream<Path> paths = Files.walk(root)) {
            List<Path> javaFiles = paths
                    .filter(Files::isRegularFile)
                    .filter(p -> p.toString().endsWith(".java"))
                    .sorted()
                    .toList();
            for (Path file : javaFiles) {
                all.addAll(scanFile(file));
            }
        }
        return all;
    }

    /** Scans one .java file. Files that fail to parse are skipped. */
    public List<Finding> scanFile(Path file) throws IOException {
        CompilationUnit cu;
        try {
            cu = StaticJavaParser.parse(file);
        } catch (RuntimeException e) {
            System.err.println("Skipping (could not parse): " + file);
            return List.of();
        }

        List<Finding> findings = new ArrayList<>();
        for (var callable : cu.findAll(com.github.javaparser.ast.body.CallableDeclaration.class)) {
            // variable name -> (api, algorithm) scoped per method/constructor
            Map<String, String[]> variables = new HashMap<>();

            for (MethodCallExpr call : callable.findAll(MethodCallExpr.class)) {
                if (isCryptoFactoryCall(call)) {
                    String api = call.getScope().get().toString();
                    String algorithm = firstArgAsString(call);
                    int line = call.getBegin().map(p -> p.line).orElse(-1);
                    findings.add(new Finding(Finding.Origin.SOURCE, file.toString(), line, api, algorithm, null));

                    // remember the variable this result is assigned to
                    call.getParentNode()
                            .filter(parent -> parent instanceof VariableDeclarator)
                            .map(parent -> (VariableDeclarator) parent)
                            .ifPresent(v -> variables.put(v.getNameAsString(), new String[]{api, algorithm}));
                }
            }

            for (MethodCallExpr call : callable.findAll(MethodCallExpr.class)) {
                if (isKeySizeCall(call, variables)) {
                    String varName = ((NameExpr) call.getScope().get()).getNameAsString();
                    String[] known = variables.get(varName);
                    int size = ((IntegerLiteralExpr) call.getArgument(0)).asNumber().intValue();
                    int line = call.getBegin().map(p -> p.line).orElse(-1);
                    findings.add(new Finding(Finding.Origin.SOURCE, file.toString(), line, known[0], known[1], size));
                }
            }
        }

        findings.sort((a, b) -> Integer.compare(a.line(), b.line()));
        return findings;
    }

    private boolean isCryptoFactoryCall(MethodCallExpr call) { 
        return call.getNameAsString().equals("getInstance")
                && call.getScope().isPresent()
                && CRYPTO_CLASSES.contains(call.getScope().get().toString());
    }

    private boolean isKeySizeCall(MethodCallExpr call, Map<String, String[]> variables) {
        return KEY_SIZE_METHODS.contains(call.getNameAsString())
                && call.getScope().isPresent()
                && call.getScope().get() instanceof NameExpr name
                && variables.containsKey(name.getNameAsString())
                && !call.getArguments().isEmpty()
                && call.getArgument(0) instanceof IntegerLiteralExpr;
    }

    /** Returns the first argument if it is a plain string, else a placeholder. */
    private String firstArgAsString(MethodCallExpr call) {
        if (call.getArguments().isEmpty()) {
            return "<none>";
        }
        Expression arg = call.getArgument(0);
        if (arg instanceof StringLiteralExpr s) {
            return s.asString();
        }
        return "<dynamic: " + arg + ">"; // week 2 will try to resolve these
    }
}
