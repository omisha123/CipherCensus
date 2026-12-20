package io.github.omisha123.ciphercensus;

import io.github.omisha123.ciphercensus.Finding.Origin;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Week 2: finds cryptography usage inside compiled code (.class files and jars).
 *
 * It reads the bytecode instruction by instruction. A call like
 * MessageDigest.getInstance("MD5") compiles to "push the text MD5, then call
 * getInstance", so we remember the text that was pushed just before the call.
 *
 * Limits (on purpose, for now): if the algorithm name comes from a variable or
 * a method parameter, it shows up as "&lt;dynamic&gt;" because we do not follow data flow.
 */
public class BytecodeScanner {

    private static final Set<String> KEY_SIZE_OWNERS = Set.of("KeyPairGenerator", "KeyGenerator");
    private static final Set<String> KEY_SIZE_METHODS = Set.of("initialize", "init");

    /** Scans a .class file, a .jar/.war, or every such file under a folder. */
    public List<Finding> scan(Path root) throws IOException {
        List<Finding> all = new ArrayList<>();
        try (Stream<Path> paths = Files.walk(root)) {
            List<Path> files = paths
                    .filter(Files::isRegularFile)
                    .filter(p -> !hasPartNamed(p, ".git"))
                    .sorted()
                    .toList();
            for (Path file : files) {
                String name = file.toString().toLowerCase();
                try {
                    if (name.endsWith(".class")) {
                        all.addAll(scanClass(Files.readAllBytes(file), file.toString()));
                    } else if (name.endsWith(".jar") || name.endsWith(".war")) {
                        try (InputStream in = Files.newInputStream(file)) {
                            all.addAll(scanZip(in, file.toString()));
                        }
                    }
                } catch (IOException | RuntimeException e) {
                    System.err.println("Skipping (could not read): " + file + " - " + e.getMessage());
                }
            }
        }
        return all;
    }

    /** Reads a jar from a stream. Jars inside jars (fat jars, wars) are scanned too. */
    List<Finding> scanZip(InputStream in, String location) throws IOException {
        List<Finding> findings = new ArrayList<>();
        ZipInputStream zip = new ZipInputStream(in);
        ZipEntry entry;
        while ((entry = zip.getNextEntry()) != null) {
            if (entry.isDirectory()) continue;
            String name = entry.getName();
            String where = location + "!/" + name;
            try {
                if (name.endsWith(".class") && !name.endsWith("module-info.class")) {
                    findings.addAll(scanClass(zip.readAllBytes(), where));
                } else if (name.endsWith(".jar")) {
                    findings.addAll(scanZip(new ByteArrayInputStream(zip.readAllBytes()), where));
                }
            } catch (RuntimeException e) {
                System.err.println("Skipping (could not read): " + where + " - " + e.getMessage());
            }
        }
        return findings;
    }

    /** Scans the bytes of one .class file. */
    List<Finding> scanClass(byte[] classBytes, String location) {
        List<Finding> findings = new ArrayList<>();
        ClassReader reader = new ClassReader(classBytes);
        reader.accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor,
                                             String signature, String[] exceptions) {
                return new CryptoMethodVisitor(location, findings);
            }
        }, ClassReader.SKIP_FRAMES);
        return findings;
    }

    private static boolean hasPartNamed(Path path, String name) {
        for (Path part : path) {
            if (part.toString().equals(name)) return true;
        }
        return false;
    }

    /** Watches the instructions of one method. */
    private static final class CryptoMethodVisitor extends MethodVisitor {
        private final String location;
        private final List<Finding> findings;
        private int line = -1;

        // Text constants pushed by the instructions right before the current one.
        private final List<String> pendingStrings = new ArrayList<>();
        // A number constant pushed right before the current instruction (e.g. 1024).
        private Integer pendingInt = null;
        // Last algorithm seen per class, so keyGen.initialize(1024) knows it is RSA.
        private final Map<String, String> lastAlgorithm = new HashMap<>();

        CryptoMethodVisitor(String location, List<Finding> findings) {
            super(Opcodes.ASM9);
            this.location = location;
            this.findings = findings;
        }

        @Override
        public void visitLineNumber(int line, org.objectweb.asm.Label start) {
            this.line = line;
        }

        // ---- instructions that push constants: remember them ----

        @Override
        public void visitLdcInsn(Object value) {
            if (value instanceof String s) {
                pendingInt = null;
                pendingStrings.add(s);
            } else if (value instanceof Integer i) {
                pendingStrings.clear();
                pendingInt = i;
            } else {
                forget();
            }
        }

        @Override
        public void visitIntInsn(int opcode, int operand) {
            if (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH) {
                pendingStrings.clear();
                pendingInt = operand;
            } else {
                forget();
            }
        }

        @Override
        public void visitInsn(int opcode) {
            if (opcode >= Opcodes.ICONST_M1 && opcode <= Opcodes.ICONST_5) {
                pendingStrings.clear();
                pendingInt = opcode - Opcodes.ICONST_0;
            } else {
                forget();
            }
        }

        // ---- the interesting part: calls ----

        @Override
        public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
            String api = CryptoApis.BY_INTERNAL_NAME.get(owner);
            if (api != null) {
                if (opcode == Opcodes.INVOKESTATIC && name.equals("getInstance")) {
                    String algorithm = algorithmFromConstants(descriptor);
                    findings.add(new Finding(Origin.BYTECODE, location, line, api, algorithm, null));
                    lastAlgorithm.put(api, algorithm);
                } else if (KEY_SIZE_OWNERS.contains(api)
                        && KEY_SIZE_METHODS.contains(name)
                        && descriptor.equals("(I)V")
                        && pendingInt != null) {
                    String algorithm = lastAlgorithm.getOrDefault(api, "<unknown>");
                    findings.add(new Finding(Origin.BYTECODE, location, line, api, algorithm, pendingInt));
                }
            }
            forget();
        }

        /**
         * getInstance(String) or getInstance(String, String): if every argument was a
         * text constant, the algorithm is the first one. Otherwise we cannot know.
         */
        private String algorithmFromConstants(String descriptor) {
            Type[] args = Type.getArgumentTypes(descriptor);
            boolean allStrings = args.length > 0;
            for (Type t : args) {
                if (!t.getDescriptor().equals("Ljava/lang/String;")) allStrings = false;
            }
            if (allStrings && pendingStrings.size() >= args.length) {
                return pendingStrings.get(pendingStrings.size() - args.length);
            }
            return "<dynamic>";
        }

        // ---- every other instruction means "the constants are no longer fresh" ----

        private void forget() {
            pendingStrings.clear();
            pendingInt = null;
        }

        @Override public void visitVarInsn(int opcode, int varIndex) { forget(); }
        @Override public void visitTypeInsn(int opcode, String type) { forget(); }
        @Override public void visitFieldInsn(int opcode, String owner, String name, String descriptor) { forget(); }
        @Override public void visitInvokeDynamicInsn(String name, String descriptor, org.objectweb.asm.Handle handle, Object... args) { forget(); }
        @Override public void visitJumpInsn(int opcode, org.objectweb.asm.Label label) { forget(); }
        @Override public void visitIincInsn(int varIndex, int increment) { forget(); }
        @Override public void visitMultiANewArrayInsn(String descriptor, int numDimensions) { forget(); }
        @Override public void visitTableSwitchInsn(int min, int max, org.objectweb.asm.Label dflt, org.objectweb.asm.Label... labels) { forget(); }
        @Override public void visitLookupSwitchInsn(org.objectweb.asm.Label dflt, int[] keys, org.objectweb.asm.Label[] labels) { forget(); }
    }
}
