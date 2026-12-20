package io.github.omisha123.ciphercensus;

/**
 * One place where a project uses cryptography.
 *
 * @param origin    where we found it: source code, compiled code, or a config file
 * @param location  file path, or "some.jar!/path/Foo.class" for classes inside a jar
 * @param line      line number (1-based), or -1 if unknown (e.g. class compiled without debug info)
 * @param api       the Java crypto class used (e.g. "MessageDigest"), or "TLS config"
 * @param algorithm the algorithm or protocol name, e.g. "MD5", "AES/CBC/PKCS5Padding", "TLSv1"
 * @param keySize   key size in bits if known, otherwise null
 */
public record Finding(Origin origin, String location, int line, String api, String algorithm, Integer keySize) {

    public enum Origin { SOURCE, BYTECODE, CONFIG }

    @Override
    public String toString() {
        String where = line >= 0 ? location + ":" + line : location;
        String size = keySize == null ? "" : " (" + keySize + "-bit)";
        return where + "  " + api + "  " + algorithm + size;
    }
}
