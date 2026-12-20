package io.github.omisha123.ciphercensus;

import java.util.Map;

/** The Java classes whose getInstance(...) call chooses a crypto algorithm. */
final class CryptoApis {

    private CryptoApis() {}

    /** JVM-internal class name -> simple name, used by the bytecode scanner. */
    static final Map<String, String> BY_INTERNAL_NAME = Map.ofEntries(
            Map.entry("java/security/MessageDigest", "MessageDigest"),
            Map.entry("javax/crypto/Cipher", "Cipher"),
            Map.entry("java/security/KeyPairGenerator", "KeyPairGenerator"),
            Map.entry("javax/crypto/KeyGenerator", "KeyGenerator"),
            Map.entry("javax/crypto/Mac", "Mac"),
            Map.entry("java/security/Signature", "Signature"),
            Map.entry("javax/crypto/SecretKeyFactory", "SecretKeyFactory"),
            Map.entry("java/security/KeyFactory", "KeyFactory"),
            Map.entry("javax/crypto/KeyAgreement", "KeyAgreement"),
            Map.entry("javax/net/ssl/SSLContext", "SSLContext"),
            Map.entry("java/security/SecureRandom", "SecureRandom"));
}
