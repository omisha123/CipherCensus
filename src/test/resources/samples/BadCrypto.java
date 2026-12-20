package samples;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class BadCrypto {

    public byte[] hashPassword(String password) throws Exception {
        // Broken: MD5 should never be used for passwords.
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(password.getBytes());
    }

    public byte[] legacyFingerprint(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(data);
    }

    public Cipher oldEncryption() throws Exception {
        // Broken: DES has a tiny 56-bit key.
        return Cipher.getInstance("DES/ECB/PKCS5Padding");
    }

    public void makeKeys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(1024); // Weak key size
    }

    public Cipher goodEncryption() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
