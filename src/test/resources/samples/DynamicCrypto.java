package samples;

import java.security.MessageDigest;

public class DynamicCrypto {

    private static final String ALGO = "SHA-1";

    public MessageDigest fromConstant() throws Exception {
        return MessageDigest.getInstance(ALGO);
    }

    public MessageDigest fromParameter(String algo) throws Exception {
        return MessageDigest.getInstance(algo);
    }
}
