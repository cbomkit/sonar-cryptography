package test.files.rules.java.resolve;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.Key;
import java.security.NoSuchAlgorithmException;

public class ResolveCallFromOtherClassTestFile {
    public static Key generate(String algo, int keySize) {
        SecretKey key = null;
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance(algo);
            keyGenerator.init(keySize);
            key = keyGenerator.generateKey();
        } catch (NoSuchAlgorithmException e) {
            // nothing
        }
        return key;
    }
}

public class OtherClass {
    public void callCryptoFunction() {
        int keySize = 256;
        Key test = ResolveCallFromOtherClassTestFile.generate("ChaCha20", keySize);  // Noncompliant {{(SecretKey) ChaCha20}}
    }

    public void callCryptoFunction2() {
        Key test = ResolveCallFromOtherClassTestFile.generate("AES", 128); // Noncompliant {{(SecretKey) AES}}
    }
}
