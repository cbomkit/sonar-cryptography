package rules.detection.crossfile;

import java.security.NoSuchAlgorithmException;
import javax.crypto.SecretKey;

public class KeyGeneratorCaller {

    // Record-time-resolvable field argument -> detachable via symbol resolution at record time.
    private static final String ALGO = "Blowfish";

    // A literal can be replayed without retaining the call tree. The Java project sensor
    // reports the queued issue at this call site.
    public SecretKey call() throws NoSuchAlgorithmException {
        return KeyGeneratorWrapper.generate("AES", 128);
    }

    // Field-constant argument -> detachable, resolved from the field at record time.
    public SecretKey callField() throws NoSuchAlgorithmException {
        return KeyGeneratorWrapper.generate(ALGO, 128);
    }

    // NEW_ARRAY argument -> non-detachable, resolves via the retained-tree fallback path, which keeps
    // the live scan context and therefore still raises the SonarQube issue (asserted in the test).
    public SecretKey callWithArray() throws NoSuchAlgorithmException {
        return KeyGeneratorWrapper.generateWithIv("DES", 56, new byte[8]); // Noncompliant {{(SecretKey) DES}}
    }
}
