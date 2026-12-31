import java.util.Arrays;
import javax.crypto.spec.SecretKeySpec;

class ReachingArraySizeTestFile {
    void nested(boolean enabled) {
        byte[] key;
        if (enabled) {
            key = new byte[16];
            new SecretKeySpec(key, "AES"); // Noncompliant {{(SecretKey) AES}}
        }
    }

    void parameter(byte[] key) {
        key = new byte[24];
        new SecretKeySpec(key, "AES"); // Noncompliant {{(SecretKey) AES}}
    }

    void restored(byte[] input) {
        byte[] key = Arrays.copyOf(input, 32);
        byte[] saved = key;
        key = new byte[16];
        new SecretKeySpec(key, "AES"); // Noncompliant {{(SecretKey) AES}}
        key = saved;
        new SecretKeySpec(key, "AES"); // Noncompliant {{(SecretKey) AES}}
        key = key.clone();
        new SecretKeySpec(key, "AES"); // Noncompliant {{(SecretKey) AES}}
    }

    void afterBranch(boolean replace, byte[] input) {
        byte[] key = new byte[16];
        if (replace) key = input;
        key = Arrays.copyOf(key, 24);
        new SecretKeySpec(key, "AES"); // Noncompliant {{(SecretKey) AES}}
    }

    void matchingLength(byte[] input) {
        byte[] template = new byte[16];
        byte[] key = new byte[template.length];
        template = new byte[32];
        new SecretKeySpec(key, "AES"); // Noncompliant {{(SecretKey) AES}}
        new SecretKeySpec(Arrays.copyOf(input, template.length), "AES"); // Noncompliant {{(SecretKey) AES}}
    }
}
