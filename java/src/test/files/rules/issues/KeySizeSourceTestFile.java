import java.security.KeyPairGenerator;
import java.util.Arrays;
import javax.crypto.spec.SecretKeySpec;

class KeySizeSourceTestFile {
    static class Options {
        int keySize;

        Options() {}
        Options(int unrelated) {}
    }

    static Options options(int bits) {
        Options result = new Options();
        result.keySize = bits;
        return result;
    }

    void field() throws Exception {
        Options first = options(512);
        Options second = options(2048);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA"); // Noncompliant {{(Key) RSA}}
        generator.initialize(first.keySize);
    }

    void unrelatedConstructorArgument() throws Exception {
        Options options = new Options(77);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA"); // Noncompliant {{(Key) RSA}}
        generator.initialize(options.keySize);
    }

    void constant() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA"); // Noncompliant {{(Key) RSA}}
        generator.initialize(Sizes.BITS);
    }

    static class Sizes {
        static final int BITS = 3072;
    }

    void copied(byte[] input) {
        byte[] key = new byte[5];
        byte[] bytes = key;
        bytes = Arrays.copyOf(bytes, 16);
        new SecretKeySpec(bytes, "AES"); // Noncompliant {{(SecretKey) AES}}
        int size = 32;
        (bytes) = Arrays.copyOf(bytes, size);
        new SecretKeySpec(bytes, "AES"); // Noncompliant {{(SecretKey) AES}}
        new SecretKeySpec(Arrays.copyOf(input, 24), "AES"); // Noncompliant {{(SecretKey) AES}}
    }

    void unknown(int length, boolean replace) {
        byte[] bytes = new byte[5];
        bytes = Arrays.copyOf(bytes, length);
        new SecretKeySpec(bytes, "AES"); // Noncompliant {{(SecretKey) AES}}

        byte[] conditional = new byte[5];
        if (replace) conditional = Arrays.copyOf(conditional, 16);
        new SecretKeySpec(conditional, "AES"); // Noncompliant {{(SecretKey) AES}}

        int size = 5;
        size = length;
        new SecretKeySpec(Arrays.copyOf(bytes, size), "AES"); // Noncompliant {{(SecretKey) AES}}
    }
}
