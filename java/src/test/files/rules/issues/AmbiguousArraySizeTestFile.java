import java.io.ByteArrayInputStream;
import java.util.Arrays;
import javax.crypto.spec.SecretKeySpec;

class AmbiguousArraySizeTestFile {
    private byte[] field = Arrays.copyOf(new byte[16], 32);

    void overwrittenField() {
        field = new byte[16];
        new SecretKeySpec(field, "AES"); // Noncompliant {{(SecretKey) AES}}
    }

    void previousIteration(byte[] input) {
        byte[] key = Arrays.copyOf(input, 16);
        for (int i = 0; i < 2; i++) {
            if (i > 0) new SecretKeySpec(key, "AES"); // Noncompliant {{(SecretKey) AES}}
            key = Arrays.copyOf(input, 32);
        }
    }

    void transformed(byte[] input) throws Exception {
        var stream = new ByteArrayInputStream(Arrays.copyOf(input, 32));
        new SecretKeySpec(stream.readNBytes(16), "AES"); // Noncompliant {{(SecretKey) AES}}
    }

    void changedDimension() {
        byte[] key = new byte[16];
        int length = 32;
        length /= 2;
        key = new byte[length];
        new SecretKeySpec(key, "AES"); // Noncompliant {{(SecretKey) AES}}
    }

    void caller(int length) {
        unknownCopy(new byte[16], length);
    }

    void unknownCopy(byte[] input, int length) {
        byte[] key = input;
        key = Arrays.copyOf(key, length);
        byte[] saved = key;
        new SecretKeySpec(saved, "AES"); // Noncompliant {{(SecretKey) AES}}
    }
}
