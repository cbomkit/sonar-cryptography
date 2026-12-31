import java.security.MessageDigest;
import org.bouncycastle.jcajce.provider.digest.DSTU7564;
import org.bouncycastle.jcajce.provider.digest.GOST3411;
import org.bouncycastle.jcajce.provider.digest.Haraka;
import org.bouncycastle.jcajce.provider.digest.Keccak;
import org.bouncycastle.jcajce.provider.digest.MD2;
import org.bouncycastle.jcajce.provider.digest.MD4;
import org.bouncycastle.jcajce.provider.digest.MD5;
import org.bouncycastle.jcajce.provider.digest.RIPEMD128;
import org.bouncycastle.jcajce.provider.digest.RIPEMD160;
import org.bouncycastle.jcajce.provider.digest.RIPEMD256;
import org.bouncycastle.jcajce.provider.digest.RIPEMD320;
import org.bouncycastle.jcajce.provider.digest.SHA1;
import org.bouncycastle.jcajce.provider.digest.SHA224;
import org.bouncycastle.jcajce.provider.digest.SHA256;
import org.bouncycastle.jcajce.provider.digest.SHA3;
import org.bouncycastle.jcajce.provider.digest.SHA384;
import org.bouncycastle.jcajce.provider.digest.SHA512;
import org.bouncycastle.jcajce.provider.digest.SM3;
import org.bouncycastle.jcajce.provider.digest.Skein;
import org.bouncycastle.jcajce.provider.digest.Tiger;
import org.bouncycastle.jcajce.provider.digest.Whirlpool;
import org.bouncycastle.jcajce.provider.digest.Keccak.Digest256;

class BcProviderDigestsTestFile {
    void everyDigest() {
        MessageDigest digest;
        digest = new DSTU7564.Digest256(); // Noncompliant {{(MessageDigest) Kupyna-256}}
        digest = new DSTU7564.Digest384(); // Noncompliant {{(MessageDigest) Kupyna-384}}
        digest = new DSTU7564.Digest512(); // Noncompliant {{(MessageDigest) Kupyna-512}}
        digest = new GOST3411.Digest(); // Noncompliant {{(MessageDigest) GOST341194}}
        digest = new GOST3411.Digest2012_256(); // Noncompliant {{(MessageDigest) GOSTR341112}}
        digest = new GOST3411.Digest2012_512(); // Noncompliant {{(MessageDigest) GOSTR341112}}
        digest = new Haraka.Digest256(); // Noncompliant {{(MessageDigest) Haraka-256 v2}}
        digest = new Haraka.Digest512(); // Noncompliant {{(MessageDigest) Haraka-512 v2}}
        digest = new Keccak.Digest224(); // Noncompliant {{(MessageDigest) Keccak-224}}
        digest = new Keccak.Digest256(); // Noncompliant {{(MessageDigest) Keccak-256}}
        digest = new Keccak.Digest288(); // Noncompliant {{(MessageDigest) Keccak-288}}
        digest = new Keccak.Digest384(); // Noncompliant {{(MessageDigest) Keccak-384}}
        digest = new Keccak.Digest512(); // Noncompliant {{(MessageDigest) Keccak-512}}
        digest = new MD2.Digest(); // Noncompliant {{(MessageDigest) MD2}}
        digest = new MD4.Digest(); // Noncompliant {{(MessageDigest) MD4}}
        digest = new MD5.Digest(); // Noncompliant {{(MessageDigest) MD5}}
        digest = new RIPEMD128.Digest(); // Noncompliant {{(MessageDigest) RIPEMD-128}}
        digest = new RIPEMD160.Digest(); // Noncompliant {{(MessageDigest) RIPEMD-160}}
        digest = new RIPEMD256.Digest(); // Noncompliant {{(MessageDigest) RIPEMD-256}}
        digest = new RIPEMD320.Digest(); // Noncompliant {{(MessageDigest) RIPEMD-320}}
        digest = new SHA1.Digest(); // Noncompliant {{(MessageDigest) SHA-1}}
        digest = new SHA224.Digest(); // Noncompliant {{(MessageDigest) SHA-224}}
        digest = new SHA256.Digest(); // Noncompliant {{(MessageDigest) SHA-256}}
        digest = new SHA3.Digest224(); // Noncompliant {{(MessageDigest) SHA3-224}}
        digest = new SHA3.Digest256(); // Noncompliant {{(MessageDigest) SHA3-256}}
        digest = new SHA3.Digest384(); // Noncompliant {{(MessageDigest) SHA3-384}}
        digest = new SHA3.Digest512(); // Noncompliant {{(MessageDigest) SHA3-512}}
        digest = new SHA3.DigestParallelHash128_256(); // Noncompliant {{(ExtendableOutputFunction) ParallelHash}}
        digest = new SHA3.DigestParallelHash256_512(); // Noncompliant {{(ExtendableOutputFunction) ParallelHash}}
        digest = new SHA3.DigestShake128_256(); // Noncompliant {{(ExtendableOutputFunction) SHAKE128}}
        digest = new SHA3.DigestShake256_512(); // Noncompliant {{(ExtendableOutputFunction) SHAKE256}}
        digest = new SHA3.DigestTupleHash128_256(); // Noncompliant {{(ExtendableOutputFunction) TupleHash128}}
        digest = new SHA3.DigestTupleHash256_512(); // Noncompliant {{(ExtendableOutputFunction) TupleHash256}}
        digest = new SHA384.Digest(); // Noncompliant {{(MessageDigest) SHA-384}}
        digest = new SHA512.Digest(); // Noncompliant {{(MessageDigest) SHA-512}}
        digest = new SHA512.DigestT224(); // Noncompliant {{(MessageDigest) SHA-512/224}}
        digest = new SHA512.DigestT256(); // Noncompliant {{(MessageDigest) SHA-512/256}}
        digest = new SM3.Digest(); // Noncompliant {{(MessageDigest) SM3}}
        digest = new Skein.Digest_1024_1024(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_1024_384(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_1024_512(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_256_128(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_256_160(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_256_224(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_256_256(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_512_128(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_512_160(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_512_224(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_512_256(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_512_384(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Skein.Digest_512_512(); // Noncompliant {{(MessageDigest) Skein}}
        digest = new Tiger.Digest(); // Noncompliant {{(MessageDigest) Tiger}}
        digest = new Whirlpool.Digest(); // Noncompliant {{(MessageDigest) Whirlpool}}
    }

    static class OwnDigest extends SHA256.Digest {}

    byte[] otherWaysToCreate(byte[] data) {
        MessageDigest nested = new Digest256(); // Noncompliant {{(MessageDigest) Keccak-256}}
        MessageDigest subclass = new OwnDigest(); // Noncompliant {{(MessageDigest) SHA-256}}
        MessageDigest anonymous = new SHA3.Digest256() {}; // Noncompliant {{(MessageDigest) SHA3-256}}
        return new Keccak.Digest512().digest(data); // Noncompliant {{(MessageDigest) Keccak-512}}
    }

    static class Lookalike {
        static class Digest {}

        static class Digest512 {}
    }

    void notBouncyCastle() {
        new Lookalike.Digest();
        new Lookalike.Digest512();
    }
}
