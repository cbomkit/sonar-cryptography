import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.IntFunction;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.digests.MD5Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.Ed25519ctxSigner;
import org.bouncycastle.crypto.signers.Ed448Signer;

class ResolveConstructorReferenceTestFile {
    // Fields, arguments and return values
    Supplier<Signer> field = Ed25519Signer::new; // Noncompliant {{(Signature) Ed25519}}
    Object qualified =
            (Supplier<Object>) org.bouncycastle.crypto.digests.MD5Digest::new; // Noncompliant {{(MessageDigest) MD5}}
    Map<String, Supplier<?>> map =
            Map.of(
                    "a", SHA256Digest::new, // Noncompliant {{(MessageDigest) SHA-256}}
                    "b", SHA512Digest::new); // Noncompliant {{(MessageDigest) SHA-512}}

    Function<byte[], Signer> returned(boolean ed448) {
        return ed448
                ? Ed448Signer::new // Noncompliant {{(Signature) Ed448}}
                : Ed25519ctxSigner::new; // Noncompliant {{(Signature) Ed25519}}
    }

    // The functional interface selects the constructor
    Supplier<SHAKEDigest> withoutSize = SHAKEDigest::new; // Noncompliant {{(ExtendableOutputFunction) SHAKE}}
    IntFunction<SHAKEDigest> withSize = SHAKEDigest::new; // Noncompliant {{(ExtendableOutputFunction) SHAKE}}
    Function<byte[], Signer> withContext = Ed25519ctxSigner::new; // Noncompliant {{(Signature) Ed25519}}
    UnaryOperator<SHA256Digest> copy = SHA256Digest::new; // Noncompliant {{(MessageDigest) SHA-256}}

    // No rule covers this constructor, nor new SHAKEDigest(other)
    UnaryOperator<SHAKEDigest> uncovered = SHAKEDigest::new;

    // The class is known although the called method, and so the constructor, is not
    Object unresolvedTarget = unknownMethod(MD5Digest::new); // Noncompliant {{(MessageDigest) MD5}}
    // Neither of the rules for SHAKEDigest may guess which constructor this is
    Object unresolvedConstructor = unknownMethod(SHAKEDigest::new);

    // Not constructors, or not cryptography
    Function<SHA256Digest, String> method = SHA256Digest::getAlgorithmName;
    IntFunction<byte[]> array = byte[]::new;
    IntFunction<SHA256Digest[]> digestArray = SHA256Digest[]::new;
    Supplier<List<String>> generic = java.util.ArrayList<String>::new;
    Supplier<Object> unresolvedClass = missing.Ed25519Signer::new;
    Supplier<Object> lookalike = Own.Ed25519Signer::new;

    static class Own {
        static class Ed25519Signer {}
    }
}
