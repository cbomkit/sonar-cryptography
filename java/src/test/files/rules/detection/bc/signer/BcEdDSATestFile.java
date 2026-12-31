import static org.bouncycastle.math.ec.rfc8032.Ed25519.sign;

import java.security.SecureRandom;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Xof;
import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.bouncycastle.math.ec.rfc8032.Ed448;

class BcEdDSATestFile {
    // Every overload of the methods that sign and verify.
    void ed25519Sign(byte[] sk, byte[] pk, Ed25519.PublicPoint point, byte[] ctx, byte[] m, byte[] ph, Digest digest, byte[] sig) {
        int n = m.length;
        Ed25519.sign(sk, 0, m, 0, n, sig, 0); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.sign(sk, 0, pk, 0, m, 0, n, sig, 0); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.sign(sk, 0, ctx, m, 0, n, sig, 0); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.sign(sk, 0, pk, 0, ctx, m, 0, n, sig, 0); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.signPrehash(sk, 0, ctx, ph, 0, sig, 0); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.signPrehash(sk, 0, pk, 0, ctx, ph, 0, sig, 0); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.signPrehash(sk, 0, ctx, digest, sig, 0); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.signPrehash(sk, 0, pk, 0, ctx, digest, sig, 0); // Noncompliant {{(Signature) Ed25519}}
    }

    void ed25519Verify(byte[] sk, byte[] pk, Ed25519.PublicPoint point, byte[] ctx, byte[] m, byte[] ph, Digest digest, byte[] sig) {
        int n = m.length;
        Ed25519.verify(sig, 0, pk, 0, m, 0, n); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.verify(sig, 0, point, m, 0, n); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.verify(sig, 0, pk, 0, ctx, m, 0, n); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.verify(sig, 0, point, ctx, m, 0, n); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.verifyPrehash(sig, 0, pk, 0, ctx, ph, 0); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.verifyPrehash(sig, 0, point, ctx, ph, 0); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.verifyPrehash(sig, 0, pk, 0, ctx, digest); // Noncompliant {{(Signature) Ed25519}}
        Ed25519.verifyPrehash(sig, 0, point, ctx, digest); // Noncompliant {{(Signature) Ed25519}}
    }

    void ed448Sign(byte[] sk, byte[] pk, Ed448.PublicPoint point, byte[] ctx, byte[] m, byte[] ph, Xof digest, byte[] sig) {
        int n = m.length;
        Ed448.sign(sk, 0, ctx, m, 0, n, sig, 0); // Noncompliant {{(Signature) Ed448}}
        Ed448.sign(sk, 0, pk, 0, ctx, m, 0, n, sig, 0); // Noncompliant {{(Signature) Ed448}}
        Ed448.signPrehash(sk, 0, ctx, ph, 0, sig, 0); // Noncompliant {{(Signature) Ed448}}
        Ed448.signPrehash(sk, 0, pk, 0, ctx, ph, 0, sig, 0); // Noncompliant {{(Signature) Ed448}}
        Ed448.signPrehash(sk, 0, ctx, digest, sig, 0); // Noncompliant {{(Signature) Ed448}}
        Ed448.signPrehash(sk, 0, pk, 0, ctx, digest, sig, 0); // Noncompliant {{(Signature) Ed448}}
    }

    void ed448Verify(byte[] sk, byte[] pk, Ed448.PublicPoint point, byte[] ctx, byte[] m, byte[] ph, Xof digest, byte[] sig) {
        int n = m.length;
        Ed448.verify(sig, 0, pk, 0, ctx, m, 0, n); // Noncompliant {{(Signature) Ed448}}
        Ed448.verify(sig, 0, point, ctx, m, 0, n); // Noncompliant {{(Signature) Ed448}}
        Ed448.verifyPrehash(sig, 0, pk, 0, ctx, ph, 0); // Noncompliant {{(Signature) Ed448}}
        Ed448.verifyPrehash(sig, 0, point, ctx, ph, 0); // Noncompliant {{(Signature) Ed448}}
        Ed448.verifyPrehash(sig, 0, pk, 0, ctx, digest); // Noncompliant {{(Signature) Ed448}}
        Ed448.verifyPrehash(sig, 0, point, ctx, digest); // Noncompliant {{(Signature) Ed448}}
    }

    void staticImport(byte[] sk, byte[] m, byte[] sig) {
        sign(sk, 0, m, 0, m.length, sig, 0); // Noncompliant {{(Signature) Ed25519}}
    }

    void neitherSignsNorVerifies(byte[] sk, byte[] pk, SecureRandom random) {
        Ed25519.precompute();
        Ed25519.createPrehash();
        Ed25519.generatePrivateKey(random, sk);
        Ed25519.generatePublicKey(sk, 0, pk, 0);
        Ed25519.encodePublicPoint(Ed25519.generatePublicKey(sk, 0), pk, 0);
        Ed25519.validatePublicKeyFull(pk, 0);
        Ed25519.validatePublicKeyFullExport(pk, 0);
        Ed25519.validatePublicKeyPartial(pk, 0);
        Ed25519.validatePublicKeyPartialExport(pk, 0);
        Ed448.precompute();
        Ed448.createPrehash();
        Ed448.generatePrivateKey(random, sk);
        Ed448.generatePublicKey(sk, 0, pk, 0);
        Ed448.encodePublicPoint(Ed448.generatePublicKey(sk, 0), pk, 0);
        Ed448.validatePublicKeyFull(pk, 0);
        Ed448.validatePublicKeyFullExport(pk, 0);
        Ed448.validatePublicKeyPartial(pk, 0);
        Ed448.validatePublicKeyPartialExport(pk, 0);
    }
}
