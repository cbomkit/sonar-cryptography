import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.SM4Engine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

class InlineCipherContext {
    void configure(byte[] key, byte[] nonce) {
        GCMModeCipher aes = GCMBlockCipher.newInstance(AESEngine.newInstance()); // Noncompliant {{(AuthenticatedEncryption) AES-128-GCM}}
        GCMModeCipher sm4 = GCMBlockCipher.newInstance(new SM4Engine()); // Noncompliant {{(AuthenticatedEncryption) SM4-GCM}}
        aes.init(true, new AEADParameters(new KeyParameter(key, 0, 16), 96, nonce));
    }
}
